"""Attack-surface coverage dashboard.

Answers "what have we actually scanned, and what is going stale?" across web
asset groups and authorized network scopes, using existing scan/assessment
history. No new data is collected - it only aggregates timestamps.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import (
    Asset,
    AssetGroup,
    AssetIntelMatch,
    Finding,
    NetworkAssessment,
    NetworkScope,
    ScanJob,
)

STALE_DAYS = 30
_FAILED = ("failed", "cancelled", "error", "canceled")


def _aware(dt: datetime | None) -> datetime | None:
    if dt and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _state(last: datetime | None, now: datetime) -> tuple[str, int | None]:
    if not last:
        return "never", None
    days = (now - last).days
    return ("stale" if days > STALE_DAYS else "current"), days


def compute_coverage(db: Session) -> dict:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=STALE_DAYS)

    # ---- Web asset groups ----
    groups = db.scalars(select(AssetGroup)).all()
    web_rows = []
    web_counts = {"current": 0, "stale": 0, "never": 0}
    for g in groups:
        last = _aware(db.scalar(
            select(func.max(ScanJob.finished_at)).where(
                ScanJob.group_id == g.id,
                ScanJob.finished_at.is_not(None),
                ScanJob.status.not_in(_FAILED),
            )
        ))
        state, days = _state(last, now)
        web_counts[state] += 1
        web_rows.append({
            "id": g.id, "name": g.name, "criticality": g.criticality,
            "last_scan": last.isoformat() if last else None, "days_ago": days, "state": state,
        })
    web_rows.sort(key=lambda r: (r["state"] != "never", r["days_ago"] if r["days_ago"] is not None else 1e9), reverse=True)
    web_total = len(groups)
    web_cov = round(100 * web_counts["current"] / web_total) if web_total else 0

    # ---- Network scopes ----
    scopes = db.scalars(select(NetworkScope).where(NetworkScope.status == "authorized")).all()
    net_rows = []
    net_counts = {"current": 0, "stale": 0, "never": 0}
    for sc in scopes:
        last = _aware(db.scalar(
            select(func.max(NetworkAssessment.finished_at)).where(
                NetworkAssessment.scope_id == sc.id,
                NetworkAssessment.finished_at.is_not(None),
                NetworkAssessment.status == "completed",
            )
        ))
        state, days = _state(last, now)
        net_counts[state] += 1
        net_rows.append({
            "id": sc.id, "name": sc.description or sc.cidr or f"Scope #{sc.id}",
            "cidr": sc.cidr, "last_assessment": last.isoformat() if last else None,
            "days_ago": days, "state": state,
        })
    net_rows.sort(key=lambda r: (r["state"] != "never", r["days_ago"] if r["days_ago"] is not None else 1e9), reverse=True)
    net_total = len(scopes)
    net_cov = round(100 * net_counts["current"] / net_total) if net_total else 0

    # ---- Assets ----
    asset_total = db.scalar(select(func.count(Asset.id))) or 0
    asset_stale = db.scalar(
        select(func.count(Asset.id)).where(Asset.last_seen < cutoff)
    ) or 0
    assets_with_findings = db.scalar(
        select(func.count(func.distinct(Finding.asset_id))).where(Finding.asset_id.is_not(None))
    ) or 0
    assets_with_cves = db.scalar(
        select(func.count(func.distinct(AssetIntelMatch.asset_id)))
    ) or 0

    denom = web_total + net_total
    overall = round(100 * (web_counts["current"] + net_counts["current"]) / denom) if denom else 0

    return {
        "generated_at": now.isoformat(),
        "stale_days": STALE_DAYS,
        "overall_coverage_pct": overall,
        "web": {
            "groups_total": web_total, "current": web_counts["current"],
            "stale": web_counts["stale"], "never": web_counts["never"],
            "coverage_pct": web_cov, "groups": web_rows,
        },
        "network": {
            "scopes_total": net_total, "current": net_counts["current"],
            "stale": net_counts["stale"], "never": net_counts["never"],
            "coverage_pct": net_cov, "scopes": net_rows,
        },
        "assets": {
            "total": asset_total, "stale": asset_stale,
            "with_findings": assets_with_findings, "with_cves": assets_with_cves,
        },
    }
