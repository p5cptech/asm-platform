"""Unified asset-risk prioritization ("Fix these first").

Aggregates the CVEs already detected across the attack surface - web assets
(``AssetIntelMatch`` -> ``Vulnerability``) and network devices
(``NetworkDeviceCve``) - into a single, explainable risk score per asset so
operators can triage by real-world exploitability instead of raw CVE counts.

Score (0-100) blends: worst CVSS, CISA KEV membership, EPSS probability, public
exploit availability and exposure, then scales by asset criticality. Every row
carries the human-readable factors behind its score.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import (
    Asset,
    AssetGroup,
    AssetGroupMembership,
    AssetIntelMatch,
    NetworkDevice,
    NetworkDeviceCve,
    Vulnerability,
)

CRITICALITY_WEIGHT = {
    "critical": 1.30,
    "high": 1.15,
    "medium": 1.0,
    "low": 0.85,
    "informational": 0.80,
}
_CRIT_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
# Matches an operator has already triaged away should not drive priority.
_DISMISSED = {"resolved", "false_positive", "accepted_risk"}


def _band(score: float) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def _score(max_cvss: float, has_kev: bool, max_epss: float, has_exploit: bool,
           exposure_boost: float, criticality: str) -> tuple[int, list[str]]:
    factors: list[str] = []
    base = (max_cvss or 0) * 8  # 0-80
    raw = base
    if has_kev:
        raw += 18
        factors.append("CISA KEV listed")
    if max_epss:
        raw += max_epss * 12  # 0-12
        if max_epss >= 0.5:
            factors.append(f"high EPSS {round(max_epss * 100)}%")
    if has_exploit:
        raw += 8
        factors.append("public exploit")
    raw += exposure_boost
    weight = CRITICALITY_WEIGHT.get(criticality, 1.0)
    score = min(100, raw) * weight
    score = int(round(min(100, score)))
    if max_cvss >= 9:
        factors.insert(0, f"critical CVSS {max_cvss}")
    elif max_cvss >= 7:
        factors.insert(0, f"high CVSS {max_cvss}")
    if weight > 1.0:
        factors.append(f"{criticality} asset")
    return score, factors


def _asset_criticality(db: Session, asset_id: int) -> str:
    rows = db.scalars(
        select(AssetGroup.criticality)
        .join(AssetGroupMembership, AssetGroupMembership.group_id == AssetGroup.id)
        .where(AssetGroupMembership.asset_id == asset_id)
    ).all()
    best = "medium"
    for c in rows:
        if _CRIT_RANK.get(c, 2) > _CRIT_RANK.get(best, 2):
            best = c
    return best


def _cve_brief(cve_id, title, severity, cvss, is_kev, exploit, epss) -> dict:
    return {
        "cve_id": cve_id, "title": (title or "")[:200], "severity": severity or "unknown",
        "cvss_score": cvss, "is_kev": bool(is_kev), "exploit_available": bool(exploit),
        "epss_score": epss,
    }


def compute_prioritization(db: Session, limit: int = 200) -> dict:
    items: list[dict] = []

    # ---- Web assets: AssetIntelMatch -> Vulnerability ----
    matches = db.scalars(
        select(AssetIntelMatch).where(~AssetIntelMatch.status.in_(_DISMISSED))
    ).all()
    by_asset: dict[int, list[AssetIntelMatch]] = {}
    for m in matches:
        by_asset.setdefault(m.asset_id, []).append(m)
    for asset_id, ms in by_asset.items():
        asset = db.get(Asset, asset_id)
        if not asset:
            continue
        vulns = [(m, db.get(Vulnerability, m.vulnerability_id)) for m in ms]
        vulns = [(m, v) for m, v in vulns if v]
        if not vulns:
            continue
        max_cvss = max((v.cvss_score or 0) for _, v in vulns)
        max_epss = max((v.epss_score or 0) for _, v in vulns)
        has_kev = any(v.is_kev for _, v in vulns)
        has_exploit = any(v.exploit_available for _, v in vulns)
        crit = _asset_criticality(db, asset_id)
        exposure = "internet-facing" if asset.http_status else "resolvable"
        exposure_boost = 10 if asset.http_status else 4
        score, factors = _score(max_cvss, has_kev, max_epss, has_exploit, exposure_boost, crit)
        if exposure == "internet-facing":
            factors.append("internet-facing")
        tops = sorted(
            vulns,
            key=lambda mv: (mv[1].is_kev, mv[1].cvss_score or 0, mv[1].epss_score or 0),
            reverse=True,
        )[:5]
        items.append({
            "kind": "web", "asset_id": asset_id, "device_id": None,
            "name": asset.value, "ip_address": asset.ip_address or "",
            "criticality": crit, "exposure": exposure,
            "risk_score": score, "priority": _band(score),
            "cve_count": len(vulns), "kev": sum(1 for _, v in vulns if v.is_kev),
            "exploit": sum(1 for _, v in vulns if v.exploit_available),
            "max_cvss": round(max_cvss, 1), "max_epss": round(max_epss, 4),
            "factors": factors,
            "top_cves": [
                _cve_brief(v.canonical_id, v.title, v.cvss_severity, v.cvss_score, v.is_kev, v.exploit_available, v.epss_score)
                for _, v in tops
            ],
        })

    # ---- Network devices: NetworkDeviceCve ----
    net = db.scalars(select(NetworkDeviceCve).where(~NetworkDeviceCve.status.in_(_DISMISSED))).all()
    by_device: dict[int, list[NetworkDeviceCve]] = {}
    for c in net:
        by_device.setdefault(c.device_id, []).append(c)
    for device_id, cs in by_device.items():
        device = db.get(NetworkDevice, device_id)
        if not device:
            continue
        # Dedupe to unique CVEs per device.
        uniq: dict[str, NetworkDeviceCve] = {}
        for c in cs:
            cur = uniq.get(c.cve_id)
            if cur is None or (c.cvss_score or 0) > (cur.cvss_score or 0):
                uniq[c.cve_id] = c
        cves = list(uniq.values())
        max_cvss = max((c.cvss_score or 0) for c in cves)
        max_epss = max((c.epss_score or 0) for c in cves)
        has_kev = any(c.is_kev for c in cves)
        has_exploit = any(c.exploit_available for c in cves)
        score, factors = _score(max_cvss, has_kev, max_epss, has_exploit, 6, "medium")
        factors.append("internal network")
        tops = sorted(cves, key=lambda c: (c.is_kev, c.cvss_score or 0, c.epss_score or 0), reverse=True)[:5]
        items.append({
            "kind": "network", "asset_id": None, "device_id": device_id,
            "name": device.hostname or device.ip_address, "ip_address": device.ip_address,
            "criticality": "medium", "exposure": "internal network",
            "risk_score": score, "priority": _band(score),
            "cve_count": len(cves), "kev": sum(1 for c in cves if c.is_kev),
            "exploit": sum(1 for c in cves if c.exploit_available),
            "max_cvss": round(max_cvss, 1), "max_epss": round(max_epss, 4),
            "factors": factors,
            "top_cves": [
                _cve_brief(c.cve_id, c.title, c.severity, c.cvss_score, c.is_kev, c.exploit_available, c.epss_score)
                for c in tops
            ],
        })

    items.sort(key=lambda x: x["risk_score"], reverse=True)
    unique_cves = set()
    for it in items:
        unique_cves.update(c["cve_id"] for c in it["top_cves"])
    summary = {
        "total_assets": len(items),
        "critical": sum(1 for x in items if x["priority"] == "critical"),
        "high": sum(1 for x in items if x["priority"] == "high"),
        "kev_assets": sum(1 for x in items if x["kev"] > 0),
        "exploit_assets": sum(1 for x in items if x["exploit"] > 0),
        "internet_facing": sum(1 for x in items if x["exposure"] == "internet-facing"),
    }
    return {"summary": summary, "items": items[:limit]}
