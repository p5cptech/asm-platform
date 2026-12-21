"""New-CVE replay.

Re-runs the CVE correlation engines against the EXISTING inventory (web asset
services/technologies and network-device services) without re-scanning anything.
When the NVD/KEV/EPSS catalogue has grown since the last run, previously-known
assets can suddenly match newly-published CVEs - this surfaces them.

Newly-surfaced matches are detected by capturing a timestamp before correlation
and selecting the match rows created at/after it. The result feeds both the
"New since last replay" UI and (later) notifications.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import (
    Asset,
    AssetIntelMatch,
    NetworkDevice,
    NetworkDeviceCve,
    Vulnerability,
)
from .inventory_cve import correlate_inventory
from .network_cve import correlate_network_devices


def replay_cve_matches(db: Session, include_network: bool = True) -> dict:
    start = datetime.now(timezone.utc)

    web_stats = correlate_inventory(db)
    net_stats = (
        correlate_network_devices(db)
        if include_network
        else {"matches_added": 0, "devices_reviewed": 0}
    )

    new_items: list[dict] = []

    # Newly-created web asset <-> CVE links.
    for m in db.scalars(
        select(AssetIntelMatch).where(AssetIntelMatch.first_seen >= start)
    ).all():
        v = db.get(Vulnerability, m.vulnerability_id)
        a = db.get(Asset, m.asset_id)
        if not v or not a:
            continue
        new_items.append({
            "kind": "web",
            "asset": a.value,
            "ip_address": a.ip_address or "",
            "cve_id": v.canonical_id,
            "title": (v.title or "")[:200],
            "severity": v.cvss_severity or "unknown",
            "cvss_score": v.cvss_score,
            "epss_score": v.epss_score,
            "is_kev": bool(v.is_kev),
            "exploit_available": bool(v.exploit_available),
            "published_at": v.published_at.isoformat() if v.published_at else None,
        })

    # Newly-created network device <-> CVE links.
    if include_network:
        for c in db.scalars(
            select(NetworkDeviceCve).where(NetworkDeviceCve.first_seen >= start)
        ).all():
            d = db.get(NetworkDevice, c.device_id)
            new_items.append({
                "kind": "network",
                "asset": (d.hostname or d.ip_address) if d else c.cve_id,
                "ip_address": d.ip_address if d else "",
                "cve_id": c.cve_id,
                "title": (c.title or "")[:200],
                "severity": c.severity or "unknown",
                "cvss_score": c.cvss_score,
                "epss_score": c.epss_score,
                "is_kev": bool(c.is_kev),
                "exploit_available": bool(c.exploit_available),
                "published_at": None,
            })

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    new_items.sort(
        key=lambda x: (
            not x["is_kev"],
            sev_rank.get(x["severity"], 5),
            -(x["cvss_score"] or 0),
        )
    )

    unique_new = {x["cve_id"] for x in new_items}
    summary = {
        "ran_at": start.isoformat(),
        "assets_reviewed": web_stats.get("assets_reviewed", 0),
        "devices_reviewed": net_stats.get("devices_reviewed", 0),
        "new_matches": len(new_items),
        "new_unique_cves": len(unique_new),
        "new_kev": sum(1 for x in new_items if x["is_kev"]),
        "new_exploit": sum(1 for x in new_items if x["exploit_available"]),
        "new_critical": sum(1 for x in new_items if x["severity"] == "critical"),
        "web_added": web_stats.get("matches_added", 0),
        "network_added": net_stats.get("matches_added", 0),
    }
    return {"summary": summary, "new_cves": new_items}
