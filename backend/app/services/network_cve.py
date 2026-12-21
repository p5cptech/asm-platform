"""Correlate network-device services (Nmap product+version) with the Threat Hunt CVE catalogue.

This is the network-side counterpart of ``inventory_cve`` (which correlates web
Asset services/technologies). For every ``NetworkService`` that Nmap identified
with a product and version, the local NVD catalogue is queried for affected CVEs
and the matches are stored as ``NetworkDeviceCve`` rows so the Network → Threat
Hunt view, device details and reports all read the same data.

Only read operations against the catalogue are performed; nothing is sent to the
devices themselves (that already happened during the authorized Nmap scan).
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import NetworkDevice, NetworkDeviceCve, NetworkService, NetworkScope
from .tech_cve import clean_version, lookup_technology_cves

# Per service+version, cap how many CVEs we persist so a single ancient banner
# cannot write thousands of rows. The summary still reports the true total.
MAX_PER_SERVICE = 400


def _now():
    return datetime.now(timezone.utc)


def correlate_network_devices(db: Session, scope_id: int | None = None, device_ids: list[int] | None = None) -> dict:
    stmt = select(NetworkDevice)
    if scope_id is not None:
        stmt = stmt.where(NetworkDevice.scope_id == scope_id)
    if device_ids:
        stmt = stmt.where(NetworkDevice.id.in_(device_ids))
    devices = db.scalars(stmt).all()

    cache: dict[tuple[str, str], dict] = {}
    added = updated = removed = 0
    services_matched = 0
    kev_total = exploit_total = 0
    now = _now()

    for device in devices:
        services = db.scalars(select(NetworkService).where(NetworkService.device_id == device.id)).all()
        existing = {(m.cve_id, m.port): m for m in db.scalars(select(NetworkDeviceCve).where(NetworkDeviceCve.device_id == device.id)).all()}
        keep: set[tuple[str, str]] = set()
        for svc in services:
            product = (svc.product or "").strip()
            version = clean_version(svc.version or "")
            if not product or not version:
                continue
            port_label = f"{svc.port}/{svc.protocol}"
            ckey = (product.lower(), version)
            if ckey not in cache:
                try:
                    cache[ckey] = lookup_technology_cves(db, product, version, limit=MAX_PER_SERVICE)
                except Exception:
                    cache[ckey] = {"items": []}
            result = cache[ckey]
            if result.get("items"):
                services_matched += 1
            for item in result.get("items", []):
                cve_id = item.get("canonical_id")
                if not cve_id:
                    continue
                key = (cve_id, port_label)
                if key in keep:
                    continue
                keep.add(key)
                row = existing.get(key)
                if row is None:
                    row = NetworkDeviceCve(device_id=device.id, cve_id=cve_id, port=port_label, first_seen=now)
                    db.add(row)
                    added += 1
                else:
                    updated += 1
                row.product = product[:160]
                row.version = version[:160]
                row.service_name = (svc.service_name or "")[:100]
                row.severity = item.get("severity") or "unknown"
                row.cvss_score = item.get("cvss_score")
                row.epss_score = item.get("epss_score")
                row.is_kev = bool(item.get("is_kev"))
                row.exploit_available = bool(item.get("exploit_available"))
                row.title = (item.get("title") or "")[:2000]
                row.matched_cpe = (item.get("matched_cpe") or "")[:255]
                row.last_seen = now
                if row.is_kev:
                    kev_total += 1
                if row.exploit_available:
                    exploit_total += 1
        # Drop auto-generated matches that no longer correspond to an observed service.
        for (cve_id, port), row in existing.items():
            if (cve_id, port) not in keep and row.status in ("needs_validation", "open"):
                db.delete(row)
                removed += 1

    db.commit()
    return {
        "devices_reviewed": len(devices),
        "services_matched": services_matched,
        "matches_added": added,
        "matches_updated": updated,
        "matches_removed": removed,
        "kev": kev_total,
        "exploit_available": exploit_total,
    }
