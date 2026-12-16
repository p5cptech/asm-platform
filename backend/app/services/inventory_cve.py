"""Derive vulnerabilities from each asset's Services and Technologies.

For every asset (optionally limited to one Asset Group) the observed
product/version pairs from Nmap services and technology fingerprints are
matched against the NVD affected-CPE ranges in the local Threat Hunt
catalogue. Results are stored as ``AssetIntelMatch`` rows so the
Vulnerabilities view, reports and asset details all read the same data.

Performance: one catalogue scan per distinct CPE product for the whole run
(instead of loading the full 440k-row catalogue into memory).
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import String, or_, select
from sqlalchemy.orm import Session

from ..models import Asset, AssetGroupMembership, AssetIntelMatch, Service, Technology, Vulnerability
from .correlation import _parse_cpe, _version_in_range
from .tech_cve import _affects_branch, clean_version, resolve_cpe_pairs
from .tech_dedupe import canonical_technology_name, technology_key
from .technology import is_displayable_technology


def _priority(vuln: Vulnerability, asset: Asset) -> str:
    if vuln.is_kev and asset.status == "http_live":
        return "critical"
    if vuln.is_kev or (vuln.cvss_score or 0) >= 9 or (vuln.exploit_available and (vuln.cvss_score or 0) >= 7):
        return "high"
    if (vuln.epss_score or 0) >= 0.5 or (vuln.cvss_score or 0) >= 7:
        return "medium"
    return "low"


def _observations(db: Session, asset: Asset) -> list[dict]:
    """Unique product/version observations for one asset (services + technologies)."""
    seen: dict[tuple[str, str], dict] = {}
    for svc in db.scalars(select(Service).where(Service.asset_id == asset.id)).all():
        version = clean_version(svc.version or "")
        if not svc.product or not version:
            continue
        key = (technology_key(svc.product), version)
        seen.setdefault(key, {"product": canonical_technology_name(svc.product), "raw_product": svc.product, "version": version, "raw_version": svc.version,
                              "source": "service", "detail": f"{svc.port}/{svc.protocol} {svc.service_name}".strip(), "service_id": svc.id})
    for tech in db.scalars(select(Technology).where(Technology.asset_id == asset.id)).all():
        version = clean_version(tech.version or "")
        if not tech.product or not version or not is_displayable_technology(tech.vendor, tech.product, tech.version):
            continue
        key = (technology_key(tech.product), version)
        seen.setdefault(key, {"product": canonical_technology_name(tech.product), "raw_product": tech.product, "vendor": tech.vendor, "version": version,
                              "raw_version": tech.version, "source": "technology", "detail": (tech.evidence or {}).get("source", "fingerprint"), "technology_id": tech.id})
    return list(seen.values())


def _match(vuln: Vulnerability, pair_set: set[tuple[str, str]], version: str):
    mode = "branch" if version.count(".") <= 1 else "exact"
    for cpe_match in vuln.cpe_matches or []:
        cpe = _parse_cpe(cpe_match.get("criteria", ""))
        if not cpe or (cpe["vendor"], cpe["product"]) not in pair_set:
            continue
        if mode == "branch":
            if _affects_branch(cpe_match, cpe.get("version", "*"), version):
                return cpe_match
        elif _version_in_range(version, cpe_match, cpe.get("version", "*")):
            return cpe_match
    return None


def correlate_inventory(db: Session, group_id: int | None = None, asset_ids: list[int] | None = None) -> dict:
    stmt = select(Asset)
    if group_id is not None:
        stmt = stmt.join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id).where(AssetGroupMembership.group_id == group_id)
    if asset_ids:
        stmt = stmt.where(Asset.id.in_(asset_ids))
    assets = db.scalars(stmt).all()
    per_asset = {asset.id: _observations(db, asset) for asset in assets}
    # product -> CPE (vendor, product) pairs
    pairs_by_product: dict[str, set[tuple[str, str]]] = {}
    for obs_list in per_asset.values():
        for obs in obs_list:
            pairs_by_product.setdefault(obs["product"], set(resolve_cpe_pairs(obs["product"], obs.get("vendor", ""))))
    cpe_products = sorted({p for pairs in pairs_by_product.values() for _, p in pairs})
    candidates: list[Vulnerability] = []
    if cpe_products:
        clauses = [Vulnerability.cpe_matches.cast(String).ilike(f"%:{p}:%") for p in cpe_products]
        candidates = db.scalars(select(Vulnerability).where(or_(*clauses))).all()
    by_cpe_product: dict[str, list[Vulnerability]] = {}
    for vuln in candidates:
        for prod in {(_parse_cpe(m.get("criteria", "")) or {}).get("product") for m in vuln.cpe_matches or []}:
            if prod:
                by_cpe_product.setdefault(prod, []).append(vuln)

    cache: dict[tuple[str, str], list[tuple[Vulnerability, dict]]] = {}
    added = updated = removed = 0
    now = datetime.now(timezone.utc)
    observations_total = 0
    for asset in assets:
        keep_ids: set[int] = set()
        existing = {m.vulnerability_id: m for m in db.scalars(select(AssetIntelMatch).where(AssetIntelMatch.asset_id == asset.id)).all()}
        for obs in per_asset[asset.id]:
            observations_total += 1
            ckey = (obs["product"], obs["version"])
            if ckey not in cache:
                pair_set = pairs_by_product[obs["product"]]
                pool = {v.id: v for p in {p for _, p in pair_set} for v in by_cpe_product.get(p, [])}
                hits = []
                for vuln in pool.values():
                    cpe_match = _match(vuln, pair_set, obs["version"])
                    if cpe_match:
                        hits.append((vuln, cpe_match))
                cache[ckey] = hits
            for vuln, cpe_match in cache[ckey]:
                if vuln.id in keep_ids:
                    continue
                keep_ids.add(vuln.id)
                match = existing.get(vuln.id)
                if match is None:
                    match = AssetIntelMatch(asset_id=asset.id, vulnerability_id=vuln.id, status="needs_validation", first_seen=now)
                    db.add(match)
                    added += 1
                else:
                    updated += 1
                match.confidence = "probable" if obs["version"].count(".") >= 2 else "potential"
                match.match_reason = f"{obs['product']} {obs['version']} observed in {obs['source']} ({obs['detail']}) is inside an NVD affected CPE range; analyst validation required."
                match.evidence = {
                    "cpe": cpe_match.get("criteria"),
                    "affected_range": {k: cpe_match.get(k) for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding") if cpe_match.get(k)},
                    "observed_product": obs["product"], "observed_raw_product": obs["raw_product"],
                    "observed_version": obs["version"], "observed_raw_version": obs["raw_version"],
                    "observed_vendor": obs.get("vendor", ""),
                    "source": obs["source"], "source_detail": obs["detail"],
                    "service_id": obs.get("service_id"), "technology_id": obs.get("technology_id"),
                }
                match.priority = _priority(vuln, asset)
                match.last_seen = now
        # Remove auto-generated matches that no longer correspond to any observation;
        # rows an analyst has triaged (status changed) are preserved.
        for stale in existing.values():
            if stale.status == "needs_validation" and stale.vulnerability_id not in keep_ids:
                db.delete(stale)
                removed += 1
    db.commit()
    return {
        "assets_reviewed": len(assets), "observations": observations_total,
        "products": sorted(pairs_by_product), "catalogue_candidates": len(candidates),
        "matches_added": added, "matches_updated": updated, "matches_removed": removed,
    }
