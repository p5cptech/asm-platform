import re
from datetime import datetime, timezone
from sqlalchemy import String, select
from sqlalchemy.orm import Session
from ..models import Asset, AssetGroupMembership, AssetIntelMatch, Vulnerability, Technology, Service


def _norm_token(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def _version_tuple(value: str):
    parts = re.findall(r"\d+|[a-zA-Z]+", value or "")
    return tuple((0, int(p)) if p.isdigit() else (1, p.lower()) for p in parts)


def _version_in_range(version: str, match: dict, exact_version: str = "*") -> bool:
    if not version or version in ("*", "-", "unknown"):
        return False
    current = _version_tuple(version)
    if not current:
        return False
    if exact_version not in ("*", "-", "") and current != _version_tuple(exact_version):
        return False
    checks = [
        ("versionStartIncluding", lambda a, b: a >= b),
        ("versionStartExcluding", lambda a, b: a > b),
        ("versionEndIncluding", lambda a, b: a <= b),
        ("versionEndExcluding", lambda a, b: a < b),
    ]
    for key, comparator in checks:
        boundary = match.get(key)
        if boundary and not comparator(current, _version_tuple(boundary)):
            return False
    return True


def _parse_cpe(criteria: str):
    parts = (criteria or "").split(":")
    if len(parts) < 6 or not parts[0].startswith("cpe"):
        return None
    return {"part": parts[2], "vendor": parts[3], "product": parts[4], "version": parts[5]}


def correlate_asset_inventory(db: Session) -> dict:
    """Correlate every asset's Services + Technologies with the CVE catalogue."""
    from .inventory_cve import correlate_inventory  # lazy: inventory_cve imports this module
    return correlate_inventory(db)


def legacy_correlate_asset_inventory(db: Session) -> dict:
    """Previous full-catalogue implementation (kept for reference/testing)."""
    from .tech_cve import PRODUCT_CPE_ALIASES  # lazy: tech_cve imports this module
    assets = db.scalars(select(Asset)).all()
    vulns = db.scalars(select(Vulnerability).where(Vulnerability.cpe_matches.cast(String) != "[]")).all()
    added = updated = 0
    for asset in assets:
        techs = db.scalars(select(Technology).where(Technology.asset_id == asset.id)).all()
        services = db.scalars(select(Service).where(Service.asset_id == asset.id)).all()
        candidates = []
        for tech in techs:
            candidates.append((tech.vendor, tech.product, tech.version, tech.confidence, {"technology_id": tech.id, **(tech.evidence or {})}))
        for service in services:
            product = service.product or service.service_name
            if product and product != "unknown":
                candidates.append(("", product, service.version, "potential", {"service_id": service.id, **(service.evidence or {})}))
        if not candidates:
            continue
        for vuln in vulns:
            matched_evidence = None
            for cpe_match in (vuln.cpe_matches or []):
                cpe = _parse_cpe(cpe_match.get("criteria", ""))
                if not cpe:
                    continue
                cpe_vendor = _norm_token(cpe["vendor"])
                cpe_product = _norm_token(cpe["product"])
                for vendor, product, version, confidence, evidence in candidates:
                    product_norm = _norm_token(product)
                    vendor_norm = _norm_token(vendor)
                    observed = f"{vendor_norm}{product_norm}"
                    aliases = {
                        "apachehttpd": ("apache", "httpserver"),
                        "apache": ("apache", "httpserver"),
                        "nginx": ("nginx", "nginx"),
                        "openssh": ("openbsd", "openssh"),
                        "microsoftiis": ("microsoft", "internetinformationserver"),
                        "iis": ("microsoft", "internetinformationserver"),
                        "mysql": ("oracle", "mysql"),
                        "postgresql": ("postgresql", "postgresql"),
                    }
                    alias_pair = aliases.get(product_norm) or aliases.get(observed)
                    # NVD renamed vendors over time (nginx -> f5:nginx); accept any known CPE pair.
                    known_pair = any(_norm_token(v) == cpe_vendor and _norm_token(p) == cpe_product for v, p in PRODUCT_CPE_ALIASES.get(product_norm, []))
                    product_match = known_pair or product_norm in (cpe_product, cpe_vendor + cpe_product) or (cpe_product and cpe_product in product_norm) or (alias_pair is not None and alias_pair[1] == cpe_product and (not vendor_norm or alias_pair[0] == cpe_vendor))
                    if not product_match:
                        continue
                    if not known_pair and cpe_vendor not in ("*", "-", vendor_norm) and vendor_norm and cpe_vendor != vendor_norm and not (alias_pair and alias_pair[0] == cpe_vendor):
                        continue
                    if not _version_in_range(version, cpe_match, cpe.get("version", "*")):
                        continue
                    matched_evidence = {"cpe": cpe_match.get("criteria"), "observed_product": product, "observed_vendor": vendor, "observed_version": version, "source_evidence": evidence}
                    break
                if matched_evidence:
                    break
            if not matched_evidence:
                continue
            match = db.scalar(select(AssetIntelMatch).where(AssetIntelMatch.asset_id == asset.id, AssetIntelMatch.vulnerability_id == vuln.id))
            if match is None:
                match = AssetIntelMatch(asset_id=asset.id, vulnerability_id=vuln.id)
                db.add(match)
                added += 1
            else:
                updated += 1
            match.confidence = "probable" if matched_evidence.get("observed_version") else "potential"
            match.status = "needs_validation"
            match.match_reason = "Observed product/version matched an NVD affected CPE range; analyst validation is required."
            match.evidence = matched_evidence
            match.last_seen = datetime.now(timezone.utc)
            # Transparent prioritization: combine KEV, CVSS, EPSS, exposure, and match confidence.
            if vuln.is_kev and asset.status == "http_live":
                match.priority = "critical"
            elif vuln.is_kev or (vuln.cvss_score or 0) >= 9 or (vuln.exploit_available and (vuln.cvss_score or 0) >= 7):
                match.priority = "high"
            elif (vuln.epss_score or 0) >= 0.5 or (vuln.cvss_score or 0) >= 7:
                match.priority = "medium"
            else:
                match.priority = "low"
    db.commit()
    return {"matches_added": added, "matches_updated": updated, "assets_reviewed": len(assets), "vulnerabilities_reviewed": len(vulns)}
