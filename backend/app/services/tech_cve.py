"""Technology/version → CVE lookup against the local Threat Hunt catalogue.

The NVD CPE dictionary uses vendor/product names that differ from what HTTP
fingerprinters report (``nginx`` is ``f5:nginx`` since 2022, Apache httpd is
``apache:http_server``...). This module maps observed names to CPE pairs and
evaluates both exact CPE versions and version ranges.

Two version modes are supported:
* exact  – ``1.17.3`` must fall in the affected range (same rules as correlation)
* branch – ``5.3`` means "any 5.3.x release"; a CVE matches when any release in
  that branch is affected. This is what an analyst usually means when a banner
  only exposes a major.minor version (e.g. ``X-Powered-By: PHP/5.3``).
"""
from __future__ import annotations

import re
from sqlalchemy import select, String, or_
from sqlalchemy.orm import Session

from ..models import Vulnerability
from .correlation import _version_tuple, _parse_cpe, _version_in_range

# observed (normalised) product -> list of (cpe_vendor, cpe_product)
PRODUCT_CPE_ALIASES: dict[str, list[tuple[str, str]]] = {
    # Current NVD records distinguish the open-source server from other F5
    # products as f5:nginx_open_source. Keep legacy CPE aliases for older data.
    "nginx": [("f5", "nginx"), ("f5", "nginx_open_source"), ("nginx", "nginx"), ("igor_sysoev", "nginx")],
    "php": [("php", "php")],
    "apache": [("apache", "http_server")],
    "apachehttpd": [("apache", "http_server")],
    "apachehttpserver": [("apache", "http_server")],
    "httpd": [("apache", "http_server")],
    "httpserver": [("apache", "http_server")],
    "tomcat": [("apache", "tomcat")],
    "apachetomcat": [("apache", "tomcat")],
    "iis": [("microsoft", "internet_information_services"), ("microsoft", "iis")],
    "microsoftiis": [("microsoft", "internet_information_services"), ("microsoft", "iis")],
    "openssh": [("openbsd", "openssh")],
    "openssl": [("openssl", "openssl")],
    "mysql": [("oracle", "mysql"), ("mysql", "mysql")],
    "mariadb": [("mariadb", "mariadb")],
    "postgresql": [("postgresql", "postgresql")],
    "wordpress": [("wordpress", "wordpress")],
    "drupal": [("drupal", "drupal")],
    "joomla": [("joomla", "joomla\\!"), ("joomla", "joomla")],
    "jquery": [("jquery", "jquery")],
    "jqueryui": [("jquery", "jquery_ui")],
    "bootstrap": [("getbootstrap", "bootstrap")],
    "laravel": [("laravel", "framework"), ("laravel", "laravel")],
    "express": [("expressjs", "express"), ("openjsf", "express")],
    "nodejs": [("nodejs", "node.js")],
    "node": [("nodejs", "node.js")],
    "lighttpd": [("lighttpd", "lighttpd")],
    "exim": [("exim", "exim")],
    "postfix": [("postfix", "postfix")],
    "vsftpd": [("vsftpd_project", "vsftpd"), ("beasts", "vsftpd")],
    "proftpd": [("proftpd", "proftpd")],
    "redis": [("redis", "redis")],
    "grafana": [("grafana", "grafana")],
    "jenkins": [("jenkins", "jenkins")],
    "gitlab": [("gitlab", "gitlab")],
    "varnish": [("varnish-cache", "varnish"), ("varnish-software", "varnish_cache")],
    "aspnet": [("microsoft", "asp.net")],
    "python": [("python", "python")],
    "django": [("djangoproject", "django")],
    "react": [("facebook", "react")],
    "angular": [("angular", "angular")],
    "angularjs": [("angularjs", "angular.js")],
    "vue": [("vuejs", "vue.js")],
    "vuejs": [("vuejs", "vue.js")],
}


def _norm(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def resolve_cpe_pairs(product: str, vendor: str = "") -> list[tuple[str, str]]:
    key = _norm(product)
    pairs = list(PRODUCT_CPE_ALIASES.get(key) or PRODUCT_CPE_ALIASES.get(_norm(vendor) + key) or [])
    if not pairs and key:
        cpe_product = re.sub(r"[^a-z0-9._-]+", "_", (product or "").strip().lower())
        cpe_vendor = re.sub(r"[^a-z0-9._-]+", "_", (vendor or "").strip().lower()) or "*"
        pairs = [(cpe_vendor, cpe_product)]
    return pairs


def clean_version(version: str) -> str:
    match = re.search(r"\d+(?:\.\d+)*(?:[a-z]\d*)?", version or "", flags=re.IGNORECASE)
    return match.group(0) if match else ""


def _affects_branch(match: dict, cpe_version: str, branch: str) -> bool:
    """True when any release inside ``branch`` (e.g. 5.3 → 5.3.x) is affected."""
    b = _version_tuple(branch)
    if not b:
        return False
    lo, hi = b, b + ((0, 10 ** 9),)
    if cpe_version not in ("*", "-", ""):
        return _version_tuple(cpe_version)[: len(b)] == b
    keys = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
    s_inc, s_exc, e_inc, e_exc = (match.get(k) for k in keys)
    if not any((s_inc, s_exc, e_inc, e_exc)):
        return False  # "all versions" wildcards are too broad to attribute
    if s_inc and _version_tuple(s_inc) > hi:
        return False
    if s_exc and _version_tuple(s_exc) >= hi:
        return False
    if e_inc and _version_tuple(e_inc) < lo:
        return False
    if e_exc and _version_tuple(e_exc) <= lo:
        return False
    return True


def lookup_technology_cves(db: Session, product: str, version: str = "", vendor: str = "", mode: str = "auto", limit: int = 500) -> dict:
    product = (product or "").strip()
    if not product:
        raise ValueError("product is required")
    version = clean_version(version)
    if mode == "auto":
        mode = "branch" if version and version.count(".") <= 1 else "exact"
    pairs = resolve_cpe_pairs(product, vendor)
    # One text scan per distinct CPE product; vendor is checked precisely below.
    clauses = [Vulnerability.cpe_matches.cast(String).ilike(f"%:{p}:%") for p in sorted({p for _, p in pairs})]
    rows = db.scalars(select(Vulnerability).where(or_(*clauses))).all() if clauses else []
    pair_set = {(v, p) for v, p in pairs}
    hits = []
    for vuln in rows:
        matched_cpe = None
        for cpe_match in vuln.cpe_matches or []:
            cpe = _parse_cpe(cpe_match.get("criteria", ""))
            if not cpe:
                continue
            if (cpe["vendor"], cpe["product"]) not in pair_set and not any(v == "*" and p == cpe["product"] for v, p in pair_set):
                continue
            if not version:
                matched_cpe = cpe_match
            elif mode == "branch":
                if _affects_branch(cpe_match, cpe.get("version", "*"), version):
                    matched_cpe = cpe_match
            elif _version_in_range(version, cpe_match, cpe.get("version", "*")):
                matched_cpe = cpe_match
            if matched_cpe:
                break
        if matched_cpe:
            hits.append((vuln, matched_cpe))
    hits.sort(key=lambda item: (not item[0].is_kev, -(item[0].cvss_score or 0), item[0].canonical_id))
    severity: dict[str, int] = {}
    for vuln, _ in hits:
        severity[vuln.cvss_severity or "unknown"] = severity.get(vuln.cvss_severity or "unknown", 0) + 1
    items = [{
        "id": vuln.id,
        "canonical_id": vuln.canonical_id,
        "title": vuln.title,
        "description": (vuln.description or "")[:400],
        "cvss_score": vuln.cvss_score,
        "severity": vuln.cvss_severity,
        "is_kev": vuln.is_kev,
        "epss_score": vuln.epss_score,
        "exploit_available": vuln.exploit_available,
        "exploit_count": len(vuln.exploit_references or []),
        "published_at": vuln.published_at.isoformat() if vuln.published_at else None,
        "matched_cpe": cpe_match.get("criteria"),
        "affected_range": {k: cpe_match.get(k) for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding") if cpe_match.get(k)},
    } for vuln, cpe_match in hits[:limit]]
    return {
        "product": product,
        "vendor": vendor,
        "version": version,
        "mode": mode,
        "cpe_pairs": [f"{v}:{p}" for v, p in pairs],
        "total": len(hits),
        "returned": len(items),
        "severity": severity,
        "kev": sum(1 for v, _ in hits if v.is_kev),
        "exploit_available": sum(1 for v, _ in hits if v.exploit_available),
        "max_cvss": max((v.cvss_score or 0 for v, _ in hits), default=None),
        "items": items,
    }


_QUERY_RE = re.compile(r"^\s*([a-zA-Z][\w .+-]*?)[\s/:@-]+v?(\d+(?:\.\d+){0,3}[a-z]?\d*)\s*$")


def parse_product_version_query(q: str) -> tuple[str, str] | None:
    """Recognise free text like ``php 5.3``, ``nginx/1.17.10`` or ``Apache 2.4.49``."""
    match = _QUERY_RE.match(q or "")
    if not match:
        return None
    product = match.group(1).strip()
    if product.lower().startswith("cve"):
        return None
    return product, match.group(2)
