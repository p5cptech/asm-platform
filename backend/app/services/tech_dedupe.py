"""Canonical technology names and per-host de-duplication.

Different fingerprinters name the same product differently (WhatWeb "Apache",
Nmap "Apache httpd"; Nmap "Dovecot imapd" / "Dovecot pop3d"). The inventory
shows ONE technology per host per canonical product.
"""
import re

_CANONICAL_ALIASES = {
    "apache": "Apache", "apachehttpd": "Apache", "apachehttpserver": "Apache", "httpd": "Apache",
    "apachetomcat": "Apache Tomcat", "tomcat": "Apache Tomcat",
    "microsoftiis": "Microsoft IIS", "microsoftiishttpd": "Microsoft IIS", "iis": "Microsoft IIS",
    "nginx": "nginx", "openresty": "OpenResty", "litespeed": "LiteSpeed", "litespeedhttpd": "LiteSpeed",
    "eximsmtpd": "Exim", "exim": "Exim", "postfixsmtpd": "Postfix", "postfix": "Postfix",
    "dovecotimapd": "Dovecot", "dovecotpop3d": "Dovecot", "dovecot": "Dovecot",
    "pureftpd": "Pure-FTPd", "proftpd": "ProFTPD", "vsftpd": "vsftpd",
    "openssh": "OpenSSH", "mysql": "MySQL", "mariadb": "MariaDB", "postgresql": "PostgreSQL",
    "php": "PHP", "jquery": "jQuery", "bootstrap": "Bootstrap", "wordpress": "WordPress",
    "cpanel": "cPanel", "cpanelhttpd": "cPanel", "cpanelhttpdunrestricted": "cPanel",
}
_DAEMON_SUFFIX = re.compile(r"\s+(httpd|smtpd|imapd|pop3d|ftpd|ntpd|named)$", re.IGNORECASE)
# WhatWeb plugins that describe page features, not software.
_NON_TECH_PLUGINS = {
    "metarefreshredirect", "passwordfield", "title", "html5", "script", "email", "frame", "cookies",
    "redirectlocation", "metagenerator", "metaauthor", "opengraphprotocol", "country", "ip", "httpserver",
    "xuacompatible", "xpoweredby", "uncommonheaders", "strictransportsecurity", "strict", "object", "via",
}
_CONFIDENCE_RANK = {"confirmed": 0, "probable": 1, "observed": 2, "potential": 3}


def _key(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def canonical_technology_name(product: str) -> str:
    name = re.sub(r"\s+", " ", str(product or "")).strip()
    if _key(name) in _CANONICAL_ALIASES:
        return _CANONICAL_ALIASES[_key(name)]
    stripped = _DAEMON_SUFFIX.sub("", name).strip()
    return _CANONICAL_ALIASES.get(_key(stripped), stripped or name)


def technology_key(product: str) -> str:
    return _key(canonical_technology_name(product))


def is_service_label(product: str, version: str, service_names: set[str]) -> bool:
    """Nmap sometimes reports a bare service name (``infowave``, ``radsec``) as a product."""
    key = _key(product)
    return bool(key) and not (version or "").strip() and key in service_names


def dedupe_technologies(rows: list[dict], service_names=None) -> list[dict]:
    """Merge rows describing the same canonical product on one host.

    Keeps the most specific version, the strongest confidence and the union of
    sources; drops bare Nmap service labels.
    """
    names = {_key(s) for s in (service_names or ()) if s}
    merged: dict[str, dict] = {}
    for row in rows:
        product = row.get("product") or row.get("vendor") or ""
        version = (row.get("version") or "").strip()
        if is_service_label(product, version, names) or _key(product) in _NON_TECH_PLUGINS:
            continue
        key = technology_key(product)
        if not key:
            continue
        current = merged.get(key)
        if current is None:
            item = dict(row)
            item["product"] = canonical_technology_name(product)
            item["raw_names"] = [product]
            item["sources"] = [row.get("source") or "unknown"]
            item["duplicates_merged"] = 0
            merged[key] = item
            continue
        current["duplicates_merged"] += 1
        if product not in current["raw_names"]:
            current["raw_names"].append(product)
        source = row.get("source") or "unknown"
        if source not in current["sources"]:
            current["sources"].append(source)
        if len(version) > len((current.get("version") or "").strip()):
            current["version"] = version
            current["evidence"] = row.get("evidence", current.get("evidence"))
        if _CONFIDENCE_RANK.get(row.get("confidence") or "", 9) < _CONFIDENCE_RANK.get(current.get("confidence") or "", 9):
            current["confidence"] = row.get("confidence")
        if not current.get("vendor") and row.get("vendor"):
            current["vendor"] = row["vendor"]
    for item in merged.values():
        item["source"] = ", ".join(item["sources"])
    return sorted(merged.values(), key=lambda r: r["product"].lower())
