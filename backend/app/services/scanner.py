import hashlib
import gzip
import ipaddress
import json
import os
import re
import difflib
import shutil
import subprocess
import tempfile
import time
import queue
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, urljoin, unquote
from html.parser import HTMLParser
from xml.etree import ElementTree
from sqlalchemy import select, text, func, desc, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session
from ..config import settings
from .technology import is_displayable_technology
from .vulnerability_views import finding_cve_ids
from ..models import Asset, AssetGroup, AssetGroupMembership, AssetIntelMatch, Finding, ScanArtifact, ScanJob, ScanLog, ScopeEntry, Service, Technology, Vulnerability, DiscoveredURL, HttpSecurityHeader, AssetSnapshot
from .scope import assert_group_has_authorized_scope, assert_target_authorized, hostname_in_root, get_authorized_roots, normalize_domain

TOOL_CATALOG = [
    {"key": "subfinder", "name": "Subfinder", "category": "Subdomain Discovery", "binary": "subfinder", "mode": "passive", "description": "Passive subdomain enumeration."},
    {"key": "amass", "name": "Amass", "category": "Subdomain Discovery", "binary": "amass", "mode": "passive", "description": "Attack surface mapping and passive enumeration."},
    {"key": "assetfinder", "name": "Assetfinder", "category": "Subdomain Discovery", "binary": "assetfinder", "mode": "passive", "description": "Find related domains and subdomains."},
    {"key": "findomain", "name": "Findomain", "category": "Subdomain Discovery", "binary": "findomain", "mode": "passive", "description": "Subdomain discovery."},
    {"key": "dnsx", "name": "DNSx", "category": "DNS & Resolution", "binary": "dnsx", "mode": "active", "description": "DNS probing and record resolution."},
    {"key": "httpx", "name": "HTTPx", "category": "HTTP Probing", "binary": "httpx", "mode": "active", "description": "HTTP service discovery and metadata collection."},
    {"key": "nmap", "name": "Nmap", "category": "Port & Service Discovery", "binary": "nmap", "mode": "active", "description": "Service/version detection using Nmap."},
    {"key": "sslscan", "name": "SSLScan", "category": "TLS Security Audit", "binary": "sslscan", "mode": "active", "description": "Audits TLS protocols, ciphers, certificates and RSA strength."},
    {"key": "ssh-audit", "name": "ssh-audit", "category": "SSH Security Audit", "binary": "ssh-audit", "mode": "active", "description": "Audits SSH key exchange, encryption, MAC and host key algorithms."},
    {"key": "curl", "name": "cURL HTTP Crawler", "category": "HTTP & Header Discovery", "binary": "curl", "mode": "active", "description": "Fetches in-scope pages and records HTTP server headers and same-scope links."},
    {"key": "katana", "name": "Katana", "category": "Web Discovery", "binary": "katana", "mode": "active", "description": "Web crawling, JavaScript endpoint parsing and sitemap discovery."},
    {"key": "dirsearch", "name": "Dirsearch", "category": "Content Discovery", "binary": "dirsearch", "mode": "active", "description": "Rate-limited discovery of common web paths on authorized hosts."},
    {"key": "ffuf", "name": "FFUF", "category": "Content Discovery", "binary": "ffuf", "mode": "active", "description": "Fallback content discovery with a bundled common-path wordlist."},
    {"key": "waybackurls", "name": "Waybackurls", "category": "Historical URLs", "binary": "waybackurls", "mode": "passive", "description": "Historical URL discovery."},
    {"key": "gau", "name": "GAU", "category": "Historical URLs", "binary": "gau", "mode": "passive", "description": "GetAllURLs from public archives and sources."},
    {"key": "nuclei", "name": "Nuclei", "category": "Vulnerability Assessment", "binary": "nuclei", "mode": "active", "description": "Non-destructive template-based checks using the safe ASM profile."},
    {"key": "whatweb", "name": "WhatWeb", "category": "Technology Detection", "binary": "whatweb", "mode": "active", "description": "Web technology fingerprinting."},
    {"key": "wafw00f", "name": "Wafw00f", "category": "Technology Detection", "binary": "wafw00f", "mode": "active", "description": "Web application firewall fingerprinting."},
]
TOOL_MAP = {item["key"]: item for item in TOOL_CATALOG}

# Long-running workflows may legitimately produce a very large console stream.


def _log(db: Session, job_id: int, message: str, level: str = "INFO"):
    db.add(ScanLog(job_id=job_id, level=level, message=message[:4000]))
    db.commit()


def _snapshot_finding_labels(findings: list[Finding]) -> list[str]:
    labels = set()
    for finding in findings:
        evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
        cve_ids = finding_cve_ids(evidence)
        labels.update(f"{finding.severity}:{finding.title}:{cve_id}" for cve_id in cve_ids or [""])
    return sorted(labels)


def _asset(db: Session, group_id: int, hostname: str, source: str, asset_type: str = "subdomain", commit: bool = True) -> Asset | None:
    hostname = hostname.strip().lower().rstrip(".")
    if not hostname:
        return None
    scopes = db.scalars(select(ScopeEntry).where(ScopeEntry.group_id == group_id, ScopeEntry.status == "authorized")).all()
    allowed_roots = [s.value for s in scopes]
    root_match = next((root for root in allowed_roots if hostname_in_root(hostname, root)), None)
    if not root_match:
        return None
    now = datetime.now(timezone.utc)
    row = db.scalar(select(Asset).where(Asset.normalized_value == hostname))
    if row is None:
        row = Asset(asset_type="root_domain" if hostname == root_match else asset_type, value=hostname, normalized_value=hostname, source=source, status="discovered", first_seen=now, last_seen=now)
        db.add(row)
        db.flush()
    else:
        row.last_seen = now
        if row.status in ("inactive", "unknown"):
            row.status = "discovered"
    membership = db.scalar(select(AssetGroupMembership).where(AssetGroupMembership.group_id == group_id, AssetGroupMembership.asset_id == row.id))
    if membership is None:
        membership_values = {"group_id": group_id, "asset_id": row.id,
                             "membership_type": "root" if hostname == root_match else "discovered"}
        dialect = db.get_bind().dialect.name
        # Use an atomic conflict-safe insert on supported production/test DBs.
        # This protects both repeated discoveries in one autoflush=False session
        # and two concurrent scan workers racing to add the same membership.
        if dialect == "postgresql":
            db.execute(pg_insert(AssetGroupMembership).values(**membership_values).on_conflict_do_nothing(constraint="uq_group_asset"))
        elif dialect == "sqlite":
            db.execute(sqlite_insert(AssetGroupMembership).values(**membership_values).on_conflict_do_nothing(index_elements=["group_id", "asset_id"]))
        else:
            db.add(AssetGroupMembership(**membership_values))
            db.flush()
        db.flush()
    if commit:
        db.commit()
    return row


def _store_url(db: Session, group_id: int, url: str, source: str, evidence: dict | None = None) -> bool:
    """Persist a discovered URL without racing on the globally-unique URL key.

    Discovery tools frequently report the same URL (for example HTTPx, cURL,
    Katana and archive sources). A SELECT-then-INSERT is not safe with
    autoflush=False or concurrent workers, so use a database-native atomic
    insert-on-conflict operation on PostgreSQL and SQLite.

    Returns True only when this call inserted a new URL; duplicates refresh
    the latest observation and return False.
    """
    try:
        parsed = urlsplit(url.strip())
        host = (parsed.hostname or "").lower().rstrip(".")
        if parsed.scheme.lower() not in ("http", "https") or not host:
            return False
        allowed_roots = get_authorized_roots(db, group_id)
        if not any(hostname_in_root(host, root) for root in allowed_roots):
            return False
        normalized = urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/", parsed.query, ""))[:4000]
        asset = _asset(db, group_id, host, source, commit=False)
        if asset is None:
            return False
        now = datetime.now(timezone.utc)
        evidence = evidence or {}
        request = evidence.get("request", {}) if isinstance(evidence.get("request"), dict) else {}
        response = evidence.get("response", {}) if isinstance(evidence.get("response"), dict) else {}
        values = {
            "asset_id": asset.id,
            "url": normalized,
            "source": source[:80],
            "method": str(request.get("method") or "GET")[:12],
            "status_code": response.get("status_code") if isinstance(response.get("status_code"), int) else None,
            "content_type": str(response.get("content_type") or "")[:160],
            "first_seen": now,
            "last_seen": now,
            "evidence": evidence,
        }
        dialect = db.get_bind().dialect.name
        if dialect == "postgresql":
            stmt = pg_insert(DiscoveredURL).values(**values).on_conflict_do_nothing(index_elements=[DiscoveredURL.url]).returning(DiscoveredURL.id)
            inserted_id = db.execute(stmt).scalar_one_or_none()
        elif dialect == "sqlite":
            stmt = sqlite_insert(DiscoveredURL).values(**values).on_conflict_do_nothing(index_elements=["url"]).returning(DiscoveredURL.id)
            inserted_id = db.execute(stmt).scalar_one_or_none()
        else:
            existing = db.scalar(select(DiscoveredURL).where(DiscoveredURL.url == normalized))
            if existing is None:
                db.add(DiscoveredURL(**values))
                db.flush()
                return True
            inserted_id = None

        if inserted_id is not None:
            return True

        # The URL already exists. Refresh it with the newest observation in a
        # single UPDATE; this also avoids leaving the Session in failed-flush
        # state when many tools emit the same URL in one scan.
        db.execute(
            update(DiscoveredURL)
            .where(DiscoveredURL.url == normalized)
            .values(
                asset_id=asset.id,
                source=source[:80],
                method=str(request.get("method") or "GET")[:12],
                status_code=response.get("status_code") if isinstance(response.get("status_code"), int) else None,
                content_type=str(response.get("content_type") or "")[:160],
                last_seen=now,
                evidence=evidence,
            )
        )
        return False
    except (ValueError, UnicodeError):
        return False


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("|".join(str(p or "") for p in parts).encode()).hexdigest()


def _create_finding(db: Session, asset: Asset | None, title: str, category: str, severity: str, source: str, description: str, evidence: dict, confidence: str = "potential"):
    cve_identity = ",".join(sorted((evidence or {}).get("cve_ids", []) or []))
    fp = _fingerprint(asset.normalized_value if asset else "", title, category, source, cve_identity)
    row = db.scalar(select(Finding).where(Finding.fingerprint == fp))
    now = datetime.now(timezone.utc)
    if row is None:
        row = Finding(asset_id=asset.id if asset else None, title=title[:255], category=category, severity=severity.lower(), source=source, status="needs_validation", confidence=confidence, description=description, evidence=evidence, fingerprint=fp, first_seen=now, last_seen=now)
        db.add(row)
    else:
        row.last_seen = now
        row.evidence = evidence
        if row.status == "resolved":
            row.status = "reopened"
    db.commit()
    return row


def _upsert_technology(db: Session, asset: Asset, vendor: str, product: str, version: str, source: str, evidence: dict, confidence: str = "potential"):
    vendor = (vendor or "")[:120]
    product = (product or "").strip()[:160]
    version = (version or "").strip()[:120]
    if not is_displayable_technology(vendor, product, version):
        return None
    row = db.scalar(select(Technology).where(
        Technology.asset_id == asset.id,
        Technology.vendor == vendor,
        Technology.product == product,
        Technology.version == version,
    ))
    if row is None:
        row = Technology(asset_id=asset.id, vendor=vendor, product=product, version=version,
                         confidence=confidence, evidence={"source": source, **(evidence or {})})
        db.add(row)
    else:
        row.confidence = confidence
        row.evidence = {"source": source, **(evidence or {})}
        row.observed_at = datetime.now(timezone.utc)
    return row



HTTP_SECURITY_HEADERS = {
    "strict-transport-security": "Strict-Transport-Security",
    "content-security-policy": "Content-Security-Policy",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
    "cross-origin-opener-policy": "Cross-Origin-Opener-Policy",
    "cross-origin-resource-policy": "Cross-Origin-Resource-Policy",
    "cross-origin-embedder-policy": "Cross-Origin-Embedder-Policy",
}


def _upsert_http_security_headers(db: Session, asset: Asset, headers: dict, source: str, evidence: dict | None = None):
    normalized = {str(key).lower().strip(): str(value).strip() for key, value in (headers or {}).items()}
    for key, label in HTTP_SECURITY_HEADERS.items():
        value = normalized.get(key, "")
        present = bool(value)
        row = db.scalar(select(HttpSecurityHeader).where(
            HttpSecurityHeader.asset_id == asset.id,
            HttpSecurityHeader.header_name == label,
        ))
        if row is None:
            row = HttpSecurityHeader(asset_id=asset.id, header_name=label)
            db.add(row)
            # autoflush is disabled in the shared session factory; flush so a
            # second URL on the same host sees this pending unique-key row.
            db.flush()
        row.header_value = value[:4000]
        row.present = present
        row.source = source[:80]
        row.evidence = {"source": source, **(evidence or {})}
        row.observed_at = datetime.now(timezone.utc)

def _record_server_header(db: Session, asset: Asset, server: str, powered_by: str = "", source: str = "httpx", evidence: dict | None = None):
    server = (server or "").strip()[:255]
    powered_by = (powered_by or "").strip()[:255]
    if server:
        asset.web_server = server
        match = re.search(
            r"""
            (
                apache (?: \s+ httpd )?
                | nginx
                | openresty
                | microsoft-iis
                | litespeed
                | caddy
                | gunicorn
                | werkzeug
                | kestrel
                | cloudflare
                | tomcat
                | jetty
            )
            (?: [ /\s ] ( [0-9] [a-zA-Z0-9._-]* ) )?
            """,
            server,
            re.IGNORECASE | re.VERBOSE,
        )
        if match:
            product = match.group(1).strip()
            version = match.group(2) or ""
            _upsert_technology(db, asset, "Web Server", product, version, source,
                               {"raw_server_header": server, **(evidence or {})}, "observed")
        else:
            _upsert_technology(db, asset, "Web Server", server, "", source,
                               {"raw_server_header": server, **(evidence or {})}, "observed")
    if powered_by:
        # Common X-Powered-By formats: PHP/8.2, ASP.NET, Express, etc.
        if powered_by.lower().startswith("plesklin"):
            product, version = "Plesk", ""
        else:
            match = re.search(r"(?i)([A-Za-z][A-Za-z0-9 ._-]*?)(?:/([0-9][A-Za-z0-9._+-]*))?$", powered_by)
            product = (match.group(1).strip() if match else powered_by)[:160]
            version = (match.group(2) or "")[:120] if match else ""
        _upsert_technology(db, asset, "Application Runtime", product, version, source,
                           {"x_powered_by": powered_by, **(evidence or {})}, "observed")



def _extract_cve_ids_from_nuclei(item: dict) -> list[str]:
    """Extract CVE identifiers from Nuclei's template/classification metadata."""
    info = item.get("info") if isinstance(item.get("info"), dict) else {}
    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    cve_text = json.dumps({
        "template_id": item.get("template-id"),
        "classification": classification,
        "tags": item.get("tags") or info.get("tags"),
        "name": info.get("name"),
        "references": info.get("reference"),
    }, ensure_ascii=False)
    return sorted({value.upper() for value in re.findall(r"CVE-\d{4}-\d{4,}", cve_text, flags=re.IGNORECASE)})

def _store_artifact(db: Session, job_id: int, tool: str, target: str, content: str) -> dict:
    """Persist raw CLI output in PostgreSQL so it survives container recreation."""
    raw = content.encode("utf-8", errors="replace")
    compressed = gzip.compress(raw, compresslevel=6)
    row = ScanArtifact(
        job_id=job_id, tool_name=tool[:80], target=target[:255],
        sha256=hashlib.sha256(raw).hexdigest(),
        content_type=("application/xml" if tool == "nmap" else "application/json" if tool == "whatweb" else "application/jsonl" if tool in {"katana", "nuclei", "dirsearch", "ffuf"} else "text/plain; charset=utf-8"),
        original_size=len(raw), compressed_size=len(compressed), content_gzip=compressed,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "sha256": row.sha256, "original_size": row.original_size, "compressed_size": row.compressed_size}


def _command(tool: str, target: str, options: dict, input_path: str | None = None) -> tuple[list[str], str | None]:
    if tool not in TOOL_MAP:
        raise ValueError("Tool is not in the approved registry")
    binary = TOOL_MAP[tool]["binary"]
    if not shutil.which(binary):
        raise RuntimeError(f"{binary} is not installed or not available in PATH")
    rate = int(options.get("rate_limit", 5))
    if rate < 1 or rate > 50:
        raise ValueError("rate_limit must be between 1 and 50")
    target_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    if tool == "subfinder": return [binary, "-d", target, "-silent"], None
    if tool == "amass": return [binary, "enum", "-passive", "-d", target], None
    if tool == "assetfinder": return [binary, "--subs-only", target], None
    if tool == "findomain": return [binary, "-t", target, "-q"], None
    if tool == "dnsx": return [binary, "-l", input_path or "", "-a", "-resp", "-json", "-silent"], None
    if tool == "httpx": return [binary, "-l", input_path or "", "-json", "-silent", "-status-code", "-title", "-tech-detect", "-web-server", "-ip"], None
    if tool == "nmap":
        # Keep XML separate from the verbose console stream. The generic runner
        # merges stdout/stderr for live output; using `-oX -` would therefore
        # mix verbose diagnostics into XML and make the inventory parser fail.
        xml_path = str(options.get("xml_output_path") or "-")
        if input_path:
            targets = [line.strip() for line in Path(input_path).read_text(encoding="utf-8").splitlines() if line.strip()]
            return [binary, "-sV", "-v", "-p-", "--open", "-oX", xml_path, *targets], None
        return [binary, "-sV", "-v", "-p-", "--open", "-oX", xml_path, target], None
    if tool == "sslscan":
        cmd = [binary, "--no-colour", "--show-certificate", "--timeout=5", "--connect-timeout=5"]
        if input_path: cmd.append("--targets=" + input_path)
        else: cmd.append(target)
        return cmd, None
    if tool == "ssh-audit":
        cmd = [binary, "-j", "--skip-rate-test", "--threads", "5"]
        if input_path: cmd.extend(["-T", input_path])
        else: cmd.append(target)
        return cmd, None
    if tool == "curl":
        # Full crawl is implemented in _stream_process so redirects can be
        # scope-checked before following them. This command is also used as a
        # binary/argument preview in the UI and logs.
        return [binary, "-sS", "--connect-timeout", "5", "--max-time", "12", target_url], None
    if tool == "katana":
        cmd = [binary]
        if input_path:
            cmd.extend(["-list", input_path])
        else:
            cmd.extend(["-u", target_url])
        cmd.extend([
            "-jsonl", "-silent",
            "-d", str(max(3, min(int(options.get("depth", 5)), 8))),
            "-jc", "-jsl",
            "-kf", "all",
            "-rl", str(rate),
            "-c", str(max(1, min(int(options.get("concurrency", 10)), 20))),
            "-p", str(max(1, min(int(options.get("parallelism", 2)), 5))),
            "-ct", str(options.get("crawl_duration", "5m")),
            "-timeout", str(max(5, min(int(options.get("request_timeout", 15)), 30))),
            "-retry", str(max(1, min(int(options.get("retries", 2)), 3))),
            "-mrs", str(max(262144, min(int(options.get("max_response_size", 2 * 1024 * 1024)), 8 * 1024 * 1024))),
            "-fs", "rdn",
        ])
        return cmd, None
    if tool == "waybackurls": return [binary], target + "\n"
    if tool == "gau": return [binary, "--threads", "5", "--timeout", "30", "--retries", "2", "--subs", target], None
    if tool == "ffuf":
        report_path = str(options.get("report_path") or "")
        wordlist = str(options.get("wordlist_path") or "")
        if not wordlist:
            wordlist = str(Path(tempfile.gettempdir()) / "asm-ffuf-common-paths.txt")
            if not Path(wordlist).exists():
                Path(wordlist).write_text("\n".join(["admin", "login", "dashboard", "api", "api/v1", "robots.txt", "sitemap.xml", "swagger", "swagger-ui", "docs", "health", "status", "backup", "config", "uploads", "assets", "static", ".env", ".git/config"]) + "\n", encoding="utf-8")
        if not report_path:
            raise ValueError("ffuf report_path is required")
        return [binary, "-u", target_url.rstrip("/") + "/FUZZ", "-w", wordlist, "-of", "json", "-o", report_path, "-mc", "200,201,202,204,301,302,307,308,401,403,405", "-rate", str(rate), "-t", "5", "-s"], None
    if tool == "dirsearch":
        report_path = str(options.get("report_path") or "")
        if not report_path:
            raise ValueError("dirsearch report_path is required")
        max_time = max(30, min(int(options.get("max_time_seconds", 90)), 300))
        # Katana handles crawling and JavaScript endpoint extraction. Dirsearch is
        # deliberately kept at the host root so it cannot recurse below files
        # (for example bootstrap.min.js/.env.php).
        cmd = [binary, "-u", target_url, "-e", "php,html,js,txt,json", "-t", "5", "--max-rate", str(rate), "--timeout", "5", "--retries", "1", "--max-time", str(max_time), "--format", "json", "-o", report_path, "--no-color"]
        return cmd, None
    if tool == "nuclei":
        cmd = [binary]
        if input_path:
            cmd.extend(["-l", input_path])
        else:
            cmd.extend(["-u", target_url])
        cmd.extend(["-jsonl", "-silent", "-severity", "info,low,medium,high,critical", "-tags", "misconfig,exposure,ssl,cve", "-exclude-tags", "dos,bruteforce,intrusive,fuzz", "-rl", str(rate)])
        return cmd, None
    if tool == "whatweb":
        cmd = [binary, "--color=never", "--aggression=1", "--max-threads", "5"]
        report_path = str(options.get("report_path") or "")
        if report_path:
            cmd.append(f"--log-json={report_path}")
        if input_path:
            cmd.extend(["-i", input_path])
        else:
            cmd.append(target_url)
        return cmd, None
    if tool == "wafw00f": return [binary, "-a", target_url], None
    raise ValueError("No adapter for selected tool")


class _ScopedLinkParser(HTMLParser):
    """Extract navigable links without executing page scripts or forms."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self._script_depth = 0
        self.script_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        for key in ("href", "src", "action", "data-src", "data-href", "poster"):
            value = values.get(key)
            if value:
                self.links.append(value.strip())
        if values.get("srcset"):
            self.links.extend(part.strip().split()[0] for part in values["srcset"].split(",") if part.strip())
        if tag.lower() == "script":
            self._script_depth += 1

    def handle_endtag(self, tag):
        if tag.lower() == "script" and self._script_depth:
            self._script_depth -= 1

    def handle_data(self, data):
        if self._script_depth and data:
            self.script_text.append(data)


_SOURCE_ASSET_REF = re.compile(
    r"""
    (?:
        (?: https? : )? //
        [^\s"'`<>\\]+?
        \. (?: mjs | cjs | js | json )
        (?: \? [^\s"'`<>]* )?
      |
        (?: \.? \. / | / )?
        [a-z0-9_~!$&()*+,;=:@%-]
        [a-z0-9_~!$&()*+,;=:@%./-]*?
        \. (?: mjs | cjs | js | json )
        (?: \? [^\s"'`<>]* )?
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)


def _source_asset_references(source: str) -> list[str]:
    """Extract script/data-file references from HTML and inline source text."""
    parser = _ScopedLinkParser()
    try:
        parser.feed(source or "")
    except Exception:
        pass
    values = [*parser.links, *_SOURCE_ASSET_REF.findall(source or ""), *_SOURCE_ASSET_REF.findall("".join(parser.script_text))]
    result = []
    seen = set()
    for value in values:
        value = value.strip().rstrip(".,;:)]}")
        if value and value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _curl_fetch(url: str, timeout: int = 12) -> dict:
    """Fetch one page with curl, without following redirects automatically."""
    with tempfile.TemporaryDirectory(prefix="asm-curl-") as temp_dir:
        header_path = str(Path(temp_dir) / "headers.txt")
        body_path = str(Path(temp_dir) / "body.bin")
        cmd = [
            "curl", "-sS", "--connect-timeout", "5", "--max-time", str(timeout),
            "--max-filesize", "1048576", "--compressed", "-A", "ADR-ASM/1.0",
            "-D", header_path, "-o", body_path,
            "-w", "%{http_code}\t%{content_type}\t%{url_effective}\t%{remote_ip}",
            url,
        ]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 4, check=False)
            stdout = result.stdout or ""
            stderr = result.stderr or ""
            return_code = result.returncode
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return_code = 124
        metadata = stdout.strip().split("\t")
        status_code = int(metadata[0]) if metadata and metadata[0].isdigit() else None
        content_type = metadata[1] if len(metadata) > 1 else ""
        effective_url = metadata[2] if len(metadata) > 2 else url
        remote_ip = metadata[3] if len(metadata) > 3 else ""
        try:
            header_text = Path(header_path).read_text(encoding="iso-8859-1", errors="replace")
        except OSError:
            header_text = ""
        blocks = re.split(r"\r?\n\r?\n", header_text.strip()) if header_text else []
        headers: dict[str, str] = {}
        for block in blocks:
            lines = block.splitlines()
            if not lines or not lines[0].startswith("HTTP/"):
                continue
            current = {}
            for line in lines[1:]:
                if ":" in line:
                    name, value = line.split(":", 1)
                    current[name.strip().lower()] = value.strip()
            headers = current
        try:
            body = Path(body_path).read_bytes()[:1048576].decode("utf-8", errors="replace")
        except OSError:
            body = ""
        return {
            "status_code": status_code,
            "content_type": content_type or headers.get("content-type", ""),
            "effective_url": effective_url,
            "remote_ip": remote_ip,
            "headers": headers,
            "body": body,
            "curl_exit_code": return_code,
            "stderr": stderr[:500],
        }


def _curl_crawl(db: Session, job: ScanJob, group_id: int, targets: list[str], options: dict | None = None) -> str:
    """Small same-scope HTTP crawl backed by curl; records headers and links."""
    options = options or {}
    roots = get_authorized_roots(db, group_id)
    max_hosts = max(1, min(int(options.get("max_hosts", 999999)), 999999))
    max_pages = max(1, min(int(options.get("max_pages_per_host", 5)), 10))
    records: list[str] = []
    eligible = []
    for value in targets:
        value = value.strip()
        if not value:
            continue
        url = value if value.startswith(("http://", "https://")) else f"https://{value}"
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
        if host and any(hostname_in_root(host, root) for root in roots):
            eligible.append(url)
    unique_hosts = {}
    for url in eligible:
        unique_hosts.setdefault((urlsplit(url).hostname or "").lower(), url)
    _log(db, job.id, f"[curl] Starting same-scope HTTP crawl for {min(len(unique_hosts), max_hosts)} hosts")

    for host, seed_url in list(unique_hosts.items())[:max_hosts]:
        _raise_if_scan_cancelled(db, job.id)
        queue = [seed_url]
        seen: set[str] = set()
        pages = 0
        while queue and pages < max_pages:
            _raise_if_scan_cancelled(db, job.id)
            current = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            current_host = (urlsplit(current).hostname or "").lower().rstrip(".")
            if not any(hostname_in_root(current_host, root) for root in roots):
                continue
            try:
                response = _curl_fetch(current, timeout=int(options.get("timeout", 12)))
            except (OSError, subprocess.SubprocessError, ValueError) as exc:
                _log(db, job.id, f"[curl] Request failed for {current}: {exc}", "WARNING")
                pages += 1
                continue
            pages += 1
            headers = response.get("headers") or {}
            server = headers.get("server", "")
            _log(db, job.id, f"[curl] {current} -> {response.get('status_code') or 'no response'}; Server={server or 'not disclosed'}")
            body_text = response.get("body") or ""
            html_technologies = []
            generator = re.search(r"(?is)<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", body_text)
            if generator:
                label = generator.group(1).strip()
                version_match = re.search(r"(?i)(.*?)[ /]([0-9][A-Za-z0-9._+-]*)$", label)
                html_technologies.append({"vendor": "CMS / Framework", "product": version_match.group(1).strip() if version_match else label, "version": version_match.group(2) if version_match else "", "source": "html_generator"})
            for library, version in re.findall(
                r"""
                ( jquery | bootstrap | react | vue | angular | lodash )
                [-./]
                ( [0-9]+ (?: \. [0-9]+ ){1,3} )
                """,
                body_text[:500000],
                re.IGNORECASE | re.VERBOSE,
            ):
                html_technologies.append({"vendor": "JavaScript Library", "product": library, "version": version, "source": "script_or_asset_reference"})
            source_refs = _source_asset_references(body_text)
            records.append(json.dumps({
                "url": current,
                "technologies": html_technologies,
                "response": {
                    "status_code": response.get("status_code"),
                    "content_type": response.get("content_type", ""),
                    "headers": headers,
                    "server": server,
                    "x_powered_by": headers.get("x-powered-by", ""),
                    "remote_ip": response.get("remote_ip", ""),
                    "curl_exit_code": response.get("curl_exit_code"),
                },
                "raw_links": source_refs,
            }, ensure_ascii=False))
            if response.get("curl_exit_code") not in (0, None) and not response.get("status_code"):
                # HTTPS often is not configured on discovered hosts. Retry the
                # same hostname over HTTP, still without following redirects.
                if urlsplit(current).scheme == "https":
                    fallback = "http://" + urlsplit(current).netloc + urlsplit(current).path
                    if fallback not in seen:
                        queue.insert(0, fallback)
                continue
            location = headers.get("location")
            candidates = []
            candidates.extend(source_refs)
            if location:
                candidates.append(location)
            body = response.get("body") or ""
            if "html" in (response.get("content_type") or "").lower() or "<html" in body[:1000].lower():
                parser = _ScopedLinkParser()
                try:
                    parser.feed(body)
                    candidates.extend(parser.links)
                except Exception:
                    pass
            for ref in candidates:
                absolute = urljoin(current, ref)
                parsed = urlsplit(absolute)
                link_host = (parsed.hostname or "").lower().rstrip(".")
                if parsed.scheme not in ("http", "https") or not link_host:
                    continue
                if not any(hostname_in_root(link_host, root) for root in roots):
                    continue
                normalized = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
                if normalized not in seen and normalized not in queue:
                    queue.append(normalized)
    return "\n".join(records)


class ScanCancelled(BaseException):
    """Raised to unwind a scan immediately after an administrator cancels it."""


def _raise_if_scan_cancelled(db: Session, job_id: int):
    db.expire_all()
    current = db.get(ScanJob, job_id)
    if current is None or current.status == "cancelled":
        raise ScanCancelled(f"Scan job #{job_id} was cancelled by an administrator")


def _stream_process(db: Session, job: ScanJob, tool: str, target: str, options: dict, input_path: str | None = None, group_id: int | None = None) -> str:
    _raise_if_scan_cancelled(db, job.id)
    if tool == "curl":
        if group_id is None:
            raise ValueError("group_id is required for scoped curl crawling")
        target_values = Path(input_path).read_text(encoding="utf-8").splitlines() if input_path else [target]
        return _curl_crawl(db, job, group_id, target_values, options)

    owned_report = None
    nmap_xml_path = None
    if tool in ("dirsearch", "whatweb", "ffuf") and not options.get("report_path"):
        suffix = ".json"
        fd, owned_report = tempfile.mkstemp(prefix=f"asm-{tool}-{job.id}-", suffix=suffix)
        os.close(fd)
        # Some tools append rather than truncate reports; begin with a clean path.
        try:
            os.unlink(owned_report)
        except OSError:
            pass
        options = {**options, "report_path": owned_report}

    if tool == "nmap":
        # Keep structured XML out of the live verbose stream. Nmap writes its
        # -v diagnostics to stderr while writing this XML report independently.
        fd, nmap_xml_path = tempfile.mkstemp(prefix=f"asm-nmap-{job.id}-", suffix=".xml")
        os.close(fd)
        os.unlink(nmap_xml_path)
        options = {**options, "xml_output_path": nmap_xml_path}

    cmd, stdin_text = _command(tool, target, options, input_path)
    _log(db, job.id, f"[{tool}] Starting for {target}")
    _log(db, job.id, f"[{tool}] Binary: {cmd[0]} | arguments: {' '.join(cmd[1:])}", "DEBUG")
    output_lines: list[str] = []
    line_queue: queue.Queue[str | None] = queue.Queue()
    proc = None
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            env={**os.environ, "NO_COLOR": "1", "PYTHONUNBUFFERED": "1"},
            start_new_session=True,
        )

        def _read_process_output():
            try:
                if proc is not None and proc.stdout is not None:
                    for captured_line in iter(proc.stdout.readline, ""):
                        line_queue.put(captured_line)
            finally:
                line_queue.put(None)

        reader = threading.Thread(target=_read_process_output, name=f"asm-{tool}-stdout", daemon=True)
        reader.start()
        if stdin_text is not None and proc.stdin:
            proc.stdin.write(stdin_text)
            proc.stdin.close()
        started = time.monotonic()
        # Nmap has no application-level execution timeout: full-port scans can
        # legitimately take hours on slow or filtered networks.
        tool_timeout = None if tool == "nmap" else max(1, min(int(options.get("tool_timeout_seconds", settings.tool_timeout_seconds)), settings.tool_timeout_seconds))
        output_closed = False
        while not output_closed or proc.poll() is None:
            _raise_if_scan_cancelled(db, job.id)
            if tool_timeout is not None and time.monotonic() - started > tool_timeout:
                if proc.poll() is None:
                    proc.kill()
                raise TimeoutError(f"{tool} exceeded the {tool_timeout}s execution limit")
            try:
                line = line_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if line is None:
                output_closed = True
                continue
            line = line.rstrip("\n")
            output_lines.append(line)
            _log(db, job.id, f"[{tool}] {line}", "DEBUG" if line.startswith("[") else "INFO")
        code = proc.wait(timeout=5)
        reader.join(timeout=1)
        if code != 0:
            _log(db, job.id, f"[{tool}] exited with code {code}", "WARNING")
        else:
            _log(db, job.id, f"[{tool}] completed successfully")

        output = "\n".join(output_lines)
        if tool == "nmap" and nmap_xml_path:
            try:
                xml_report = Path(nmap_xml_path)
                if xml_report.exists() and xml_report.stat().st_size:
                    output = xml_report.read_text(encoding="utf-8", errors="replace")
                    _log(db, job.id, f"[nmap] Structured XML report loaded ({len(output)} bytes)")
                else:
                    _log(db, job.id, "[nmap] XML report was not created; raw verbose output retained", "WARNING")
            except OSError as exc:
                _log(db, job.id, f"[nmap] Could not read XML report: {exc}", "WARNING")
        if tool in ("dirsearch", "whatweb", "ffuf") and options.get("report_path"):
            try:
                report = Path(options["report_path"])
                if report.exists() and report.stat().st_size:
                    report_text = report.read_text(encoding="utf-8", errors="replace")
                    if tool in ("dirsearch", "ffuf") or report_text.strip():
                        output = report_text
                        _log(db, job.id, f"[{tool}] structured report loaded ({len(report_text)} bytes)")
            except OSError as exc:
                _log(db, job.id, f"[{tool}] Could not read structured report: {exc}", "WARNING")
        return output
    except BaseException:
        if proc is not None and proc.poll() is None:
            try:
                import signal
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
            except Exception:
                try:
                    os.killpg(proc.pid, 9)
                except Exception:
                    proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        raise
    finally:
        for owned_path in (owned_report, nmap_xml_path):
            if owned_path:
                try:
                    os.unlink(owned_path)
                except OSError:
                    pass

def _parse_json_lines(output: str):
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            continue


def _parse_json_document_or_lines(output: str):
    """Yield JSON objects from either a JSON document or JSONL stream."""
    text_value = (output or "").strip()
    if not text_value:
        return
    try:
        document = json.loads(text_value)
        if isinstance(document, list):
            for item in document:
                if isinstance(item, dict):
                    yield item
        elif isinstance(document, dict):
            yield document
        return
    except json.JSONDecodeError:
        pass
    yield from _parse_json_lines(text_value)


_STATIC_FILE_EXTENSIONS = {"js", "mjs", "cjs", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "woff", "woff2", "ttf", "otf", "eot", "pdf", "zip", "gz", "tar", "mp4", "webm", "mp3", "json", "xml", "txt", "php", "html", "htm", "env", "sql", "bak", "old"}


def is_nested_below_file_path(url_or_path: str) -> bool:
    """Return true for impossible directory-scan paths nested below a file."""
    path = unquote(urlsplit(url_or_path).path if "://" in url_or_path else url_or_path)
    segments = [segment for segment in path.split("/") if segment]
    for segment in segments[:-1]:
        name = segment.rsplit(";", 1)[0].lower()
        suffix = name.rsplit(".", 1)[-1] if "." in name else ""
        if suffix in _STATIC_FILE_EXTENSIONS:
            return True
    return False


def _extract_dirsearch_records(output: str) -> list[dict]:
    """Normalize Dirsearch 0.4.x JSON report, JSONL and human-readable output."""
    records: list[dict] = []
    for payload in _parse_json_document_or_lines(output):
        for key in ("results", "data", "findings", "entries", "paths"):
            value = payload.get(key)
            if isinstance(value, list):
                records.extend(item for item in value if isinstance(item, dict))
                break
            if isinstance(value, dict):
                for path_value, details in value.items():
                    if isinstance(details, dict):
                        records.append({"path": path_value, **details})
                    else:
                        records.append({"path": path_value, "status": details})
                break
        else:
            # Some builds emit one JSON record per response rather than a wrapper.
            if any(key in payload for key in ("url", "path", "url_path", "location")):
                records.append(payload)
    if records:
        return records
    for line in (output or "").splitlines():
        # Support common dirsearch rows such as `200 - 123B - /admin/` and
        # `[200] https://host/admin/` without treating negative status rows as hits.
        match = re.search(
            r"""
            (?P<status>
                200 | 201 | 202 | 204 | 206
                | 301 | 302 | 307 | 308 | 401 | 403
            )
            \s+
            (?: [-|] \s* )?
            .*?
            (?P<url> https?:// [^\s]+ | / [^\s]+ )
            """,
            line,
            re.VERBOSE,
        )
        if match:
            records.append({"status": int(match.group("status")), "url": match.group("url")})
    return records


def _extract_ffuf_records(output: str) -> list[dict]:
    records: list[dict] = []
    for payload in _parse_json_document_or_lines(output):
        values = payload.get("results") if isinstance(payload, dict) else None
        if isinstance(values, list):
            for item in values:
                if isinstance(item, dict):
                    input_value = item.get("input") if isinstance(item.get("input"), dict) else {}
                    records.append({"url": item.get("url") or input_value.get("FUZZ", ""), "status": item.get("status"), "length": item.get("length"), "content_length": item.get("content_length"), "content_type": item.get("content_type", ""), "body_validation": item.get("body_validation"), "words": item.get("words"), "lines": item.get("lines"), "tool": "ffuf"})
    if records:
        return records
    return _extract_dirsearch_records(output)


def _directory_response_length(response: dict) -> int:
    headers = response.get("headers") if isinstance(response.get("headers"), dict) else {}
    declared = next((value for key, value in headers.items() if str(key).lower() == "content-length"), None)
    try:
        if declared is not None:
            return max(0, int(declared))
    except (TypeError, ValueError):
        pass
    return len(str(response.get("body") or "").encode("utf-8", errors="replace"))


def _normalized_error_body(body: str, requested_url: str) -> str:
    """Remove request-specific noise before comparing a candidate to a control page."""
    value = (body or "").lower()
    path = urlsplit(requested_url).path.lower()
    if path:
        value = value.replace(path, "<requested-path>")
    value = re.sub(r"https?://[^\s\"'<>]+", "<url>", value)
    value = re.sub(r"\b[0-9a-f]{8}-[0-9a-f-]{20,}\b", "<uuid>", value)
    value = re.sub(r"\b\d{10,}\b", "<number>", value)
    return re.sub(r"\s+", " ", value).strip()


def _sensitive_resource_content_valid(path: str, body: str, content_type: str) -> bool | None:
    """Return a content-level confirmation for known sensitive paths."""
    path = unquote(path or "").lower()
    text = body or ""
    low = text.lower()
    if re.search(r"(?:^|/)\.env(?:\.[a-z0-9_-]+)?$", path):
        return bool(re.search(r"(?m)^\s*[A-Za-z_][A-Za-z0-9_]*\s*=\s*[^\r\n]+", text)) and "<html" not in low[:500]
    if path.rstrip("/").endswith("/.git/config"):
        return bool(re.search(r"(?im)^\s*\[(?:core|remote\s+\"[^\"]+\"|branch\s+\"[^\"]+\")\]\s*$", text))
    if path.endswith("/phpinfo.php") or path == "/phpinfo.php":
        return "php version" in low and ("phpinfo()" in low or "configuration" in low or "php license" in low)
    if path.endswith("/server-status"):
        return "apache server status" in low or ("server uptime" in low and "server version" in low)
    if path.endswith(".sql") or "/dump" in path:
        return bool(
            re.search(
                r"""
                ^ \s*
                (?:
                    -- \s* (?: mysql | postgresql | mariadb )
                    | create \s+ table
                    | insert \s+ into
                    | copy \s+ \S+ \s+ from
                )
                """,
                text,
                re.IGNORECASE | re.MULTILINE | re.VERBOSE,
            )
        )
    if path.endswith((".zip", ".gz", ".tgz", ".tar", ".7z", ".rar", ".bak", ".old")) or "/backup" in path:
        file_types = {"application/zip", "application/x-gzip", "application/gzip", "application/x-tar", "application/x-7z-compressed", "application/vnd.rar"}
        if content_type.split(";", 1)[0].strip().lower() in file_types:
            return len(text) > 0
        if "<html" in low[:500] or "<!doctype" in low[:500]:
            return False
        return bool(text.strip()) and ("create table" in low or "insert into" in low or len(text) >= 256)
    return None


def _validate_directory_output(base_url: str, tool: str, output: str) -> tuple[str, dict]:
    """Validate HTTP 200 path hits against a random missing-path response.

    Raw tool output is retained separately as a scan artifact. Only verified
    records are returned for inventory/finding processing.
    """
    records = _extract_ffuf_records(output) if tool == "ffuf" else _extract_dirsearch_records(output)
    candidates: list[tuple[int, dict, str]] = []
    kept: list[dict] = []
    for index, record in enumerate(records):
        status_value = next((record.get(key) for key in ("status", "status_code", "statusCode", "http_status") if record.get(key) is not None), None)
        try:
            status = int(status_value) if status_value is not None else None
        except (TypeError, ValueError):
            status = None
        if status != 200:
            kept.append(record)
            continue
        raw_url = str(record.get("url") or record.get("path") or record.get("url_path") or record.get("location") or "").strip()
        candidate_url = urljoin(base_url, raw_url)
        base_parts, candidate_parts = urlsplit(base_url), urlsplit(candidate_url)
        same_origin = (candidate_parts.scheme.lower(), (candidate_parts.hostname or "").lower(), candidate_parts.port) == (base_parts.scheme.lower(), (base_parts.hostname or "").lower(), base_parts.port)
        if raw_url and same_origin:
            candidates.append((index, record, candidate_url))

    if not candidates:
        return json.dumps({"results": kept}, ensure_ascii=False), {"status_200_candidates": 0, "validated": 0, "soft_404_dropped": 0, "unverified_dropped": 0}

    control_url = urljoin(base_url, f".well-known/asm-missing-{uuid.uuid4().hex}")
    control = _curl_fetch(control_url, timeout=6)
    if control.get("status_code") is None:
        return json.dumps({"results": kept}, ensure_ascii=False), {"status_200_candidates": len(candidates), "validated": 0, "soft_404_dropped": 0, "unverified_dropped": len(candidates), "control_status": None}

    control_body = str(control.get("body") or "")
    control_norm = _normalized_error_body(control_body, control_url)
    control_length = _directory_response_length(control)
    validation_limit = 500
    to_validate, over_limit = candidates[:validation_limit], candidates[validation_limit:]

    def fetch_candidate(entry: tuple[int, dict, str]) -> tuple[int, dict, str, dict]:
        index, record, url = entry
        return index, record, url, _curl_fetch(url, timeout=6)

    validated_count = 0
    soft_404_count = 0
    unverified_count = len(over_limit)
    with ThreadPoolExecutor(max_workers=5) as pool:
        for index, record, url, response in pool.map(fetch_candidate, to_validate):
            body = str(response.get("body") or "")
            candidate_length = _directory_response_length(response)
            candidate_norm = _normalized_error_body(body, url)
            if candidate_norm == control_norm:
                similarity = 1.0
            elif candidate_norm and control_norm:
                similarity = difflib.SequenceMatcher(None, candidate_norm[:8192], control_norm[:8192]).ratio()
            else:
                similarity = 0.0
            length_tolerance = max(8, int(max(candidate_length, control_length) * 0.02))
            close_length = abs(candidate_length - control_length) <= length_tolerance
            soft_404 = bool(close_length and similarity >= 0.96)
            if soft_404:
                soft_404_count += 1
                continue
            if response.get("status_code") != 200:
                unverified_count += 1
                continue
            resource_match = _sensitive_resource_content_valid(urlsplit(url).path, body, str(response.get("content_type") or ""))
            path_lower = urlsplit(url).path.lower()
            sensitive_candidate = any(token in path_lower for token in ("/.env", "/.git/config", ".sql", ".bak", ".old", "/backup", "/dump", "/phpinfo.php", "/server-status"))
            if sensitive_candidate and resource_match is False:
                unverified_count += 1
                continue
            record["status"] = 200
            record["content_length"] = candidate_length
            record["content_type"] = response.get("content_type", "")
            record["body_validation"] = {
                "verified": True,
                "soft_404": False,
                "content_length": candidate_length,
                "declared_content_length": (response.get("headers") or {}).get("content-length"),
                "content_type": response.get("content_type", ""),
                "body_sha256": hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest(),
                "control_status": control.get("status_code"),
                "control_content_length": control_length,
                "control_body_similarity": round(similarity, 4),
                "sensitive_resource_content_match": resource_match,
            }
            kept.append(record)
            validated_count += 1

    return json.dumps({"results": kept}, ensure_ascii=False), {
        "status_200_candidates": len(candidates), "validated": validated_count,
        "soft_404_dropped": soft_404_count, "unverified_dropped": unverified_count,
        "control_status": control.get("status_code"), "control_content_length": control_length,
    }


def _whatweb_records(output: str) -> list[dict]:
    """Normalize WhatWeb JSON logs and console output into target/plugin records."""
    records: list[dict] = []
    for payload in _parse_json_document_or_lines(output):
        if isinstance(payload.get("plugins"), dict):
            records.append(payload)
        elif isinstance(payload.get("target"), str) and isinstance(payload.get("results"), dict):
            records.append({"target": payload["target"], "plugins": payload["results"], **payload})
    if records:
        return records

    for line in (output or "").splitlines():
        match = re.search(r"https?://[^\s]+", line)
        if not match:
            continue
        url = match.group(0).rstrip(",]")
        plugins: dict[str, dict] = {}
        for key, value in re.findall(r"([A-Za-z0-9_.-]+)\[([^\]]+)\]", line):
            plugins[key] = {"version": [value.strip()]}
        if re.search(r"\bCloudFlare\b", line, re.IGNORECASE) and not any(k.lower() in ("httpserver", "webserver", "server") for k in plugins):
            plugins["Cloudflare"] = {"version": []}
        status_match = re.search(r"\[(\d{3})\s+[^\]]+\]", line)
        records.append({"target": url, "plugins": plugins, "http_status": int(status_match.group(1)) if status_match else None, "raw_line": line[:4000]})
    return records


def _ip_values(value) -> list[str]:
    """Normalize scanner IP fields (string, comma-separated string, or list)."""
    if value is None:
        return []
    candidates = value if isinstance(value, (list, tuple, set)) else re.split(r"[,\s]+", str(value))
    normalized: list[str] = []
    for candidate in candidates:
        text_value = str(candidate).strip()
        if not text_value:
            continue
        # Some tools include an address with a port suffix in host metadata.
        if text_value.startswith("[") and "]" in text_value:
            text_value = text_value[1:text_value.index("]")]
        try:
            ip_value = str(ipaddress.ip_address(text_value))
        except ValueError:
            continue
        if ip_value not in normalized:
            normalized.append(ip_value)
    return normalized


def _process_tool_output(db: Session, job: ScanJob, group_id: int, tool: str, target: str, output: str, input_path: str | None = None) -> dict:
    allowed_roots = get_authorized_roots(db, group_id)
    assert_target_authorized(db, group_id, target)
    def in_scope(host: str) -> bool:
        return any(hostname_in_root(host, allowed_root) for allowed_root in allowed_roots)
    parsed = 0
    discovered = set()
    findings = 0
    if tool in ("subfinder", "amass", "assetfinder", "findomain"):
        for line in output.splitlines():
            host = line.strip().lower().rstrip(".")
            if re.match(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", host) and in_scope(host):
                _asset(db, group_id, host, tool)
                discovered.add(host)
                parsed += 1
    elif tool == "dnsx":
        for item in _parse_json_lines(output):
            host = item.get("host") or item.get("input") or ""
            if host and in_scope(host):
                row = _asset(db, group_id, host, tool)
                if row:
                    row.dns_status = "resolved"
                    addresses = _ip_values(item.get("a") or item.get("aaaa") or item.get("ip") or [])
                    # Preserve existing addresses if the resolver response has no A/AAAA answer.
                    if addresses:
                        row.ip_address = ",".join(addresses)[:64]
                    parsed += 1
    elif tool == "httpx":
        for item in _parse_json_lines(output):
            host_value = item.get("host") or item.get("input") or item.get("url") or ""
            host = (urlsplit(host_value if "://" in host_value else f"https://{host_value}").hostname or "").lower().rstrip(".")
            if not host or not in_scope(host):
                continue
            row = _asset(db, group_id, host, tool)
            if not row:
                continue
            row.status = "http_live"
            row.http_status = item.get("status_code")
            row.title = str(item.get("title") or "")[:255]
            httpx_ips = _ip_values(item.get("host_ip") or item.get("ip") or item.get("a") or item.get("aaaa") or [])
            if httpx_ips:
                row.ip_address = ",".join(httpx_ips)[:64]
            headers = item.get("header") if isinstance(item.get("header"), dict) else item.get("headers") if isinstance(item.get("headers"), dict) else {}
            normalized_headers = {str(k).lower(): v for k, v in headers.items()}
            server = str(item.get("webserver") or item.get("web_server") or normalized_headers.get("server") or "")
            powered_by = str(normalized_headers.get("x-powered-by") or item.get("x_powered_by") or "")
            _record_server_header(db, row, server, powered_by, "httpx", {"raw": item})
            _upsert_http_security_headers(db, row, normalized_headers, "httpx", {"raw": item})
            technologies = item.get("tech") or item.get("technologies") or []
            if isinstance(technologies, str):
                technologies = [technologies]
            if isinstance(technologies, dict):
                technologies = list(technologies.keys())
            for tech in technologies:
                if tech:
                    label = str(tech).strip()
                    match = re.match(r"^(.+?)(?:[/ :]+v?([0-9][A-Za-z0-9._+-]*))$", label)
                    product, version = (match.group(1).strip(), match.group(2)) if match else (label, "")
                    _upsert_technology(db, row, "", product, version, "httpx", {"raw": item, "technology_label": label}, "observed" if version else "potential")
            reported_url = str(item.get("url") or item.get("input") or "")
            reported_host = (urlsplit(reported_url if "://" in reported_url else f"https://{reported_url}").hostname or "").lower().rstrip(".")
            # Keep the HTTPx seed URL tied to the hostname that was probed.
            # Redirects to shared SSO/landing hosts must not collapse the seed
            # inventory for multiple independently alive subdomains.
            live_url = reported_url if reported_host == host else f"https://{host}/"
            if not live_url.startswith(("http://", "https://")):
                live_url = f"https://{host}/"
            _store_url(db, group_id, live_url, "httpx", {
                "request": {"method": "GET"},
                "response": {"status_code": item.get("status_code"), "content_type": item.get("content_type", ""), "content_length": item.get("content_length")},
                "httpx": item,
            })
            parsed += 1
    elif tool == "nmap":
        try:
            xml_start = output.find("<?xml")
            xml_text = output[xml_start:] if xml_start >= 0 else output
            xml_end = xml_text.find("</nmaprun>")
            if xml_end >= 0:
                xml_text = xml_text[:xml_end + len("</nmaprun>")]
            try:
                root_xml = ElementTree.fromstring(xml_text)
            except ElementTree.ParseError:
                # The minimal requested Nmap command emits human-readable
                # output, not XML. Convert its host/port lines into the same
                # internal structure consumed by the inventory parser below.
                root_xml = ElementTree.Element("nmaprun")
                current_host = None
                for line in output.splitlines():
                    report = re.match(r"^Nmap scan report for (.+)$", line.strip())
                    if report:
                        label = report.group(1).strip()
                        hostname, address = label, ""
                        ip_match = re.match(r"^(.*?)\s+\(([^()]+)\)$", label)
                        if ip_match:
                            hostname, address = ip_match.group(1).strip(), ip_match.group(2).strip()
                        current_host = ElementTree.SubElement(root_xml, "host")
                        ElementTree.SubElement(current_host, "status", {"state": "up"})
                        try:
                            ipaddress.ip_address(address or hostname)
                            ElementTree.SubElement(current_host, "address", {"addr": address or hostname, "addrtype": "ipv4" if "." in (address or hostname) else "ipv6"})
                        except ValueError:
                            pass
                        if hostname and hostname != address:
                            hostnames_node = ElementTree.SubElement(current_host, "hostnames")
                            ElementTree.SubElement(hostnames_node, "hostname", {"name": hostname, "type": "user"})
                        ElementTree.SubElement(current_host, "ports")
                        continue
                    port_match = re.match(r"^\s*(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$", line, re.I)
                    if current_host is not None and port_match:
                        port_no, proto, service_name, details = port_match.groups()
                        port_node = ElementTree.SubElement(current_host.find("ports"), "port", {"protocol": proto.lower(), "portid": port_no})
                        ElementTree.SubElement(port_node, "state", {"state": "open"})
                        service_node = ElementTree.SubElement(port_node, "service", {"name": service_name})
                        details = details or ""
                        # Nmap service/version text is typically "product version (extra)".
                        if details:
                            product_version = re.match(r"^(.*?)(?:\s+(\d[\w.+~-]*))?(?:\s+\(.*\))?$", details)
                            if product_version:
                                product, version = product_version.groups()
                                if product:
                                    service_node.set("product", product.strip())
                                if version:
                                    service_node.set("version", version.strip())

            # Build an IP-to-assets index from the already inventoried DNS/HTTP
            # observations. This lets batch Nmap results map back to the original
            # in-scope host even when reverse DNS does not return a hostname.
            ip_index: dict[str, list[Asset]] = {}
            group_assets = db.scalars(
                select(Asset).join(AssetGroupMembership).where(
                    AssetGroupMembership.group_id == group_id
                )
            ).all()
            group_asset_ids = [row.id for row in group_assets]
            service_index: dict[tuple[int, int, str], Service] = {}
            if group_asset_ids:
                current_services = db.scalars(
                    select(Service).where(Service.asset_id.in_(group_asset_ids))
                ).all()
                service_index = {
                    (row.asset_id, row.port, row.protocol): row for row in current_services
                }
            for known_asset in group_assets:
                for known_ip in re.split(r"[,\s]+", known_asset.ip_address or ""):
                    known_ip = known_ip.strip()
                    if known_ip:
                        ip_index.setdefault(known_ip, []).append(known_asset)

            for host_node in root_xml.findall(".//host"):
                status_node = host_node.find("status")
                if status_node is not None and status_node.attrib.get("state") not in (None, "up"):
                    continue

                address = ""
                for address_node in host_node.findall("address"):
                    candidate_address = address_node.attrib.get("addr", "")
                    try:
                        ipaddress.ip_address(candidate_address)
                        address = candidate_address
                        break
                    except ValueError:
                        continue
                names = [
                    n.attrib.get("name", "").strip().lower().rstrip(".")
                    for n in host_node.findall(".//hostname")
                    if n.attrib.get("name")
                ]
                scoped_names = [name for name in names if in_scope(name)]
                assets_for_host: list[Asset] = []

                for hostname in scoped_names:
                    asset = _asset(db, group_id, hostname, "nmap", commit=False)
                    if asset is not None and all(existing.id != asset.id for existing in assets_for_host):
                        assets_for_host.append(asset)

                # Nmap scans deduplicated IPs. Preserve the IP-to-hostname
                # association even when reverse DNS returns a single alias for
                # an address shared by multiple authorized hostnames.
                ip_assets = list({a.id: a for a in ip_index.get(address, [])}.values()) if address else []
                for ip_asset in ip_assets:
                    if all(existing.id != ip_asset.id for existing in assets_for_host):
                        assets_for_host.append(ip_asset)

                # For an individual host execution, the requested in-scope FQDN
                # is a valid association when Nmap emits only an IP address.
                if not assets_for_host and not input_path and in_scope(target) and not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", target):
                    asset = _asset(db, group_id, target, "nmap", commit=False)
                    if asset is not None:
                        assets_for_host.append(asset)

                for asset in assets_for_host:
                    if address:
                        asset.ip_address = address[:64]
                    for port_node in host_node.findall(".//port"):
                        state = port_node.find("state")
                        if state is None or state.attrib.get("state") != "open":
                            continue
                        try:
                            port = int(port_node.attrib.get("portid", "0"))
                        except (TypeError, ValueError):
                            continue
                        protocol = (port_node.attrib.get("protocol") or "tcp").lower()
                        svc = port_node.find("service")
                        service_name = svc.attrib.get("name", "unknown") if svc is not None else "unknown"
                        product = svc.attrib.get("product", "") if svc is not None else ""
                        version = svc.attrib.get("version", "") if svc is not None else ""
                        evidence = {
                            "ip": address,
                            "hostnames": scoped_names,
                            "source": "nmap",
                            "method": "nmap-service-version-detection",
                            "asset_association": "shared_resolved_ip" if len(ip_assets) > 1 else "hostname_or_resolved_ip",
                            "shared_ip_asset_count": len(ip_assets),
                        }
                        service_key = (asset.id, port, protocol)
                        effective_product = product or service_name
                        if effective_product:
                            if port in (80, 443, 8000, 8080, 8081, 8443, 8888) and re.search(r"(?i)apache|nginx|openresty|microsoft-iis|litespeed|caddy", effective_product):
                                _record_server_header(db, asset, f"{effective_product}/{version}".rstrip("/"), "", "nmap", evidence)
                            else:
                                _upsert_technology(db, asset, service_name or "Nmap", effective_product, version, "nmap", evidence, "observed")
                        existing = service_index.get(service_key)
                        if existing is None:
                            existing = Service(
                                asset_id=asset.id,
                                port=port,
                                protocol=protocol,
                                service_name=service_name,
                                product=product,
                                version=version,
                                evidence=evidence,
                            )
                            db.add(existing)
                            service_index[service_key] = existing
                        else:
                            existing.service_name = service_name or existing.service_name
                            existing.product = product or existing.product
                            existing.version = version or existing.version
                            existing.evidence = evidence
                            existing.observed_at = datetime.now(timezone.utc)
                        parsed += 1
        except ElementTree.ParseError:
            _log(db, job.id, "Nmap output could not be parsed as XML; raw artifact retained", "WARNING")
    elif tool == "nuclei":
        for item in _parse_json_lines(output):
            info = item.get("info", {}) or {}
            matched = item.get("matched-at") or item.get("host") or target
            host = re.sub(r"^https?://", "", matched).split("/")[0].split(":")[0]
            if not in_scope(host):
                continue
            asset = _asset(db, group_id, host, tool)
            title = info.get("name") or item.get("template-id") or "Nuclei finding"
            severity = (info.get("severity") or "informational").lower()
            classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
            cve_ids = _extract_cve_ids_from_nuclei(item)
            classification_score = classification.get("cvss-score") or classification.get("cvss_score")
            try:
                cvss_score = float(classification_score) if classification_score is not None else None
            except (TypeError, ValueError):
                cvss_score = None
            finding_evidence = {
                "template_id": item.get("template-id"),
                "matched_at": matched,
                "reference": info.get("reference"),
                "matcher_name": item.get("matcher-name"),
                "cve_ids": cve_ids,
                "cvss_score": cvss_score,
                "classification": classification,
                "scan_job_id": job.id,
                "raw": item,
            }
            _create_finding(
                db, asset, str(title), "vulnerability", severity, "nuclei",
                str(info.get("description") or "Template-based detection; analyst validation required."),
                finding_evidence, "potential",
            )
            findings += 1
            parsed += 1
    elif tool in ("katana", "gau", "waybackurls"):
        if tool == "katana":
            for item in _parse_json_lines(output):
                request = item.get("request", {}) if isinstance(item.get("request"), dict) else {}
                response = item.get("response", {}) if isinstance(item.get("response"), dict) else {}
                url = request.get("endpoint") or item.get("url") or item.get("endpoint") or ""
                if url:
                    _store_url(db, group_id, url, tool, {
                        "request": {"method": request.get("method", "GET")},
                        "response": {"status_code": response.get("status_code"), "content_type": response.get("content_type", "")},
                        "raw_links": item.get("raw_links", []) if isinstance(item.get("raw_links"), list) else [],
                        "raw": item,
                    })
                    parsed += 1
            # Be tolerant of plain-text output if an older Katana build is used.
            if parsed == 0:
                for line in output.splitlines():
                    url = line.strip()
                    if url.startswith(("http://", "https://")):
                        _store_url(db, group_id, url, tool, {"raw": line[:1000]})
                        parsed += 1
        else:
            for line in output.splitlines():
                url = line.strip()
                if url.startswith(("http://", "https://")):
                    _store_url(db, group_id, url, tool, {"raw": line[:1000]})
                    parsed += 1
    elif tool == "curl":
        for item in _parse_json_lines(output):
            url = str(item.get("url") or "")
            response = item.get("response") if isinstance(item.get("response"), dict) else {}
            host = (urlsplit(url).hostname or "").lower().rstrip(".")
            if not url or not in_scope(host):
                continue
            _store_url(db, group_id, url, tool, {
                "request": {"method": "GET"},
                "response": {"status_code": response.get("status_code"), "content_type": response.get("content_type", ""), "content_length": response.get("content_length") or (response.get("headers") or {}).get("content-length")},
                "headers": response.get("headers", {}),
                "remote_ip": response.get("remote_ip", ""),
                "raw_links": item.get("raw_links", []) if isinstance(item.get("raw_links"), list) else [],
            })
            asset = _asset(db, group_id, host, tool, commit=False)
            if asset:
                for technology in item.get("technologies", []) if isinstance(item.get("technologies"), list) else []:
                    _upsert_technology(db, asset, str(technology.get("vendor") or ""), str(technology.get("product") or ""), str(technology.get("version") or ""), "curl", {"url": url, "evidence": technology}, "observed" if technology.get("version") else "potential")
                if response.get("remote_ip"):
                    asset.ip_address = str(response.get("remote_ip"))[:64]
                _record_server_header(db, asset, str(response.get("server") or ""), str(response.get("x_powered_by") or ""), "curl", {"url": url, "status_code": response.get("status_code")})
                # Security headers are first-class HTTP observations, never technology fingerprints.
                headers = {str(k).lower(): str(v) for k, v in (response.get("headers") or {}).items()}
                _upsert_http_security_headers(db, asset, headers, "curl", {"url": url, "status_code": response.get("status_code")})
                if response.get("status_code") is not None:
                    asset.http_status = response.get("status_code")
                    asset.status = "http_live"
            parsed += 1
    elif tool in ("dirsearch", "ffuf"):
        records = _extract_ffuf_records(output) if tool == "ffuf" else _extract_dirsearch_records(output)
        base = target if target.startswith(("http://", "https://")) else f"https://{target}"
        for item in records:
            raw_url = str(item.get("url") or item.get("path") or item.get("url_path") or item.get("location") or "")
            if not raw_url:
                continue
            url = urljoin(base, raw_url)
            host = (urlsplit(url).hostname or "").lower().rstrip(".")
            if not in_scope(host) or is_nested_below_file_path(url):
                continue
            status = item.get("status") or item.get("status_code") or item.get("statusCode") or item.get("http_status")
            try:
                status = int(status) if status is not None else None
            except (TypeError, ValueError):
                status = None
            response_length = next((item.get(key) for key in ("content_length", "content-length", "length") if item.get(key) is not None), None)
            try:
                response_length = int(response_length) if response_length is not None else None
            except (TypeError, ValueError):
                response_length = None
            _store_url(db, group_id, url, tool, {"response": {"status_code": status, "content_length": response_length}, tool: item, "scan_job_id": job.id})
            parsed += 1
            path_lower = urlsplit(url).path.lower()
            sensitive = any(token in path_lower for token in ("/.env", "/.git/config", ".sql", ".bak", ".old", "/backup", "/dump", "/phpinfo.php", "/server-status"))
            if sensitive and status in (200, 206):
                asset = _asset(db, group_id, host, tool, commit=False)
                _create_finding(db, asset, f"Potential sensitive resource exposed: {urlsplit(url).path}", "exposure", "high", tool,
                                "Directory discovery returned a successful response for a path commonly associated with sensitive configuration or backup data. Analyst validation is required.",
                                {"url": url, "http_status": status, tool: item, "scan_job_id": job.id}, "potential")
                findings += 1
    elif tool == "whatweb":
        for record in _whatweb_records(output):
            raw_target = str(record.get("target") or record.get("url") or record.get("target_url") or "")
            if not raw_target:
                continue
            url = raw_target if raw_target.startswith(("http://", "https://")) else f"https://{raw_target}"
            host = (urlsplit(url).hostname or "").lower().rstrip(".")
            if not in_scope(host):
                continue
            asset = _asset(db, group_id, host, tool, commit=False)
            if asset is None:
                continue
            plugins = record.get("plugins") if isinstance(record.get("plugins"), dict) else {}
            ignored_plugins = {"info", "country", "email", "frame", "html5", "ip", "meta-generator-placeholder", "opengraphprotocol", "open-graph-protocol", "script", "title", "uncommonheaders", "uncommon-headers", "x-ua-compatible", "redirectlocation", "redirect-location", "cookie", "cookies", "httponly", "x-xss-protection", "xssprotection", "smtp", "pop3", "imap", "dns"}
            aliases = {"jquery": "jQuery", "cloudflare": "Cloudflare", "wordpress": "WordPress", "bootstrap": "Bootstrap", "php": "PHP"}
            header_plugin_names = {re.sub(r"[^a-z0-9]+", "", key): key for key in HTTP_SECURITY_HEADERS}
            observed_security_headers = {}
            for plugin_name, details in plugins.items():
                plugin_key = re.sub(r"[^a-z0-9]+", "", str(plugin_name).lower())
                details = details if isinstance(details, dict) else {"version": [str(details)]}
                raw_versions = details.get("version") or details.get("versions") or details.get("string") or []
                if isinstance(raw_versions, str):
                    raw_versions = [raw_versions]
                version = str(raw_versions[0]) if raw_versions else ""
                if plugin_key != "metagenerator":
                    version = version[:120]
                else:
                    version = version[:2000]
                if plugin_key == "plesk" and version.lower() in {"lin", "linux", "unix"}:
                    version = ""
                if not version:
                    values = details.get("string") or []
                    if isinstance(values, str):
                        values = [values]
                    version = str(values[0])[:120] if values else ""
                if plugin_key in header_plugin_names:
                    observed_security_headers[header_plugin_names[plugin_key]] = version
                    parsed += 1
                elif plugin_key in ("httpserver", "webserver", "server"):
                    _record_server_header(db, asset, version or str(plugin_name), "", "whatweb", {"raw": record})
                    parsed += 1
                elif plugin_key in ("xpoweredby", "poweredby"):
                    _record_server_header(db, asset, "", version, "whatweb", {"raw": record})
                    parsed += 1
                elif plugin_key in ignored_plugins or plugin_key in {"metagenerator", "metagenerator"}:
                    if plugin_key == "metagenerator" and version:
                        # MetaGenerator often contains several independently versioned products.
                        for tech_name, tech_version in re.findall(r"([A-Za-z][A-Za-z0-9 ._+/-]{1,70}?)\s+([0-9]+(?:\.[0-9A-Za-z_-]+)+)", version):
                            tech_name = re.sub(r"\s+", " ", tech_name).strip(" ;,.-")
                            if tech_name and tech_name.lower() not in ("features", "settings", "plugins", "powered by"):
                                _upsert_technology(db, asset, "WhatWeb", tech_name[:160], tech_version[:120], "whatweb", {"raw": record, "meta_generator": True}, "observed")
                                parsed += 1
                elif plugin_key in {"script", "uncommonheaders", "country", "ip", "title", "email"}:
                    continue
                else:
                    canonical = aliases.get(plugin_key, str(plugin_name))
                    _upsert_technology(db, asset, "WhatWeb", canonical, version, "whatweb", {"raw": record}, "observed" if version else "potential")
                    parsed += 1
            if observed_security_headers:
                _upsert_http_security_headers(db, asset, observed_security_headers, "whatweb", {"raw": record})
            if record.get("http_status"):
                try:
                    asset.http_status = int(record["http_status"])
                    asset.status = "http_live"
                except (TypeError, ValueError):
                    pass
            # The text-mode fallback may have no structured plugin dictionary.
            if not plugins and record.get("raw_line"):
                ignored = {"info", "country", "email", "frame", "html5", "ip", "metagenerator", "script", "title", "uncommonheaders", "x-ua-compatible", "open-graph-protocol", "cookie", "cookies", "httponly", "x-xss-protection", "xssprotection", "smtp", "pop3", "imap", "dns"}
                for key, value in re.findall(r"([A-Za-z0-9_.-]+)\[([^\]]+)\]", str(record["raw_line"])):
                    key_lower = key.lower()
                    if key_lower in ("httpserver", "webserver", "server"):
                        _record_server_header(db, asset, value, "", "whatweb", {"raw": record["raw_line"]})
                    elif key_lower in ("x-powered-by", "xpoweredby", "poweredby"):
                        _record_server_header(db, asset, "", value, "whatweb", {"raw": record["raw_line"]})
                    elif key_lower not in ignored:
                        canonical = {"jquery": "jQuery", "cloudflare": "Cloudflare", "wordpress": "WordPress", "bootstrap": "Bootstrap", "php": "PHP"}.get(key_lower, key)
                        _upsert_technology(db, asset, "WhatWeb", canonical, value, "whatweb", {"raw": record["raw_line"]}, "observed")
                    parsed += 1
    elif tool == "wafw00f":
        for line in output.splitlines():
            match = re.search(r"https?://[^\s]+", line)
            if not match:
                continue
            host = urlsplit(match.group(0)).hostname or ""
            if not in_scope(host):
                continue
            detected = re.search(r"is behind\s+(.+?)(?:\.|$)", line, re.IGNORECASE)
            if detected:
                asset = _asset(db, group_id, host, tool)
                product = detected.group(1).strip(" .")[:160]
                if asset and product:
                    exists = db.scalar(select(Technology).where(Technology.asset_id == asset.id, Technology.product == product))
                    if exists is None:
                        db.add(Technology(asset_id=asset.id, vendor="WAF", product=product, version="", confidence="potential", evidence={"source": "wafw00f", "raw": line[:2000]}))
                parsed += 1
    elif tool in ("sslscan", "ssh-audit"):
        try:
            audited_targets = [x.strip() for x in Path(input_path).read_text(encoding="utf-8").splitlines() if x.strip()] if input_path else [target]
        except OSError:
            audited_targets = [target]
        for line in output.splitlines():
            lowered = line.lower()
            rsa_match = re.search(r"rsa.{0,40}?(\d{3,4})\s*(?:bits|bit)|(?:^|\D)(\d{3,4})\s*bits", lowered)
            rsa_weak = bool(rsa_match and int(next(x for x in rsa_match.groups() if x)) < 2048)
            legacy_protocol = bool(re.search(r"sslv?[23]|tlsv?1[._ ](?:0|1)(?:\D|$)", lowered))
            weak_markers = ("weak", "expired", "self-signed", "deprecated", "vulnerable", "sha1", "diffie-hellman-group1", "arcfour", "rc4", "3des", "des-cbc", "null cipher", "export cipher", "md5")
            if not (any(token in lowered for token in weak_markers) or legacy_protocol or rsa_weak):
                continue
            lowered_line = line.lower()
            audited_target = next((candidate for candidate in sorted(audited_targets, key=len, reverse=True) if candidate.lower() in lowered_line or candidate.rsplit(":", 1)[0].strip("[]").lower() in lowered_line), audited_targets[0] if len(audited_targets) == 1 else None)
            if not audited_target:
                continue
            host = audited_target.rsplit(":", 1)[0].strip("[]") if ":" in audited_target else audited_target
            if not in_scope(host):
                continue
            asset = _asset(db, group_id, host, tool)
            if not asset:
                continue
            severe = legacy_protocol or rsa_weak or any(x in lowered for x in ("expired", "vulnerable", "diffie-hellman-group1"))
            _create_finding(db, asset, f"{tool} security finding: {line.strip()[:180]}", "tls_security" if tool == "sslscan" else "ssh_security", "high" if severe else "medium", tool, "Potentially weak or outdated TLS/SSH configuration. Review the reported protocol and algorithm; replace weak or undersized RSA keys where possible.", {"endpoint": audited_target, "raw": line.strip()[:2000], "tool_output": output[:12000]}, "observed")
            findings += 1
            parsed += 1
    else:
        parsed = len(output.splitlines())
    db.commit()
    return {"parsed_records": parsed, "discovered_hosts": len(discovered), "findings": findings, "discovered": sorted(discovered)}


def _ensure_scan_group(db: Session, job: ScanJob) -> AssetGroup:
    """Resolve or generate an Asset Group from an authorized Full Scan job."""
    if job.group_id:
        group = db.get(AssetGroup, job.group_id)
        if group is None:
            raise ValueError("Asset group no longer exists")
        return group

    if job.job_type != "full_scan":
        raise ValueError("This scan type requires an existing asset group")

    params = job.parameters or {}
    if not params.get("authorization_confirmed"):
        raise ValueError("The root domain was not confirmed as authorized")
    root = normalize_domain(job.target or params.get("root_domain", ""))

    # Serialize first-time group creation for the same root on PostgreSQL.
    # This prevents two concurrent first scans from creating duplicate groups.
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:root_domain))"), {"root_domain": root})

    scope = db.scalar(
        select(ScopeEntry)
        .where(ScopeEntry.value == root, ScopeEntry.status == "authorized")
        .join(AssetGroup, AssetGroup.id == ScopeEntry.group_id)
        .where(AssetGroup.user_owner == (job.requested_by or "local-operator"))
        .order_by(ScopeEntry.id)
        .limit(1)
    )
    if scope:
        group = db.get(AssetGroup, scope.group_id)
        if group is None:
            raise ValueError("Authorized scope exists but its asset group is missing")
        log_message = f"Reusing existing Asset Group #{group.id} for {root}"
    else:
        group = AssetGroup(
            name=root,
            owner="",
            user_owner=job.requested_by or "local-operator",
            criticality="medium",
            description="Automatically generated from authorized reconnaissance scan history.",
        )
        db.add(group)
        db.flush()
        db.add(ScopeEntry(
            group_id=group.id,
            value=root,
            scope_type="domain",
            status="authorized",
            authorization_reference=str(params.get("authorization_reference") or "Operator-confirmed authorization")[:255],
            approved_by=job.requested_by or "operator",
        ))
        db.flush()
        log_message = f"Created Asset Group #{group.id} automatically from scan target {root}"

    root_asset = _asset(db, group.id, root, "scan-target", asset_type="root_domain", commit=False)
    if root_asset is not None:
        root_asset.asset_type = "root_domain"
    job.group_id = group.id
    db.add(ScanLog(job_id=job.id, level="INFO", message=log_message[:4000]))
    db.commit()
    db.refresh(group)
    return group


def _write_target_file(values: list[str]) -> str:
    handle = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False)
    try:
        handle.write("\n".join(dict.fromkeys(v.strip() for v in values if v and v.strip())) + "\n")
        return handle.name
    finally:
        handle.close()


def _group_resolved_ip_targets(db: Session, group_id: int, hostnames: list[str] | None = None) -> list[str]:
    """Return deduplicated, syntactically valid IPs already observed in this authorized group."""
    rows = db.scalars(
        select(Asset).join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
        .where(AssetGroupMembership.group_id == group_id, Asset.ip_address != "", *([Asset.value.in_(hostnames)] if hostnames else []))
        .order_by(Asset.value)
    ).all()
    values: set[str] = set()
    for row in rows:
        for raw in re.split(r"[,\s]+", row.ip_address or ""):
            candidate = raw.strip()
            if not candidate:
                continue
            try:
                values.add(str(ipaddress.ip_address(candidate)))
            except ValueError:
                continue
    return sorted(values, key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))))


def _ensure_live_host_seed_urls(db: Session, group_id: int, hostnames: list[str] | None = None) -> int:
    """Ensure every HTTP-live asset has at least one persisted URL inventory row."""
    rows = db.scalars(
        select(Asset).join(AssetGroupMembership).where(
            AssetGroupMembership.group_id == group_id,
            Asset.status == "http_live",
            *([Asset.value.in_(hostnames)] if hostnames else []),
        ).order_by(Asset.value)
    ).all()
    added = 0
    for asset in rows:
        existing_seed = db.scalar(
            select(DiscoveredURL.id).where(
                DiscoveredURL.asset_id == asset.id,
                DiscoveredURL.source.in_(["httpx", "curl", "live-host-seed"]),
            ).limit(1)
        )
        if existing_seed:
            continue
        seed_url = f"https://{asset.value}/"
        if _store_url(db, group_id, seed_url, "live-host-seed", {
            "source": "full_scan_live_host_fallback",
            "response": {"status_code": asset.http_status},
            "note": "A live hostname had no persisted HTTPx/cURL seed URL; this canonical in-scope URL preserves its inventory association.",
        }):
            added += 1
    db.commit()
    return added


def _group_live_urls(db: Session, group_id: int, hostnames: list[str] | None = None) -> list[str]:
    rows = db.scalars(
        select(Asset).join(AssetGroupMembership).where(
            AssetGroupMembership.group_id == group_id,
            Asset.status == "http_live",
            *([Asset.value.in_(hostnames)] if hostnames else []),
        ).order_by(Asset.value)
    ).all()
    urls: list[str] = []
    for asset in rows:
        observed = db.scalar(
            select(DiscoveredURL).where(
                DiscoveredURL.asset_id == asset.id,
                DiscoveredURL.source.in_(["httpx", "curl", "live-host-seed"]),
            ).order_by(desc(DiscoveredURL.last_seen)).limit(1)
        )
        candidate = observed.url if observed else f"https://{asset.value}/"
        if candidate not in urls:
            urls.append(candidate)
    return urls


def _recheck_existing_group_hosts(db: Session, group_id: int, roots: list[str]) -> list[str]:
    """Reset and return known in-scope subdomains so every Full Scan re-probes them."""
    existing_assets = db.scalars(
        select(Asset).join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
        .where(AssetGroupMembership.group_id == group_id, Asset.asset_type != "root_domain")
        .order_by(Asset.value)
    ).all()
    hosts: list[str] = []
    for asset in existing_assets:
        if not any(hostname_in_root(asset.value, root) for root in roots):
            continue
        hosts.append(asset.value)
        asset.status = "discovered"
        asset.dns_status = "unknown"
        asset.http_status = None
        asset.ip_address = ""
    db.commit()
    return hosts


def _group_web_coverage(db: Session, group_id: int) -> dict[str, int]:
    """Count distinct hosts represented in web and service inventories."""
    membership = AssetGroupMembership.group_id == group_id
    live_hosts = db.scalar(
        select(func.count(func.distinct(Asset.id))).join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
        .where(membership, Asset.status == "http_live")
    ) or 0
    url_hosts = db.scalar(
        select(func.count(func.distinct(DiscoveredURL.asset_id)))
        .join(Asset, DiscoveredURL.asset_id == Asset.id)
        .join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
        .where(membership)
    ) or 0
    directory_hosts = db.scalar(
        select(func.count(func.distinct(DiscoveredURL.asset_id)))
        .join(Asset, DiscoveredURL.asset_id == Asset.id)
        .join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
        .where(membership, DiscoveredURL.source.in_(["dirsearch", "ffuf"]))
    ) or 0
    service_hosts = db.scalar(
        select(func.count(func.distinct(Service.asset_id)))
        .join(Asset, Service.asset_id == Asset.id)
        .join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
        .where(membership)
    ) or 0
    return {"http_live_hosts": int(live_hosts), "url_hosts": int(url_hosts), "directory_hosts": int(directory_hosts), "service_hosts": int(service_hosts)}


def run_scan_job(job_id: int):
    from ..database import SessionLocal
    db = SessionLocal()
    job = db.get(ScanJob, job_id)
    if job is None:
        db.close(); return
    try:
        started_at = datetime.now(timezone.utc)
        claimed = db.execute(
            update(ScanJob).where(ScanJob.id == job_id, ScanJob.status != "cancelled")
            .values(status="running", started_at=started_at)
        )
        db.commit()
        if claimed.rowcount != 1:
            return
        job = db.get(ScanJob, job_id)
        _log(db, job.id, f"Job #{job.id} started: {job.job_type}")
        group = _ensure_scan_group(db, job)
        roots = assert_group_has_authorized_scope(db, group)
        summary = {"steps": [], "findings": 0, "assets_discovered": 0, "urls_discovered": 0, "technologies_discovered": 0}

        def record_step(tool: str, target: str, output: str, input_path: str | None = None, options: dict | None = None, processing_output: str | None = None):
            artifact = _store_artifact(db, job.id, tool, target, output)
            parsed = _process_tool_output(db, job, group.id, tool, target, processing_output if processing_output is not None else output, input_path=input_path)
            summary["steps"].append({"tool": tool, "target": target, **parsed, "artifact": artifact})
            summary["findings"] += parsed.get("findings", 0)
            summary["urls_discovered"] += parsed.get("parsed_records", 0) if tool in ("katana", "gau", "waybackurls", "curl", "dirsearch", "ffuf") else 0
            if tool in ("httpx", "nmap", "whatweb", "wafw00f"):
                summary["technologies_discovered"] = db.scalar(
                    select(func.count(Technology.id)).join(Asset).join(AssetGroupMembership).where(AssetGroupMembership.group_id == group.id)
                ) or 0
            return parsed

        def run_list_tool(tool: str, values: list[str], target_for_log: str, options: dict | None = None):
            values = list(dict.fromkeys(v.strip() for v in values if v and v.strip()))
            if not values:
                _log(db, job.id, f"[{tool}] No eligible targets; skipped", "WARNING")
                return None
            if not shutil.which(TOOL_MAP[tool]["binary"]):
                _log(db, job.id, f"[{tool}] binary not installed; skipped", "WARNING")
                return None
            input_file = _write_target_file(values)
            try:
                output = _stream_process(db, job, tool, target_for_log, options or {}, input_file, group_id=group.id)
                return record_step(tool, target_for_log, output, input_path=input_file, options=options)
            finally:
                try:
                    os.unlink(input_file)
                except OSError:
                    pass

        def safe_run_list_tool(tool: str, values: list[str], target_for_log: str, options: dict | None = None):
            try:
                return run_list_tool(tool, values, target_for_log, options)
            except Exception as exc:
                summary.setdefault("stage_errors", []).append({"tool": tool, "error": str(exc)[:1000]})
                _log(db, job.id, f"[{tool}] stage failed: {exc}; continuing with remaining stages", "WARNING")
                return None

        # Defined for every branch below: vulnerability_scan and the shared
        # crawl/archive stages reference it even though only Full Scan populates it.
        direct_targets = (job.parameters or {}).get("direct_targets", [])
        if job.job_type == "threat_hunt":
            from .correlation import correlate_asset_inventory
            result = correlate_asset_inventory(db)
            summary.update(result)
            _log(db, job.id, f"Threat correlation completed: {result}")
        elif job.job_type == "incident_check":
            _log(db, job.id, "Incident Check requires a connected telemetry source (Wazuh/SIEM/EDR). No telemetry connector is configured.", "WARNING")
            summary["message"] = "No telemetry integration configured; no incident detection was claimed."
        elif job.job_type == "tool":
            tool = job.tool_name
            target, _ = assert_target_authorized(db, group.id, job.target)
            input_path = _write_target_file([target])
            try:
                output = _stream_process(db, job, tool, target, job.parameters or {}, input_path, group_id=group.id)
                record_step(tool, target, output, input_path=input_path, options=job.parameters or {})
            finally:
                try:
                    os.unlink(input_path)
                except OSError:
                    pass
        elif job.job_type == "full_scan":
            _log(db, job.id, "Full Scan workflow: discovery → DNS → HTTP → Nmap → cURL → Katana → archives → fingerprints → content discovery → Nuclei")
            # Recheck all previously inventoried in-scope subdomains, not only
            # the root/new passive-discovery output. This prevents stale
            # http_live status from inflating the alive count and ensures every
            # known hostname participates in the current run.
            additional_targets = (job.parameters or {}).get("additional_targets", [])
            previously_known_hosts = [] if direct_targets else _recheck_existing_group_hosts(db, group.id, roots)
            targets = list(direct_targets) if direct_targets else list(roots) + previously_known_hosts
            # User-supplied subdomains supplement normal discovery. Validate
            # again in the worker so queued jobs cannot bypass active scope.
            scoped_additional = [
                hostname for hostname in additional_targets
                if any(hostname_in_root(hostname, root) for root in roots)
            ]
            targets.extend(scoped_additional)
            if scoped_additional:
                _log(db, job.id, f"[manual-target] Added {len(scoped_additional)} explicitly supplied in-scope subdomain(s)")
            if previously_known_hosts:
                _log(db, job.id, f"[discovery] Rechecking {len(previously_known_hosts)} previously inventoried in-scope subdomain(s)")
            if direct_targets:
                _log(db, job.id, f"[direct-target] Scanning only {len(direct_targets)} user-supplied hostname(s); passive discovery is bypassed")
            discovery_tools = [] if (job.parameters or {}).get("direct_only") else [
                t for t in (job.parameters or {}).get("discovery_tools", ["subfinder"])
                if t in ("subfinder", "amass", "assetfinder", "findomain")
            ]
            for root in roots:
                for tool in discovery_tools:
                    if not shutil.which(TOOL_MAP[tool]["binary"]):
                        _log(db, job.id, f"[{tool}] binary not installed; skipped", "WARNING")
                        continue
                    output = _stream_process(db, job, tool, root, {}, group_id=group.id)
                    parsed = record_step(tool, root, output)
                    targets.extend(parsed.get("discovered", []))
            targets = sorted(set(targets))
            _log(db, job.id, f"Discovery yielded {len(targets)} unique root/subdomain targets")

            # DNS resolution and HTTP probing populate the base asset inventory.
            _log(db, job.id, f"[dnsx/httpx] Probing {len(targets)} unique in-scope root/subdomain target(s)")
            safe_run_list_tool("dnsx", targets, roots[0], {"rate_limit": 5, "tool_timeout_seconds": 180})
            httpx_result = safe_run_list_tool("httpx", targets, roots[0], {"rate_limit": 5, "tool_timeout_seconds": 240})
            httpx_parsed = (httpx_result or {}).get("parsed_records", 0)
            fallback_seed_count = _ensure_live_host_seed_urls(db, group.id, direct_targets or None)
            if fallback_seed_count:
                _log(db, job.id, f"[url-inventory] Added {fallback_seed_count} canonical seed URL(s) for HTTP-live host(s) missing a persisted HTTPx/cURL seed")
            current_live_urls = _group_live_urls(db, group.id, direct_targets or None)
            _log(db, job.id, f"[httpx] Parsed {httpx_parsed} live response record(s); {len(current_live_urls)} distinct HTTP-live host URL(s) are eligible for web stages")

            # Full TCP port coverage for every unique resolved, in-scope IP.
            # No target-count cap: batching is only to keep command lines manageable.
            nmap_targets = _group_resolved_ip_targets(db, group.id, direct_targets or None)
            if not nmap_targets:
                _log(db, job.id, "[nmap] No resolved IP addresses in the authorized asset group; Nmap skipped.", "WARNING")
                summary["nmap_targets"] = 0
                summary["nmap_batches"] = 0
            else:
                batch_size = max(1, min(settings.nmap_batch_size, 50))
                batches = [nmap_targets[i:i + batch_size] for i in range(0, len(nmap_targets), batch_size)]
                completed_batches = 0
                _log(db, job.id, f"[nmap] Starting service/version scan for {len(nmap_targets)} unique resolved IPs in {len(batches)} batch(es)")
                for batch_no, batch in enumerate(batches, start=1):
                    _log(db, job.id, f"[nmap] Batch {batch_no}/{len(batches)}: {len(batch)} IP target(s); all TCP ports; no execution timeout")
                    try:
                        run_list_tool("nmap", batch, roots[0], {
                            "rate_limit": 5,
                            "all_ports": True,
                        })
                        completed_batches += 1
                    except TimeoutError as exc:
                        # An over-budget Nmap batch must not prevent URL discovery,
                        # technology fingerprinting or the remaining scan stages.
                        summary.setdefault("nmap_failed_batches", []).append({
                            "batch": batch_no, "targets": batch, "error": str(exc)[:500],
                        })
                        _log(db, job.id, f"[nmap] {exc}; continuing with remaining Full Scan stages", "WARNING")
                        continue
                    except (OSError, RuntimeError, ValueError) as exc:
                        summary.setdefault("nmap_failed_batches", []).append({
                            "batch": batch_no, "targets": batch, "error": str(exc)[:500],
                        })
                        _log(db, job.id, f"[nmap] batch failed: {exc}; continuing with remaining Full Scan stages", "WARNING")
                        continue
                summary["nmap_targets"] = len(nmap_targets)
                summary["nmap_batches"] = completed_batches
                resolved_asset_count = db.scalar(
                    select(func.count(Asset.id)).join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
                    .where(AssetGroupMembership.group_id == group.id, Asset.ip_address != "")
                ) or 0
                service_host_count = db.scalar(
                    select(func.count(func.distinct(Service.asset_id))).join(Asset).join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
                    .where(AssetGroupMembership.group_id == group.id)
                ) or 0
                service_row_count = db.scalar(
                    select(func.count(Service.id)).join(Asset).join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
                    .where(AssetGroupMembership.group_id == group.id)
                ) or 0
                _log(db, job.id, f"[nmap] Resolved hostname records: {resolved_asset_count}; unique IP targets scanned: {len(nmap_targets)}; hostnames with open-service evidence: {service_host_count}; service records: {service_row_count}")
                if completed_batches < len(batches):
                    summary["nmap_skipped_targets"] = sum(len(b) for b in batches[completed_batches:])

            live_urls = _group_live_urls(db, group.id, direct_targets or None)
            # Do not let a partial HTTPx result narrow the cURL verification set.
            # Recheck every DNS-resolved, in-scope subdomain over HTTPS (with an
            # HTTP fallback when TLS fails), plus any already HTTP-live URL whose
            # address is not represented in the DNS inventory.
            resolved_assets = db.scalars(
                select(Asset).join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
                .where(AssetGroupMembership.group_id == group.id, Asset.ip_address != "", *([Asset.value.in_(direct_targets)] if direct_targets else []))
                .order_by(Asset.value)
            ).all()
            curl_seeds = [
                f"https://{asset.value}/" for asset in resolved_assets
                if asset.asset_type != "root_domain" and any(hostname_in_root(asset.value, root) for root in roots)
            ]
            curl_targets = list(dict.fromkeys(live_urls + curl_seeds))
            if not curl_targets:
                curl_targets = [f"https://{host}/" for host in direct_targets] if direct_targets else [f"https://{root}/" for root in roots]
            _log(db, job.id, f"[curl] Verifying {len(curl_targets)} authorized hostname(s): {len(live_urls)} already HTTP-live and {len(curl_seeds)} DNS-resolved subdomain seed(s); HTTPS with HTTP fallback")
            safe_run_list_tool("curl", curl_targets, roots[0], {"max_hosts": 999999, "max_pages_per_host": 8, "timeout": 12})
            # Refresh from DB after cURL may have discovered hosts that HTTPx missed.
            live_urls = _group_live_urls(db, group.id, direct_targets or None)

            # Run the fallback for BOTH cURL branches. This catches assets that
            # became HTTP-live during the fallback path as well as hosts whose
            # HTTPx observation did not create a URL inventory row.
            fallback_seed_count = _ensure_live_host_seed_urls(db, group.id, direct_targets or None)
            if fallback_seed_count:
                _log(db, job.id, f"[url-inventory] Added {fallback_seed_count} canonical fallback seed URL(s) after HTTP/cURL probing")
            live_urls = _group_live_urls(db, group.id, direct_targets or None)

            group_asset_ids = select(AssetGroupMembership.asset_id).where(AssetGroupMembership.group_id == group.id)
            service_rows = db.scalars(select(Service).where(Service.asset_id.in_(group_asset_ids))).all()
            tls_ports = {443, 465, 636, 853, 8443, 9443}
            tls_targets = [f"{db.get(Asset, svc.asset_id).value}:{svc.port}" for svc in service_rows if (svc.port in tls_ports or any(k in f"{svc.service_name} {svc.product}".lower() for k in ("https", "ssl", "tls"))) and db.get(Asset, svc.asset_id)]
            ssh_targets = [f"{db.get(Asset, svc.asset_id).value}:{svc.port}" for svc in service_rows if (svc.port == 22 or "ssh" in f"{svc.service_name} {svc.product}".lower()) and db.get(Asset, svc.asset_id)]
            summary["sslscan_targets"] = len(set(tls_targets))
            summary["ssh_audit_targets"] = len(set(ssh_targets))
            if tls_targets:
                safe_run_list_tool("sslscan", tls_targets, roots[0], {"rate_limit": 5, "tool_timeout_seconds": 300})
            else:
                _log(db, job.id, "[sslscan] No TLS-associated open services found; skipped")
            if ssh_targets:
                safe_run_list_tool("ssh-audit", ssh_targets, roots[0], {"rate_limit": 5, "tool_timeout_seconds": 300})
            else:
                _log(db, job.id, "[ssh-audit] No SSH open services found; skipped")

            # Seed the crawler with every HTTP-live URL *and* the authorized
            # roots (https + http). This guarantees Katana crawls the actual
            # site for all files and endpoints even when HTTPx/cURL did not flag
            # the apex as http_live; _store_url re-validates scope on every URL.
            root_seeds: list[str] = []
            if not direct_targets:
                for r in roots:
                    root_seeds.append(f"https://{r}/")
                    root_seeds.append(f"http://{r}/")
            crawl_seeds = list(dict.fromkeys(live_urls + root_seeds))
            if crawl_seeds:
                _log(db, job.id, f"[katana] Starting crawler against {len(crawl_seeds)} seed URL(s) — {len(live_urls)} HTTP-live + {len(root_seeds)} authorized-root seed(s)")
                safe_run_list_tool("katana", crawl_seeds, roots[0], {
                    "rate_limit": 10, "depth": 5, "concurrency": 10, "parallelism": 2,
                    "crawl_duration": "5m", "request_timeout": 15, "retries": 2,
                    "max_response_size": 2 * 1024 * 1024, "tool_timeout_seconds": 600,
                })
            else:
                _log(db, job.id, "No in-scope HTTP URL or authorized root available to crawl; Katana skipped.", "WARNING")
            if not live_urls:
                _log(db, job.id, "No in-scope HTTP service responded to HTTPx or cURL; WhatWeb and Dirsearch were skipped.", "WARNING")

            # Historical archive discovery is passive and must not depend on
            # HTTPx having found a live host. Filter every returned URL by scope.
            for root in ([] if direct_targets else roots):
                for tool in ("waybackurls", "gau"):
                    if not shutil.which(TOOL_MAP[tool]["binary"]):
                        _log(db, job.id, f"[{tool}] binary not installed; skipped", "WARNING")
                        continue
                    try:
                        output = _stream_process(db, job, tool, root, {"rate_limit": 5, "tool_timeout_seconds": 300}, group_id=group.id)
                        record_step(tool, root, output)
                    except Exception as exc:
                        summary.setdefault("stage_errors", []).append({"tool": tool, "error": str(exc)[:1000]})
                        _log(db, job.id, f"[{tool}] stage failed: {exc}; continuing", "WARNING")

            if live_urls:
                # Technology and WAF fingerprinting against discovered live URLs.
                safe_run_list_tool("whatweb", live_urls, roots[0], {"rate_limit": 5, "tool_timeout_seconds": 300})
                for url in live_urls:
                    if not shutil.which(TOOL_MAP["wafw00f"]["binary"]):
                        _log(db, job.id, "[wafw00f] binary not installed; skipped", "WARNING")
                        break
                    host = urlsplit(url).hostname or roots[0]
                    try:
                        output = _stream_process(db, job, "wafw00f", url, {"rate_limit": 5, "tool_timeout_seconds": 90}, group_id=group.id)
                        record_step("wafw00f", host, output)
                    except Exception as exc:
                        summary.setdefault("stage_errors", []).append({"tool": "wafw00f", "target": host, "error": str(exc)[:1000]})
                        _log(db, job.id, f"[wafw00f] failed for {host}: {exc}; continuing", "WARNING")

                # Directory/content discovery is represented separately in the
                # UI as the Directories tab (source=dirsearch). Attempt every
                # HTTP-live in-scope host; per-host timeout and rate limit keep
                # the assessment controlled without dropping later hostnames.
                # Crawlers can return many URLs per host, including static files
                # such as ``/assets/app.js``. Directory discovery must start at
                # the HTTP origin, otherwise tools append wordlist entries to
                # file paths and report false paths like ``app.js/.env``.
                dirsearch_origins = {}
                for discovered_url in live_urls:
                    parsed_url = urlsplit(discovered_url)
                    if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
                        continue
                    origin_key = parsed_url.netloc.lower()
                    origin_url = f"{parsed_url.scheme}://{parsed_url.netloc}/"
                    previous_origin = dirsearch_origins.get(origin_key)
                    if previous_origin is None or parsed_url.scheme == "https":
                        dirsearch_origins[origin_key] = origin_url
                dirsearch_targets = list(dirsearch_origins.values())
                dirsearch_hosts_with_results = set()
                directory_host_results = []
                _log(db, job.id, f"[dirsearch] Starting content discovery for all {len(dirsearch_targets)} HTTP-live host(s); no host-count cap is applied")
                for index, url in enumerate(dirsearch_targets, start=1):
                    host = urlsplit(url).hostname or roots[0]
                    host_result = {"hostname": host, "dirsearch": "not_run", "ffuf": "not_run", "path_records": 0, "result": "failed"}
                    _log(db, job.id, f"[dirsearch] Host {index}/{len(dirsearch_targets)}: {host}")
                    try:
                        raw_output = _stream_process(db, job, "dirsearch", url, {
                            "rate_limit": 5, "tool_timeout_seconds": 120,
                            "max_time_seconds": 90,
                        }, group_id=group.id)
                        validated_output, validation = _validate_directory_output(url, "dirsearch", raw_output)
                        parsed = record_step("dirsearch", host, raw_output, processing_output=validated_output)
                        parsed["response_validation"] = validation
                        host_result["dirsearch"] = "completed"
                        host_result["path_records"] += int(parsed.get("parsed_records", 0) or 0)
                        _log(db, job.id, f"[dirsearch] {host}: {parsed.get('parsed_records', 0)} path(s) stored after body/Content-Length validation; dropped {validation.get('soft_404_dropped', 0)} soft-404 and {validation.get('unverified_dropped', 0)} unverified 200 response(s)")
                        if parsed.get("parsed_records", 0):
                            dirsearch_hosts_with_results.add(host)
                    except Exception as exc:
                        summary.setdefault("stage_errors", []).append({"tool": "dirsearch", "target": host, "error": str(exc)[:1000]})
                        _log(db, job.id, f"[dirsearch] failed for {host}: {exc}; trying FFUF fallback", "WARNING")
                        parsed = {"parsed_records": 0}
                    if not parsed.get("parsed_records", 0) and shutil.which(TOOL_MAP["ffuf"]["binary"]):
                        wordlist_file = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix="asm-ffuf-", suffix=".txt", delete=False)
                        try:
                            wordlist_file.write("\n".join(["admin", "login", "dashboard", "api", "api/v1", "robots.txt", "sitemap.xml", ".well-known/security.txt", "swagger", "swagger-ui", "docs", "health", "status", "backup", "backup.zip", "config", "config.json", "phpinfo.php", "server-status", "uploads", "assets", "static", ".env", ".git/config"]) + "\n")
                            wordlist_file.close()
                            report_file = tempfile.NamedTemporaryFile(prefix="asm-ffuf-", suffix=".json", delete=False)
                            report_file.close()
                            os.unlink(report_file.name)
                            try:
                                ffuf_output = _stream_process(db, job, "ffuf", url, {"rate_limit": 5, "tool_timeout_seconds": 120, "report_path": report_file.name, "wordlist_path": wordlist_file.name}, group_id=group.id)
                                validated_ffuf, ffuf_validation = _validate_directory_output(url, "ffuf", ffuf_output)
                                ffuf_parsed = record_step("ffuf", host, ffuf_output, processing_output=validated_ffuf)
                                ffuf_parsed["response_validation"] = ffuf_validation
                                host_result["ffuf"] = "completed"
                                host_result["path_records"] += int(ffuf_parsed.get("parsed_records", 0) or 0)
                                _log(db, job.id, f"[ffuf] {host}: {ffuf_parsed.get('parsed_records', 0)} path(s) stored after body/Content-Length validation; dropped {ffuf_validation.get('soft_404_dropped', 0)} soft-404 and {ffuf_validation.get('unverified_dropped', 0)} unverified 200 response(s)")
                                if ffuf_parsed.get("parsed_records", 0):
                                    dirsearch_hosts_with_results.add(host)
                            finally:
                                try: os.unlink(report_file.name)
                                except OSError: pass
                        except Exception as exc:
                            host_result["ffuf"] = "failed"
                            summary.setdefault("stage_errors", []).append({"tool": "ffuf", "target": host, "error": str(exc)[:1000]})
                            _log(db, job.id, f"[ffuf] fallback failed: {exc}; continuing", "WARNING")
                        finally:
                            try: os.unlink(wordlist_file.name)
                            except OSError: pass
                    if host_result["path_records"]:
                        host_result["result"] = "hits"
                    elif host_result["dirsearch"] == "completed" or host_result["ffuf"] == "completed":
                        host_result["result"] = "no_hits"
                    directory_host_results.append(host_result)
                _log(db, job.id, f"[directories] Content discovery attempted on {len(dirsearch_targets)} host(s); paths were stored on {len(dirsearch_hosts_with_results)} host(s)")
                summary["directory_discovery"] = {
                    "hosts_targeted": len(directory_host_results),
                    "hosts_completed": sum(1 for row in directory_host_results if row["result"] in ("hits", "no_hits")),
                    "hosts_with_hits": sum(1 for row in directory_host_results if row["result"] == "hits"),
                    "hosts_without_hits": sum(1 for row in directory_host_results if row["result"] == "no_hits"),
                    "hosts_failed": sum(1 for row in directory_host_results if row["result"] == "failed"),
                    "path_records_reported": sum(row["path_records"] for row in directory_host_results),
                    "per_host": directory_host_results,
                }

                # Run Nuclei only after web discovery so discovered endpoints
                # can be included. It remains a non-destructive template pass.
                discovered_rows = db.scalars(
                    select(DiscoveredURL)
                    .join(Asset)
                    .join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
                    .where(AssetGroupMembership.group_id == group.id)
                    .order_by(desc(DiscoveredURL.last_seen))
                ).all()
                nuclei_targets = list(dict.fromkeys(live_urls + [row.url for row in discovered_rows]))[:300]
                safe_run_list_tool("nuclei", nuclei_targets, roots[0], {"rate_limit": 5, "tool_timeout_seconds": 600})

            summary.setdefault("directory_discovery", {"hosts_targeted": 0, "hosts_completed": 0, "hosts_with_hits": 0, "hosts_without_hits": 0, "hosts_failed": 0, "path_records_reported": 0, "per_host": []})
            summary["assets_discovered"] = db.query(AssetGroupMembership).filter(AssetGroupMembership.group_id == group.id).count()
            summary["services_discovered"] = db.scalar(
                select(func.count(Service.id)).join(Asset).join(AssetGroupMembership).where(AssetGroupMembership.group_id == group.id)
            ) or 0
            summary["directories_discovered"] = db.scalar(
                select(func.count(DiscoveredURL.id)).join(Asset).join(AssetGroupMembership).where(AssetGroupMembership.group_id == group.id, DiscoveredURL.source.in_(["dirsearch", "ffuf"]))
            ) or 0
            summary["technologies_discovered"] = db.scalar(
                select(func.count(Technology.id)).join(Asset).join(AssetGroupMembership).where(AssetGroupMembership.group_id == group.id)
            ) or 0
            summary["urls_discovered"] = db.scalar(
                select(func.count(DiscoveredURL.id)).join(Asset).join(AssetGroupMembership).where(AssetGroupMembership.group_id == group.id)
            ) or 0
            coverage = _group_web_coverage(db, group.id)
            summary["coverage"] = coverage
            _log(db, job.id, f"Full Scan coverage: {coverage['http_live_hosts']} HTTP-live hosts; {coverage['url_hosts']} hosts represented in URL inventory; {coverage['directory_hosts']} hosts with directory/file hits; {coverage['service_hosts']} hosts with open-service evidence")
            _log(db, job.id, f"Full Scan inventory: {summary['assets_discovered']} assets, {summary['urls_discovered']} URLs, {summary['technologies_discovered']} technology observations, {summary['findings']} findings")
        elif job.job_type == "vulnerability_scan":
            rows = db.scalars(select(Asset).join(AssetGroupMembership).where(AssetGroupMembership.group_id == group.id, Asset.status == "http_live")).all()
            live_urls = _group_live_urls(db, group.id, direct_targets or None)
            targets = live_urls or [r.value for r in rows]
            if not shutil.which("nuclei"):
                _log(db, job.id, "nuclei is not installed; vulnerability scan skipped", "WARNING")
            else:
                run_list_tool("nuclei", targets[:300], roots[0], {"rate_limit": 5})
            summary.setdefault("directory_discovery", {"hosts_targeted": 0, "hosts_completed": 0, "hosts_with_hits": 0, "hosts_without_hits": 0, "hosts_failed": 0, "path_records_reported": 0, "per_host": []})
            summary["assets_discovered"] = db.query(AssetGroupMembership).filter(AssetGroupMembership.group_id == group.id).count()
        else:
            raise ValueError(f"Unsupported job type: {job.job_type}")

        if job.job_type in {"full_scan", "vulnerability_scan"}:
            # Feed fresh scanner evidence into the same local Threat Hunt/NVD/GitHub/ExploitDB correlation index.
            # Persist scan evidence first: a correlation failure must never abort
            # the scan transaction or mark a finished scan as failed.
            db.commit()
            try:
                from .inventory_cve import correlate_inventory
                correlation_result = correlate_inventory(db, group_id=group.id)
                summary["threat_hunt_correlation"] = {k: v for k, v in correlation_result.items() if k != "products"}
                _log(db, job.id, f"Vulnerabilities derived from Services + Technologies: {summary['threat_hunt_correlation']}")
            except Exception as correlation_error:
                db.rollback()
                summary["threat_hunt_correlation_error"] = str(correlation_error)[:500]
                _log(db, job.id, f"Threat Hunt correlation warning (scan results kept): {str(correlation_error)[:300]}", "WARNING")
        _raise_if_scan_cancelled(db, job.id)
        # Immutable per-run inventory snapshot; compare against the preceding snapshot.
        snapshot_assets = db.scalars(select(Asset).join(AssetGroupMembership).where(AssetGroupMembership.group_id == group.id).order_by(Asset.value)).all()
        inventory = {}
        for asset in snapshot_assets:
            svc_rows = db.scalars(select(Service).where(Service.asset_id == asset.id).order_by(Service.port)).all()
            tech_rows = db.scalars(select(Technology).where(Technology.asset_id == asset.id)).all()
            finding_rows = db.scalars(select(Finding).where(Finding.asset_id == asset.id, Finding.status.notin_(["resolved", "false_positive", "accepted_risk"]))).all()
            inventory[asset.value] = {
                "ip_address": asset.ip_address, "status": asset.status, "http_status": asset.http_status,
                "services": [f"{x.port}/{x.protocol}:{x.service_name}:{x.product}:{x.version}" for x in svc_rows],
                "technologies": sorted({f"{x.vendor}:{x.product}:{x.version}" for x in tech_rows if is_displayable_technology(x.vendor, x.product, x.version)}),
                "vulnerabilities": _snapshot_finding_labels(finding_rows),
            }
        previous = db.scalar(select(AssetSnapshot).where(AssetSnapshot.group_id == group.id).order_by(desc(AssetSnapshot.captured_at)).limit(1))
        old_inventory = previous.inventory if previous else {}
        old_hosts, new_hosts = set(old_inventory), set(inventory)
        changes = {
            "new_hostnames": sorted(new_hosts - old_hosts), "removed_hostnames": sorted(old_hosts - new_hosts),
            "changed_hosts": [],
        }
        for hostname in sorted(old_hosts & new_hosts):
            before, after = old_inventory[hostname], inventory[hostname]
            delta = {key: {"before": before.get(key), "after": after.get(key)} for key in ("ip_address", "status", "http_status", "services", "technologies", "vulnerabilities") if before.get(key) != after.get(key)}
            if delta: changes["changed_hosts"].append({"hostname": hostname, "changes": delta})
        root_domain = roots[0] if roots else group.name
        _raise_if_scan_cancelled(db, job.id)
        db.add(AssetSnapshot(group_id=group.id, scan_job_id=job.id, root_domain=root_domain, inventory=inventory, changes=changes))
        job.status = "completed"
        job.result_summary = summary
        job.finished_at = datetime.now(timezone.utc)
        db.commit()
        _log(db, job.id, f"Immutable snapshot saved: {len(inventory)} host(s); {len(changes['new_hostnames'])} new; {len(changes['removed_hostnames'])} removed; {len(changes['changed_hosts'])} changed")
        _log(db, job.id, "Job completed")
    except ScanCancelled as exc:
        db.rollback()
        job = db.get(ScanJob, job_id)
        if job:
            job.status = "cancelled"
            job.error_message = str(exc)[:2000]
            job.finished_at = datetime.now(timezone.utc)
            db.commit()
            _log(db, job.id, f"Job cancelled: {exc}", "WARNING")
    except Exception as exc:
        db.rollback()
        job = db.get(ScanJob, job_id)
        if job:
            if job.status != "cancelled":
                job.status = "failed"
                job.error_message = str(exc)[:2000]
                job.finished_at = datetime.now(timezone.utc)
                db.commit()
                _log(db, job.id, f"Job failed: {exc}", "ERROR")
    finally:
        db.close()
