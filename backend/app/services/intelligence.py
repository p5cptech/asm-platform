import asyncio
import csv
import gzip
import hashlib
import io
import json
import re
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any
import httpx
from sqlalchemy import select, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from ..config import settings
from ..models import IntelSource, IntelSyncJob, Vulnerability, ExploitRecord, ThreatIntelRecord, ActivityLog

NVD_CATALOG_VERSION = 2
GITHUB_CATALOG_VERSION = 2
MITRE_CATALOG_VERSION = 1

SOURCES = [
    ("nvd", "NVD", "vulnerability"),
    ("cisa_kev", "CISA Known Exploited Vulnerabilities", "exploitation"),
    ("epss", "FIRST EPSS", "exploitation"),
    ("exploitdb", "Exploit-DB", "exploit"),
    ("github_advisories", "GitHub Advisory Database", "advisory"),
    ("osv", "OSV.dev", "package"),
    ("mitre_attack", "MITRE ATT&CK", "knowledge_base"),
    ("feodo_tracker", "Feodo Tracker C2", "ioc"),
    ("threatfox", "ThreatFox IOCs", "ioc"),
    ("urlhaus", "URLhaus Malware URLs", "malware_url"),
    ("vendor_advisories", "Vendor Advisories", "advisory"),
]


def ensure_sources(db: Session):
    existing = {s.key for s in db.scalars(select(IntelSource)).all()}
    for key, name, source_type in SOURCES:
        if key not in existing:
            db.add(IntelSource(key=key, name=name, source_type=source_type, enabled=True, status="unknown"))
    db.commit()


def _parse_dt(value: str | None):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError):
        return None


def _severity(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "informational"


def _get_cvss(cve: dict) -> tuple[float | None, str]:
    metrics = cve.get("metrics", {})
    for metric_name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = metrics.get(metric_name) or []
        if items:
            cvss = items[0].get("cvssData", {})
            score = cvss.get("baseScore")
            return (float(score) if score is not None else None, str(cvss.get("vectorString", "")))
    return None, ""


def _extract_cpes(configurations: list) -> list[dict]:
    output = []
    def walk(node):
        for match in node.get("cpeMatch", []) or []:
            if match.get("vulnerable"):
                output.append({
                    "criteria": match.get("criteria", ""),
                    "versionStartIncluding": match.get("versionStartIncluding"),
                    "versionStartExcluding": match.get("versionStartExcluding"),
                    "versionEndIncluding": match.get("versionEndIncluding"),
                    "versionEndExcluding": match.get("versionEndExcluding"),
                })
        for child in node.get("nodes", []) or []:
            walk(child)
    for config in configurations or []:
        for node in config.get("nodes", []) or []:
            walk(node)
    return output


def _extract_refs(cve: dict) -> list[dict]:
    refs = []
    for item in cve.get("references", []) or []:
        refs.append({"url": item.get("url", ""), "tags": item.get("tags", [])})
    return refs[:100]


def upsert_vulnerability(db: Session, canonical_id: str, **fields) -> tuple[Vulnerability, bool]:
    """Upsert a canonical CVE/advisory row safely with autoflush disabled.

    Multiple intelligence feeds may mention the same CVE during concurrent daily
    jobs. Flush newly-created rows inside a savepoint so subsequent records in the
    same transaction can see them and a concurrent unique-key race is recoverable.
    """
    row = db.scalar(select(Vulnerability).where(Vulnerability.canonical_id == canonical_id))
    created = row is None
    if row is None:
        candidate = Vulnerability(canonical_id=canonical_id)
        try:
            with db.begin_nested():
                db.add(candidate)
                db.flush()
            row = candidate
        except IntegrityError:
            row = db.scalar(select(Vulnerability).where(Vulnerability.canonical_id == canonical_id))
            if row is None:
                raise
            created = False
    for key, value in fields.items():
        if value is not None:
            if key == "source_names":
                current = list(row.source_names or [])
                for source_name in value:
                    if source_name not in current:
                        current.append(source_name)
                setattr(row, key, current)
            elif key == "references":
                current = list(row.references or [])
                known = {item.get("url") for item in current if isinstance(item, dict)}
                for ref in value:
                    ref_url = ref.get("url") if isinstance(ref, dict) else None
                    if not ref_url or ref_url not in known:
                        current.append(ref)
                        if ref_url:
                            known.add(ref_url)
                setattr(row, key, current[-200:])
            elif key == "intel_details":
                current = dict(row.intel_details or {})
                incoming = dict(value or {})
                for source_key, source_value in incoming.items():
                    if isinstance(source_value, dict) and isinstance(current.get(source_key), dict):
                        current[source_key] = {**current[source_key], **source_value}
                    else:
                        current[source_key] = source_value
                row.intel_details = current
            else:
                setattr(row, key, value)
    row.updated_at = datetime.now(timezone.utc)
    return row, created


async def _get_with_backoff(client: httpx.AsyncClient, url: str, *, params: dict | None = None, headers: dict | None = None, attempts: int = 6) -> httpx.Response:
    """GET with bounded retry for upstream rate limits and transient server errors."""
    last_error = None
    for attempt in range(attempts):
        try:
            response = await client.get(url, params=params, headers=headers)
            if response.status_code not in (403, 429, 500, 502, 503, 504):
                response.raise_for_status()
                return response
            if response.status_code == 403 and "api.github.com" in url:
                body = response.text.lower()
                remaining = response.headers.get("X-RateLimit-Remaining")
                if "rate limit" in body or remaining == "0":
                    if not settings.github_token:
                        raise RuntimeError(
                            "GitHub Advisory sync was rate-limited. Configure GITHUB_TOKEN in .env "
                            "to use the authenticated GitHub API quota, then recreate the intel-worker."
                        )
            retry_after = response.headers.get("Retry-After", "")
            try:
                delay = min(90.0, max(1.0, float(retry_after))) if retry_after else min(60.0, 2 ** attempt * 2.0)
            except ValueError:
                delay = min(60.0, 2 ** attempt * 2.0)
            last_error = RuntimeError(f"Upstream returned HTTP {response.status_code}; retrying in {delay:.0f}s")
            if attempt < attempts - 1:
                await asyncio.sleep(delay)
                continue
            response.raise_for_status()
        except (httpx.TimeoutException, httpx.NetworkError) as exc:
            last_error = exc
            if attempt < attempts - 1:
                await asyncio.sleep(min(60.0, 2 ** attempt * 2.0))
                continue
            raise
    raise RuntimeError(str(last_error or "Upstream request failed"))


async def sync_nvd(db: Session) -> tuple[int, int]:
    """Initial sync imports the full NVD CVE collection; later runs use an overlap delta.

    NVD date filters support at most 120 consecutive days. If the collector was offline
    for longer, the gap is split into compliant windows so modified records are not lost.
    """
    source = db.scalar(select(IntelSource).where(IntelSource.key == "nvd"))
    now = datetime.now(timezone.utc)
    last_success = source.last_success_at if source else None
    source_meta = (source.metadata_json or {}) if source else {}
    # Rebuild once when migrating from older collectors that recorded a successful
    # sync without proving that every NVD API page had been imported.
    full_baseline_complete = bool(source_meta.get("full_baseline_completed")) and int(source_meta.get("catalog_version", 0) or 0) >= NVD_CATALOG_VERSION
    windows: list[tuple[datetime, datetime] | None] = []
    if last_success and full_baseline_complete:
        start = last_success
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        # Two-day overlap protects against timestamp precision and temporarily delayed upstream updates.
        start = start - timedelta(days=2)
        cursor = start
        while cursor < now:
            window_end = min(cursor + timedelta(days=119), now)
            windows.append((cursor, window_end))
            cursor = window_end
    else:
        # A first-run baseline imports all historical CVEs; this may take several minutes.
        windows.append(None)

    headers = {"User-Agent": "ADR-ASM/1.0"}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key
    added = updated = 0
    pages_fetched = 0
    records_received = 0
    last_total_results = 0
    page_interval = 0.7 if settings.nvd_api_key else 6.2
    last_request_at = 0.0
    async with httpx.AsyncClient(timeout=120, headers=headers) as client:
        for window in windows:
            params: dict[str, Any] = {"resultsPerPage": 2000}
            if window is not None:
                params["lastModStartDate"] = window[0].replace(microsecond=0).isoformat().replace("+00:00", "Z")
                params["lastModEndDate"] = window[1].replace(microsecond=0).isoformat().replace("+00:00", "Z")
            start_index = 0
            while True:
                # Respect the documented lower anonymous request budget; a key increases throughput.
                wait_for = page_interval - (time.monotonic() - last_request_at)
                if wait_for > 0:
                    await asyncio.sleep(wait_for)
                params["startIndex"] = start_index
                response = await _get_with_backoff(client, "https://services.nvd.nist.gov/rest/json/cves/2.0", params=params)
                last_request_at = time.monotonic()
                payload = response.json()
                pages_fetched += 1
                last_total_results = int(payload.get("totalResults", 0) or 0)
                vulnerabilities = payload.get("vulnerabilities", []) or []
                records_received += len(vulnerabilities)
                for wrapper in vulnerabilities:
                    cve = wrapper.get("cve", {})
                    cve_id = cve.get("id")
                    if not cve_id:
                        continue
                    descriptions = cve.get("descriptions", [])
                    description = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
                    score, vector = _get_cvss(cve)
                    weaknesses = cve.get("weaknesses", []) or []
                    cwe = ""
                    for weakness in weaknesses:
                        for desc in weakness.get("description", []) or []:
                            if desc.get("lang") == "en" and desc.get("value", "").startswith("CWE-"):
                                cwe = desc["value"]
                                break
                    _, created = upsert_vulnerability(
                        db, cve_id,
                        title=(description.split(". ")[0][:250] if description else cve_id),
                        description=description,
                        cvss_score=score,
                        cvss_severity=_severity(score),
                        cvss_vector=vector,
                        cwe=cwe,
                        cpe_matches=_extract_cpes(cve.get("configurations", [])),
                        intel_details={"nvd": {"vuln_status": cve.get("vulnStatus", ""), "source_identifier": cve.get("sourceIdentifier", ""), "weaknesses": weaknesses}},
                        references=_extract_refs(cve),
                        published_at=_parse_dt(cve.get("published")),
                        modified_at=_parse_dt(cve.get("lastModified")),
                        source_updated_at=_parse_dt(cve.get("lastModified")),
                        source_names=["NVD"],
                    )
                    if created:
                        added += 1
                    else:
                        updated += 1
                db.commit()
                total = int(payload.get("totalResults", 0) or 0)
                if not vulnerabilities:
                    if start_index < total:
                        raise RuntimeError(
                            f"NVD pagination stopped early: received an empty page at {start_index} of {total} records"
                        )
                    break
                # Advance by the number actually returned, not by the requested page size.
                # This prevents skipped records if the upstream returns a short page.
                next_index = start_index + len(vulnerabilities)
                if next_index <= start_index:
                    raise RuntimeError("NVD pagination made no progress")
                start_index = next_index
                if start_index >= total:
                    break
    if source:
        meta = dict(source.metadata_json or {})
        meta.update({
            "last_api_total_results": last_total_results,
            "last_sync_records_received": records_received,
            "last_sync_pages": pages_fetched,
            "last_sync_mode": "modified_delta" if full_baseline_complete else "full_baseline",
            "full_baseline_completed": True,
            "catalog_version": NVD_CATALOG_VERSION,
            "full_catalog_records": last_total_results if not full_baseline_complete else meta.get("full_catalog_records", last_total_results),
            "catalog_url": "https://nvd.nist.gov/vuln/data-feeds",
        })
        source.metadata_json = meta
    return added, updated


async def sync_kev(db: Session) -> tuple[int, int]:
    async with httpx.AsyncClient(timeout=45, follow_redirects=True) as client:
        response = await client.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
        response.raise_for_status()
        payload = response.json()
    added = updated = 0
    for item in payload.get("vulnerabilities", []):
        cve_id = item.get("cveID")
        if not cve_id:
            continue
        row = db.scalar(select(Vulnerability).where(Vulnerability.canonical_id == cve_id))
        if row is None:
            row, created = upsert_vulnerability(db, cve_id, title=item.get("vulnerabilityName", cve_id), source_names=["CISA KEV"])
        else:
            created = False
        row.is_kev = True
        row.kev_date_added = item.get("dateAdded", "")
        # KEV confirms exploitation in the wild; it does NOT prove a public PoC is available.
        row.intel_details = {**(row.intel_details or {}), "cisa_kev": {
            "vendor_project": item.get("vendorProject", ""),
            "product": item.get("product", ""),
            "vulnerability_name": item.get("vulnerabilityName", ""),
            "short_description": item.get("shortDescription", ""),
            "required_action": item.get("requiredAction", ""),
            "due_date": item.get("dueDate", ""),
            "known_ransomware_campaign_use": item.get("knownRansomwareCampaignUse", "Unknown"),
            "cwes": item.get("cwes", []),
            "notes": item.get("notes", ""),
        }}
        if item.get("notes"):
            refs = list(row.references or [])
            if not any(isinstance(ref, dict) and ref.get("url") == item.get("notes") for ref in refs):
                refs.append({"url": item.get("notes", ""), "source": "CISA KEV"})
            row.references = refs[-100:]
        names = list(row.source_names or [])
        if "CISA KEV" not in names: names.append("CISA KEV")
        row.source_names = names
        row.updated_at = datetime.now(timezone.utc)
        if created: added += 1
        else: updated += 1
    db.commit()
    return added, updated


async def sync_epss(db: Session) -> tuple[int, int]:
    """Load FIRST's daily complete CSV and update CVEs already known in the local NVD/GHSA set."""
    url = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    async with httpx.AsyncClient(timeout=180, follow_redirects=True) as client:
        response = await _get_with_backoff(client, url)
        raw = gzip.decompress(response.content).decode("utf-8", errors="replace")
    raw_lines = [line for line in raw.splitlines() if line.strip()]
    metadata_line = next((line.lstrip()[1:] for line in raw_lines if line.lstrip().startswith("#")), "")
    lines = [line for line in raw_lines if not line.lstrip().startswith("#")]
    reader = csv.DictReader(lines)
    if not reader.fieldnames or not {"cve", "epss", "percentile"}.issubset({name.strip().lower() for name in reader.fieldnames}):
        raise RuntimeError("FIRST EPSS daily feed did not contain the expected cve,epss,percentile columns")
    updated = 0
    rows_in_feed = 0
    # Avoid loading the full vulnerability table into memory. Process the daily CSV in bounded chunks.
    batch: list[dict[str, str]] = []
    def apply_batch(items: list[dict[str, str]]) -> int:
        if not items:
            return 0
        ids = [item.get("cve", "").strip().upper() for item in items]
        rows = db.scalars(select(Vulnerability).where(Vulnerability.canonical_id.in_(ids))).all()
        index = {row.canonical_id: row for row in rows}
        count = 0
        for item in items:
            row = index.get(item.get("cve", "").strip().upper())
            if not row:
                continue
            try:
                row.epss_score = float(item.get("epss", ""))
                row.epss_percentile = float(item.get("percentile", ""))
            except (TypeError, ValueError):
                continue
            names = list(row.source_names or [])
            if "FIRST EPSS" not in names:
                names.append("FIRST EPSS")
                row.source_names = names
            row.updated_at = datetime.now(timezone.utc)
            count += 1
        db.commit()
        return count

    for item in reader:
        if not (item.get("cve") or "").upper().startswith("CVE-"):
            continue
        rows_in_feed += 1
        batch.append(item)
        if len(batch) >= 1000:
            updated += apply_batch(batch)
            batch = []
    updated += apply_batch(batch)
    source = db.scalar(select(IntelSource).where(IntelSource.key == "epss"))
    if source:
        feed_meta = {}
        for segment in metadata_line.split(","):
            if ":" in segment:
                key, value = segment.split(":", 1)
                feed_meta[key.strip()] = value.strip()
        score_date = feed_meta.get("score_date", "")
        source.metadata_json = {
            **(source.metadata_json or {}),
            "daily_feed_rows": rows_in_feed,
            "matched_local_cves": updated,
            "last_feed_date": score_date or datetime.now(timezone.utc).date().isoformat(),
            "model_version": feed_meta.get("model_version", ""),
            "feed_url": url,
            "feed_type": "complete daily CSV",
        }
        db.commit()
    return 0, updated


def _csv_list(value: str | None) -> list[str]:
    if not value:
        return []
    # Exploit-DB uses semicolon-separated values in codes/tags/aliases.
    return [part.strip() for part in re.split(r"[;|]", str(value)) if part.strip()]


def _as_bool(value: str | None) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "y", "verified"}


def _clean_edb_date(*values: str | None) -> str:
    """Return a real YYYY-MM-DD date; never convert blanks to the Unix epoch."""
    formats = (
        "%Y-%m-%d", "%Y/%m/%d", "%d-%m-%Y", "%m/%d/%Y", "%d/%m/%Y",
        "%d-%b-%Y", "%d %b %Y", "%b %d, %Y", "%B %d, %Y",
        "%Y%m%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S",
    )
    for value in values:
        raw = str(value or "").strip().lstrip("\ufeff")
        if not raw or raw.lower() in {"none", "null", "n/a", "na", "unknown", "0000-00-00", "1970-01-01"}:
            continue
        candidate = raw[:25].strip()
        # Try ISO first, preserving only the date portion.
        try:
            parsed = datetime.fromisoformat(candidate.replace("Z", "+00:00")).date()
            if parsed.year >= 1980:
                return parsed.isoformat()
        except ValueError:
            pass
        for fmt in formats:
            try:
                parsed = datetime.strptime(candidate[:len(datetime.now().strftime(fmt))], fmt).date()
                if parsed.year >= 1980:
                    return parsed.isoformat()
            except ValueError:
                continue
        # Some older SearchSploit CSV snapshots use compact or locale date strings.
        for fmt in ("%d %B %Y", "%Y.%m.%d", "%d.%m.%Y"):
            try:
                parsed = datetime.strptime(candidate, fmt).date()
                if parsed.year >= 1980:
                    return parsed.isoformat()
            except ValueError:
                continue
    return ""


def _normalise_exploitdb_row(item: dict, record_kind: str) -> dict | None:
    """Normalize current and legacy Exploit-DB CSV rows while retaining every ID row.

    Older importer builds dropped valid records when a title was empty and
    generated 1970-01-01 dates. This importer preserves rows with an EDB ID,
    uses the file name as a safe display fallback, and never fabricates a date.
    """
    source = {str(key).strip().lower(): (value or "").strip() for key, value in item.items() if key is not None}
    edb_id = str(source.get("id") or source.get("edb_id") or "").strip()
    file_path = str(source.get("file") or source.get("file_path") or "").strip()
    title = str(source.get("description") or source.get("title") or "").strip()
    if not edb_id or not re.fullmatch(r"[0-9]{1,12}", edb_id):
        return None
    if not title:
        fallback = Path(file_path).name.rsplit(".", 1)[0].replace("_", " ").replace("-", " ").strip()
        title = fallback or f"Exploit-DB {edb_id}"

    codes = str(source.get("codes") or source.get("cve") or "").strip()
    cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", codes.upper())))
    if not cves:
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", title.upper())))
    published_date = _clean_edb_date(
        source.get("date_published"), source.get("date"),
        source.get("date_added"), source.get("date_updated"),
    )
    default_source_url = f"https://www.exploit-db.com/{'exploits' if record_kind == 'exploit' else 'shellcodes'}/{edb_id}"
    normalized = {
        "edb_id": edb_id,
        "file_path": file_path,
        "title": title,
        "date_published": published_date,
        "author": str(source.get("author") or "")[:255],
        "exploit_type": str(source.get("type") or record_kind)[:80],
        "platform": str(source.get("platform") or "")[:120],
        "port": str(source.get("port") or "")[:32],
        "date_added": _clean_edb_date(source.get("date_added")),
        "date_updated": _clean_edb_date(source.get("date_updated")),
        "verified": _as_bool(source.get("verified")),
        "codes": codes,
        "cves": cves,
        "tags": _csv_list(source.get("tags")),
        "aliases": _csv_list(source.get("aliases")),
        "screenshot_url": str(source.get("screenshot_url") or ""),
        "application_url": str(source.get("application_url") or ""),
        "source_url": str(source.get("source_url") or default_source_url),
        "source_record": source,
    }
    return normalized


def _exploitdb_dict_reader(raw: bytes):
    """Locate the CSV header even if the upstream file starts with comment lines."""
    text = raw.decode("utf-8-sig", errors="replace")
    lines = text.splitlines()
    header_index = None
    for index, line in enumerate(lines[:40]):
        fields = {part.strip().strip('"').lower() for part in next(csv.reader([line]))}
        if {"id", "file", "description"}.issubset(fields):
            header_index = index
            break
    if header_index is None:
        raise RuntimeError("Exploit-DB CSV header is missing required columns: id, file, description")
    return csv.DictReader(io.StringIO("\n".join(lines[header_index:])))


async def _download_exploitdb_csv(client: httpx.AsyncClient, filename: str, cached_path: Path) -> tuple[bytes, str]:
    """Fetch the canonical upstream Exploit-DB metadata CSV, using cache only as fallback."""
    urls = [
        # Offensive Security's maintained Exploit-DB GitLab project is the
        # canonical current feed. Its package mirror tracks daily upstream
        # releases; prefer it over GitHub forks which can lag recent EDB rows.
        f"https://gitlab.com/exploit-database/exploitdb/-/raw/main/{filename}",
        f"https://gitlab.com/exploit-database/exploitdb/-/raw/master/{filename}",
        # GitHub mirror/fork is a fallback only. The source metadata records
        # which origin was used so operators can identify a potentially stale feed.
        f"https://raw.githubusercontent.com/asymmetric-effort/exploit-database/master/{filename}",
        # Historical mirrors are last-resort fallbacks and must be labelled degraded.
        f"https://raw.githubusercontent.com/crunchsec/exploit-database/master/{filename}",
        f"https://raw.githubusercontent.com/offensive-security/exploitdb/master/{filename}",
    ]
    errors = []
    for url in urls:
        try:
            response = await _get_with_backoff(client, url, attempts=3)
            content = response.content
            reader = _exploitdb_dict_reader(content)
            if not reader.fieldnames or not {"id", "file", "description"}.issubset({x.strip().lower() for x in reader.fieldnames if x}):
                raise RuntimeError(f"Unexpected CSV schema while downloading {filename}")
            if len(content) < 1000:
                raise RuntimeError(f"Unexpectedly small response while downloading {filename}")
            cached_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = cached_path.with_suffix(cached_path.suffix + ".part")
            tmp_path.write_bytes(content)
            tmp_path.replace(cached_path)
            return content, url
        except Exception as exc:
            errors.append(f"{url}: {exc}")
    if cached_path.exists() and cached_path.stat().st_size > 1000:
        content = cached_path.read_bytes()
        _exploitdb_dict_reader(content)
        return content, f"local-cache:{cached_path}"
    raise RuntimeError(f"Could not obtain canonical {filename}: " + " | ".join(errors))


def _import_exploit_batch(db: Session, items: list[dict], record_kind: str) -> tuple[int, int, list[tuple[str, dict]]]:
    if not items:
        return 0, 0, []
    ids = [str(item["edb_id"]) for item in items]
    existing_rows = db.scalars(select(ExploitRecord).where(ExploitRecord.edb_id.in_(ids))).all()
    existing = {row.edb_id: row for row in existing_rows}
    added = updated = 0
    cve_links: list[tuple[str, dict]] = []
    seen_in_batch: set[str] = set()
    for item in items:
        edb_id = item["edb_id"]
        # If upstream contains duplicate IDs, the later row is authoritative.
        row = existing.get(edb_id)
        is_new = row is None
        if is_new:
            row = ExploitRecord(edb_id=edb_id, title=item["title"], record_kind=record_kind)
            db.add(row)
            existing[edb_id] = row
        changed = False
        for key, value in item.items():
            if key == "edb_id":
                continue
            old_value = getattr(row, key, None)
            if old_value != value:
                setattr(row, key, value)
                changed = True
        if row.record_kind != record_kind:
            row.record_kind = record_kind
            changed = True
        row.synced_at = datetime.now(timezone.utc)
        if edb_id not in seen_in_batch:
            if is_new:
                added += 1
            elif changed:
                updated += 1
        seen_in_batch.add(edb_id)
        if record_kind == "exploit":
            for cve_id in item.get("cves", []):
                cve_links.append((cve_id, {
                    "id": edb_id,
                    "title": item.get("title", "")[:240],
                    "platform": item.get("platform", ""),
                    "type": item.get("exploit_type", ""),
                    "date_published": item.get("date_published", ""),
                    "path": item.get("file_path", ""),
                    "url": f"https://www.exploit-db.com/exploits/{edb_id}",
                    "source": "Exploit-DB",
                    "verified": bool(item.get("verified")),
                }))
    db.flush()
    return added, updated, cve_links




def reconcile_legacy_exploit_flags(db: Session) -> int:
    """Remove stale public-exploit flags that have no linked public exploit reference."""
    changed = 0
    rows = db.scalars(select(Vulnerability).where(Vulnerability.exploit_available.is_(True))).all()
    for row in rows:
        if not (row.exploit_references or []):
            row.exploit_available = False
            changed += 1
    return changed

async def sync_exploitdb(db: Session) -> tuple[int, int]:
    """Synchronize the complete official Exploit-DB exploits and shellcodes CSVs.

    Import is metadata-only: files are catalogued by EDB-ID; exploit code bodies
    are neither downloaded nor executed. Counts distinguish upstream CSV rows,
    unique local records, and unparseable rows so source truncation is visible.
    """
    repo_dir = Path(settings.exploitdb_repo_dir).expanduser()
    if not repo_dir.is_absolute():
        repo_dir = (Path.cwd() / repo_dir).resolve()
    added_total = updated_total = 0
    counts: dict[str, int] = {"exploit": 0, "shellcode": 0}
    source_urls: dict[str, str] = {}
    source_file_meta: dict[str, dict[str, Any]] = {}
    all_cve_refs: dict[str, list[dict]] = {}

    async with httpx.AsyncClient(timeout=240, follow_redirects=True, headers={"User-Agent": "ADR-ASM/1.0.8"}) as client:
        for filename, record_kind in (("files_exploits.csv", "exploit"), ("files_shellcodes.csv", "shellcode")):
            cache = repo_dir / filename
            raw, source_url = await _download_exploitdb_csv(client, filename, cache)
            source_urls[record_kind] = source_url
            reader = _exploitdb_dict_reader(raw)
            batch: list[dict] = []
            source_rows = imported_rows = skipped_rows = duplicate_rows = 0
            unique_source_ids: set[str] = set()
            for item in reader:
                source_rows += 1
                normalized = _normalise_exploitdb_row(item, record_kind)
                if not normalized:
                    skipped_rows += 1
                    continue
                imported_rows += 1
                if normalized["edb_id"] in unique_source_ids:
                    duplicate_rows += 1
                unique_source_ids.add(normalized["edb_id"])
                batch.append(normalized)
                if len(batch) >= 500:
                    added, updated, cve_refs = _import_exploit_batch(db, batch, record_kind)
                    added_total += added
                    updated_total += updated
                    counts[record_kind] += len({item["edb_id"] for item in batch})
                    for cve_id, ref in cve_refs:
                        all_cve_refs.setdefault(cve_id, []).append(ref)
                    db.commit()
                    batch = []
            if batch:
                added, updated, cve_refs = _import_exploit_batch(db, batch, record_kind)
                added_total += added
                updated_total += updated
                counts[record_kind] += len({item["edb_id"] for item in batch})
                for cve_id, ref in cve_refs:
                    all_cve_refs.setdefault(cve_id, []).append(ref)
                db.commit()
            unique_imported = db.scalar(select(func.count(ExploitRecord.id)).where(ExploitRecord.record_kind == record_kind)) or 0
            source_file_meta[record_kind] = {
                "filename": filename,
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "source_url": source_url,
                "origin": (
                    "cached" if source_url.startswith("local-cache:") else
                    "official_gitlab" if "gitlab.com/exploit-database/exploitdb" in source_url else
                    "github_mirror" if "raw.githubusercontent.com/asymmetric-effort/exploit-database/" in source_url else
                    "third_party_mirror"
                ),
                "source_rows": source_rows,
                "imported_rows": imported_rows,
                "unique_source_records": len(unique_source_ids),
                "unique_local_records": unique_imported,
                "local_records_not_in_upstream": max(0, unique_imported - len(unique_source_ids)),
                "duplicate_rows": duplicate_rows,
                "skipped_rows": skipped_rows,
            }
            if imported_rows == 0 or skipped_rows > max(5, int(source_rows * 0.002)):
                raise RuntimeError(
                    f"Exploit-DB {filename} import incomplete: {imported_rows}/{source_rows} rows imported; "
                    f"{skipped_rows} rows skipped. The catalog was not marked healthy."
                )
            local_ids = set(db.scalars(
                select(ExploitRecord.edb_id).where(ExploitRecord.record_kind == record_kind)
            ).all())
            missing_ids = unique_source_ids - local_ids
            if missing_ids:
                sample = ", ".join(sorted(missing_ids)[:10])
                raise RuntimeError(
                    f"Exploit-DB {filename} local catalogue is incomplete: "
                    f"{len(missing_ids)} of {len(unique_source_ids)} upstream IDs are missing "
                    f"(sample: {sample})."
                )

    # Repair the old epoch placeholder created by previous importers. Never show 1970-01-01 as a real EDB date.
    repaired_dates = 0
    for row in db.scalars(select(ExploitRecord).where(ExploitRecord.date_published == "1970-01-01")).all():
        source_record = row.source_record or {}
        row.date_published = _clean_edb_date(
            source_record.get("date_published"), source_record.get("date"),
            source_record.get("date_added"), source_record.get("date_updated"),
            row.date_added, row.date_updated,
        )
        repaired_dates += 1

    reconcile_legacy_exploit_flags(db)
    for cve_id, refs in all_cve_refs.items():
        row, _ = upsert_vulnerability(db, cve_id, title=cve_id, source_names=["Exploit-DB"])
        existing_refs = list(row.exploit_references or [])
        known_ids = {str(ref.get("id")) for ref in existing_refs if isinstance(ref, dict)}
        for ref in refs:
            if str(ref.get("id")) not in known_ids:
                existing_refs.append(ref)
                known_ids.add(str(ref.get("id")))
        row.exploit_references = existing_refs[-200:]
        row.exploit_available = bool(existing_refs)
        names = list(row.source_names or [])
        if "Exploit-DB" not in names:
            names.append("Exploit-DB")
        row.source_names = names

    source = db.scalar(select(IntelSource).where(IntelSource.key == "exploitdb"))
    if source:
        exploit_total = db.scalar(select(func.count(ExploitRecord.id)).where(ExploitRecord.record_kind == "exploit")) or 0
        shellcode_total = db.scalar(select(func.count(ExploitRecord.id)).where(ExploitRecord.record_kind == "shellcode")) or 0
        source.metadata_json = {
            **(source.metadata_json or {}),
            "record_totals": {"exploit": exploit_total, "shellcode": shellcode_total},
            "records_total": exploit_total + shellcode_total,
            "upstream_rows": sum(v["source_rows"] for v in source_file_meta.values()),
            "imported_rows_this_sync": sum(v["imported_rows"] for v in source_file_meta.values()),
            "skipped_rows_this_sync": sum(v["skipped_rows"] for v in source_file_meta.values()),
            "repaired_epoch_dates": repaired_dates,
            "cve_linked_records": sum(1 for refs in all_cve_refs.values() if refs),
            "source_urls": source_urls,
            "source_files": source_file_meta,
            "last_catalog_refresh": datetime.now(timezone.utc).isoformat(),
            "catalog_scope": "complete Exploit-DB metadata CSV catalog; exploits and shellcodes; metadata only",
            "preferred_upstream": "https://gitlab.com/exploit-database/exploitdb",
            "upstream_freshness_note": "GitLab canonical feed is preferred; GitHub is a fallback mirror and may lag recent entries.",
            "catalog_fields": ["id", "file", "description", "date_published", "author", "type", "platform", "port", "date_added", "date_updated", "verified", "codes", "tags", "aliases", "screenshot_url", "application_url", "source_url"],
        }
    db.commit()
    return added_total, updated_total


async def sync_github_advisories(db: Session) -> tuple[int, int]:
    source = db.scalar(select(IntelSource).where(IntelSource.key == "github_advisories"))
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2026-03-10", "User-Agent": "ADR-ASM/1.0"}
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"
    # First run performs a full reviewed-advisory baseline. Later runs use a two-day overlap delta.
    url = "https://api.github.com/advisories"
    params = {"per_page": 100, "sort": "updated", "direction": "desc", "type": "reviewed"}
    source_meta = (source.metadata_json or {}) if source else {}
    full_baseline_complete = bool(source_meta.get("full_baseline_completed")) and int(source_meta.get("catalog_version", 0) or 0) >= GITHUB_CATALOG_VERSION
    if source and source.last_success_at and full_baseline_complete:
        since = source.last_success_at
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        params["modified"] = f">={(since - timedelta(days=2)).date().isoformat()}"
    added = updated = 0
    async with httpx.AsyncClient(timeout=60, headers=headers, follow_redirects=True) as client:
        pages = 0
        while url and pages < 1000:
            response = await _get_with_backoff(client, url, params=params)
            payload = response.json()
            for advisory in payload if isinstance(payload, list) else []:
                identifiers = [a.get("value") for a in advisory.get("identifiers", []) or []]
                cve_id = advisory.get("cve_id") or next((x for x in identifiers if x and x.startswith("CVE-")), None)
                canonical = cve_id or advisory.get("ghsa_id")
                if not canonical:
                    continue
                cvss_obj = advisory.get("cvss") if isinstance(advisory.get("cvss"), dict) else {}
                severities = advisory.get("cvss_severities") if isinstance(advisory.get("cvss_severities"), dict) else {}
                v4 = severities.get("cvss_v4") if isinstance(severities.get("cvss_v4"), dict) else {}
                v3 = severities.get("cvss_v3") if isinstance(severities.get("cvss_v3"), dict) else {}
                score_value = v4.get("score") or v3.get("score") or cvss_obj.get("score")
                score = float(score_value) if score_value is not None else None
                vector = v4.get("vector_string") or v3.get("vector_string") or cvss_obj.get("vector_string") or ""
                vulnerabilities = advisory.get("vulnerabilities", []) or []
                affected_packages = []
                for affected in vulnerabilities:
                    package = affected.get("package") if isinstance(affected.get("package"), dict) else {}
                    first_patched = affected.get("first_patched_version") if isinstance(affected.get("first_patched_version"), dict) else {}
                    affected_packages.append({
                        "ecosystem": package.get("ecosystem", ""),
                        "name": package.get("name", ""),
                        "vulnerable_version_range": affected.get("vulnerable_version_range", ""),
                        "first_patched_version": first_patched.get("identifier", "") if first_patched else "",
                    })
                cwes = advisory.get("cwes", []) or []
                cwe_ids = sorted({str(item.get("cwe_id")) for item in cwes if isinstance(item, dict) and item.get("cwe_id")})
                refs = [{"url": advisory.get("html_url", ""), "source": "GitHub Advisory"}]
                refs.extend({"url": ref, "source": "GitHub Advisory"} for ref in advisory.get("references", []) if ref)
                github_details = {
                    "ghsa_id": advisory.get("ghsa_id", ""),
                    "type": advisory.get("type", "reviewed"),
                    "html_url": advisory.get("html_url", ""),
                    "severity": advisory.get("severity", "unknown"),
                    "cvss": cvss_obj,
                    "cvss_severities": severities,
                    "cwes": cwes,
                    "affected_packages": affected_packages,
                    "withdrawn_at": advisory.get("withdrawn_at"),
                    "published_at": advisory.get("published_at"),
                    "updated_at": advisory.get("updated_at"),
                    "identifiers": advisory.get("identifiers", []),
                }
                row, created = upsert_vulnerability(
                    db, canonical,
                    title=advisory.get("summary", canonical),
                    description=advisory.get("description", ""),
                    cvss_score=score,
                    cvss_severity=_severity(score) if score is not None else (advisory.get("severity") or "unknown"),
                    cvss_vector=vector,
                    cwe=", ".join(cwe_ids),
                    intel_details={"github_advisory": github_details},
                    references=refs,
                    published_at=_parse_dt(advisory.get("published_at")),
                    modified_at=_parse_dt(advisory.get("updated_at")),
                    source_names=["GitHub Advisory"],
                )
                if created:
                    added += 1
                else:
                    updated += 1
            pages += 1
            next_link = response.links.get("next", {}).get("url")
            url = next_link or ""
            params = None  # The Link URL already contains the cursor and query parameters.
    if url:
        raise RuntimeError("GitHub Advisory pagination safety limit reached before the full result set was collected")
    db.commit()
    if source:
        source.metadata_json = {
            **(source.metadata_json or {}),
            "last_pages_fetched": pages,
            "sync_mode": "modified_delta" if full_baseline_complete else "full_baseline",
            "full_baseline_completed": True,
            "catalog_version": GITHUB_CATALOG_VERSION,
            "advisories_added": added,
            "advisories_updated": updated,
            "last_catalog_refresh": datetime.now(timezone.utc).isoformat(),
            "catalog_url": "https://docs.github.com/en/rest/security-advisories/global-advisories",
        }
    return added, updated


class SourceNeedsConfiguration(RuntimeError):
    """A feed is valid but requires an operator-provided credential or scope."""


def _upsert_threat_record(db: Session, *, source_key: str, external_id: str, record_type: str,
                          name: str = "", description: str = "", indicator_type: str = "",
                          indicator_value: str = "", severity: str = "unknown", confidence: str = "unknown",
                          first_seen: datetime | None = None, last_seen: datetime | None = None,
                          tags: list | None = None, references: list | None = None,
                          metadata_json: dict | None = None, source_url: str = "") -> tuple[ThreatIntelRecord, bool]:
    external_id = str(external_id or "").strip()
    if not external_id:
        raise ValueError("Threat intelligence external_id is required")
    row = db.scalar(select(ThreatIntelRecord).where(
        ThreatIntelRecord.source_key == source_key,
        ThreatIntelRecord.external_id == external_id,
    ))
    created = row is None
    if row is None:
        row = ThreatIntelRecord(source_key=source_key, external_id=external_id, record_type=record_type)
        db.add(row)
    row.record_type = record_type
    row.name = (name or "")[:1000]
    row.description = (description or "")[:20000]
    row.indicator_type = (indicator_type or "")[:60]
    row.indicator_value = (indicator_value or "")[:4000]
    row.severity = (severity or "unknown")[:24]
    row.confidence = (confidence or "unknown")[:24]
    row.first_seen = first_seen or row.first_seen
    row.last_seen = last_seen or row.last_seen
    row.tags = list(dict.fromkeys(str(x) for x in (tags or []) if x))[:200]
    unique_refs = []
    seen_refs = set()
    for reference in references or []:
        if not isinstance(reference, dict):
            continue
        fingerprint = json.dumps(reference, sort_keys=True, ensure_ascii=False)
        if fingerprint not in seen_refs:
            seen_refs.add(fingerprint)
            unique_refs.append(reference)
    row.references = unique_refs[:100]
    row.metadata_json = metadata_json or {}
    row.source_url = (source_url or "")[:4000]
    row.synced_at = datetime.now(timezone.utc)
    return row, created


async def sync_mitre_attack(db: Session) -> tuple[int, int]:
    """Import Enterprise, Mobile and ICS ATT&CK STIX 2.1 knowledge objects."""
    domains = {
        "enterprise": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
        "mobile": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json",
        "ics": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json",
    }
    kind_map = {
        "attack-pattern": "attack_technique",
        "intrusion-set": "attack_group",
        "malware": "attack_malware",
        "tool": "attack_tool",
        "campaign": "attack_campaign",
        "course-of-action": "attack_mitigation",
        "x-mitre-tactic": "attack_tactic",
    }
    added = updated = 0
    domain_counts: dict[str, int] = {}
    async with httpx.AsyncClient(timeout=240, follow_redirects=True, headers={"User-Agent": "ADR-ASM/1.0.8"}) as client:
        for domain, url in domains.items():
            response = await _get_with_backoff(client, url, attempts=4)
            bundle = response.json()
            objects = bundle.get("objects", []) if isinstance(bundle, dict) else []
            imported = 0
            for obj in objects:
                if not isinstance(obj, dict) or obj.get("revoked") or obj.get("x_mitre_deprecated"):
                    continue
                stix_type = obj.get("type")
                record_type = kind_map.get(stix_type)
                if not record_type:
                    continue
                name = str(obj.get("name") or obj.get("x_mitre_shortname") or "").strip()
                if not name:
                    continue
                external_refs = obj.get("external_references") or []
                mitre_ref = next((ref for ref in external_refs if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack") and ref.get("external_id")), {})
                external_id = str(mitre_ref.get("external_id") or obj.get("id") or "")
                stix_id = str(obj.get("id") or external_id)
                aliases = obj.get("aliases") or []
                platforms = obj.get("x_mitre_platforms") or obj.get("x_mitre_domains") or []
                phases = [phase.get("phase_name") for phase in obj.get("kill_chain_phases", []) or [] if phase.get("phase_name")]
                refs = [
                    {"url": ref.get("url"), "source": ref.get("source_name"), "external_id": ref.get("external_id")}
                    for ref in external_refs if ref.get("url")
                ]
                mitre_paths = {
                    "attack-pattern": "techniques", "intrusion-set": "groups",
                    "malware": "software", "tool": "software", "campaign": "campaigns",
                    "course-of-action": "mitigations", "x-mitre-tactic": "tactics",
                }
                source_url = mitre_ref.get("url") or f"https://attack.mitre.org/{mitre_paths.get(stix_type, 'resources')}/"
                if stix_type == "attack-pattern" and external_id:
                    source_url = f"https://attack.mitre.org/techniques/{external_id.split('.', 1)[0]}/"
                elif external_id and stix_type in ("intrusion-set", "malware", "tool", "campaign", "course-of-action"):
                    source_url = f"https://attack.mitre.org/{mitre_paths.get(stix_type, 'resources')}/{external_id}/"
                metadata = {
                    "matrix": domain,
                    "stix_id": stix_id,
                    "stix_type": stix_type,
                    "external_id": external_id,
                    "aliases": aliases,
                    "platforms": platforms,
                    "kill_chain_phases": phases,
                    "x_mitre_data_sources": obj.get("x_mitre_data_sources") or [],
                    "x_mitre_permissions_required": obj.get("x_mitre_permissions_required") or [],
                    "x_mitre_effective_permissions": obj.get("x_mitre_effective_permissions") or [],
                    "x_mitre_is_subtechnique": obj.get("x_mitre_is_subtechnique"),
                    "created": obj.get("created"),
                    "modified": obj.get("modified"),
                }
                _, is_new = _upsert_threat_record(
                    db, source_key="mitre_attack", external_id=f"{domain}:{stix_id}",
                    record_type=record_type, name=name, description=str(obj.get("description") or obj.get("x_mitre_shortname") or ""),
                    indicator_type="", indicator_value="", severity="informational", confidence="high",
                    tags=list(platforms) + list(phases) + [domain], references=refs,
                    metadata_json=metadata, source_url=source_url,
                )
                if is_new:
                    added += 1
                else:
                    updated += 1
                imported += 1
                if imported % 500 == 0:
                    db.commit()
            db.commit()
            domain_counts[domain] = imported
    src = db.scalar(select(IntelSource).where(IntelSource.key == "mitre_attack"))
    if src:
        total = db.scalar(select(func.count(ThreatIntelRecord.id)).where(ThreatIntelRecord.source_key == "mitre_attack")) or 0
        src.metadata_json = {
            "catalog_version": MITRE_CATALOG_VERSION,
            "domains": domain_counts,
            "records_total": total,
            "dataset_urls": domains,
            "last_catalog_refresh": datetime.now(timezone.utc).isoformat(),
            "imported_types": sorted(set(kind_map.values())),
        }
    db.commit()
    return added, updated


def _csv_reader_from_feed(raw: str):
    lines = raw.lstrip("\ufeff").splitlines()
    header_index = None
    for index, line in enumerate(lines[:40]):
        candidate = line.lstrip("# ").strip()
        fields = {x.strip().strip('"').lower() for x in next(csv.reader([candidate]))}
        if "url" in fields and ("id" in fields or "dateadded" in fields):
            header_index = index
            lines[index] = candidate
            break
    if header_index is None:
        raise RuntimeError("Feed CSV header not found")
    return csv.DictReader(io.StringIO("\n".join(lines[header_index:])))


async def sync_feodo_tracker(db: Session) -> tuple[int, int]:
    """Import current Feodo Tracker botnet C2 IP indicators (public CSV)."""
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"
    async with httpx.AsyncClient(timeout=60, follow_redirects=True, headers={"User-Agent": "ADR-ASM/1.0.8"}) as client:
        response = await _get_with_backoff(client, url, attempts=4)
    added = updated = 0
    for row in csv.reader(io.StringIO(response.text)):
        if not row or row[0].lstrip().startswith("#") or len(row) < 6:
            continue
        published, ip, port, status, last_online, malware = [str(x or "").strip().strip('"') for x in row[:6]]
        if not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", ip):
            continue
        parsed_first = _parse_dt(published.replace(" ", "T") + "+00:00" if published and "+" not in published else published)
        parsed_last = _parse_dt(last_online)
        _, is_new = _upsert_threat_record(
            db, source_key="feodo_tracker", external_id=ip, record_type="ioc",
            name=f"{malware or 'Botnet'} C2 · {ip}",
            description="IP address listed by Feodo Tracker as a botnet command-and-control server. Validate against local telemetry before blocking.",
            indicator_type="ipv4", indicator_value=ip, severity="high",
            confidence="high" if status.lower() == "online" else "medium",
            first_seen=parsed_first, last_seen=parsed_last,
            tags=["botnet-c2", malware] if malware else ["botnet-c2"],
            references=[{"url": "https://feodotracker.abuse.ch/blocklist/", "source": "Feodo Tracker"}],
            metadata_json={"port": port, "status": status, "last_online": last_online, "malware_family": malware},
            source_url=url,
        )
        if is_new: added += 1
        else: updated += 1
        if (added + updated) % 500 == 0:
            db.commit()
    db.commit()
    src = db.scalar(select(IntelSource).where(IntelSource.key == "feodo_tracker"))
    if src:
        src.metadata_json = {"records_total": db.scalar(select(func.count(ThreatIntelRecord.id)).where(ThreatIntelRecord.source_key == "feodo_tracker")) or 0, "feed_url": url, "last_catalog_refresh": datetime.now(timezone.utc).isoformat()}
    db.commit()
    return added, updated


async def sync_threatfox(db: Session) -> tuple[int, int]:
    """Import recent ThreatFox IOCs (requires abuse.ch Auth-Key)."""
    if not settings.abusech_auth_key:
        src = db.scalar(select(IntelSource).where(IntelSource.key == "threatfox"))
        if src:
            src.status = "needs_configuration"
            src.error_message = "Set ABUSECH_AUTH_KEY to import ThreatFox IOCs."
        return 0, 0
    url = "https://threatfox-api.abuse.ch/api/v1/"
    async with httpx.AsyncClient(timeout=90, follow_redirects=True, headers={"Auth-Key": settings.abusech_auth_key, "User-Agent": "ADR-ASM/1.0.8"}) as client:
        response = await client.post(url, json={"query": "get_iocs", "days": 7})
        response.raise_for_status()
        payload = response.json()
    if payload.get("query_status") not in ("ok", "no_result"):
        raise RuntimeError(f"ThreatFox returned query_status={payload.get('query_status')}")
    added = updated = 0
    for item in payload.get("data") or []:
        ioc = str(item.get("ioc") or "").strip()
        ext = str(item.get("id") or hashlib.sha256(ioc.encode()).hexdigest())
        if not ioc:
            continue
        refs = [{"url": item.get("reference"), "source": "ThreatFox"}] if item.get("reference") else []
        try:
            confidence_level = int(item.get("confidence_level") or 0)
        except (TypeError, ValueError):
            confidence_level = 0
        _, is_new = _upsert_threat_record(
            db, source_key="threatfox", external_id=ext, record_type="ioc",
            name=str(item.get("malware_printable") or item.get("malware") or item.get("threat_type") or ioc),
            description=str(item.get("threat_type_desc") or item.get("malware_alias") or "ThreatFox IOC"),
            indicator_type=str(item.get("ioc_type") or item.get("threat_type") or "unknown"),
            indicator_value=ioc, severity="high" if confidence_level >= 75 else "medium",
            confidence=str(confidence_level) if confidence_level else "unknown",
            first_seen=_parse_dt(item.get("first_seen")), last_seen=_parse_dt(item.get("last_seen")),
            tags=item.get("tags") or [], references=refs,
            metadata_json={k: v for k, v in item.items() if k not in {"ioc"}},
            source_url="https://threatfox.abuse.ch/",
        )
        if is_new: added += 1
        else: updated += 1
        if (added + updated) % 500 == 0:
            db.commit()
    db.commit()
    src = db.scalar(select(IntelSource).where(IntelSource.key == "threatfox"))
    if src:
        src.metadata_json = {"records_total": db.scalar(select(func.count(ThreatIntelRecord.id)).where(ThreatIntelRecord.source_key == "threatfox")) or 0, "window_days": 7, "feed_url": url, "last_catalog_refresh": datetime.now(timezone.utc).isoformat()}
    db.commit()
    return added, updated


async def sync_urlhaus(db: Session) -> tuple[int, int]:
    """Import recent active/recent URLhaus malware URLs (requires abuse.ch Auth-Key)."""
    if not settings.abusech_auth_key:
        src = db.scalar(select(IntelSource).where(IntelSource.key == "urlhaus"))
        if src:
            src.status = "needs_configuration"
            src.error_message = "Set ABUSECH_AUTH_KEY to import URLhaus malware URLs."
        return 0, 0
    url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{settings.abusech_auth_key}/recent.csv"
    async with httpx.AsyncClient(timeout=180, follow_redirects=True, headers={"User-Agent": "ADR-ASM/1.0.8"}) as client:
        response = await _get_with_backoff(client, url, attempts=4)
    reader = _csv_reader_from_feed(response.text)
    added = updated = 0
    for item in reader:
        lowered = {str(k or "").strip().lower(): (v or "").strip() for k, v in item.items() if k}
        url_value = lowered.get("url") or ""
        if not url_value.startswith(("http://", "https://")):
            continue
        external_id = lowered.get("id") or hashlib.sha256(url_value.encode()).hexdigest()
        refs = [{"url": lowered.get("urlhaus_link"), "source": "URLhaus"}] if lowered.get("urlhaus_link") else []
        _, is_new = _upsert_threat_record(
            db, source_key="urlhaus", external_id=external_id, record_type="ioc",
            name=str(lowered.get("threat") or lowered.get("url_status") or "Malware distribution URL"),
            description=f"URLhaus malware distribution URL; status={lowered.get('url_status', 'unknown')}",
            indicator_type="url", indicator_value=url_value, severity="high",
            confidence="high" if lowered.get("url_status", "").lower() == "online" else "medium",
            first_seen=_parse_dt(lowered.get("dateadded")), last_seen=_parse_dt(lowered.get("last_online")),
            tags=[tag.strip() for tag in lowered.get("tags", "").split(",") if tag.strip()], references=refs,
            metadata_json=lowered, source_url="https://urlhaus.abuse.ch/",
        )
        if is_new: added += 1
        else: updated += 1
        if (added + updated) % 500 == 0:
            db.commit()
    db.commit()
    src = db.scalar(select(IntelSource).where(IntelSource.key == "urlhaus"))
    if src:
        src.metadata_json = {"records_total": db.scalar(select(func.count(ThreatIntelRecord.id)).where(ThreatIntelRecord.source_key == "urlhaus")) or 0, "feed_url": "https://urlhaus.abuse.ch/", "last_catalog_refresh": datetime.now(timezone.utc).isoformat()}
    db.commit()
    return added, updated


async def sync_vendor_stub(db: Session) -> tuple[int, int]:
    src = db.scalar(select(IntelSource).where(IntelSource.key == "vendor_advisories"))
    if src:
        src.status = "needs_configuration"
        src.error_message = "Configure vendor advisory feeds for the products used in your environment."
    return 0, 0


async def sync_osv_stub(db: Session) -> tuple[int, int]:
    src = db.scalar(select(IntelSource).where(IntelSource.key == "osv"))
    if src:
        src.status = "awaiting_package_inventory"
        src.error_message = "OSV matching requires package/ecosystem inventory (PURL, package name and version)."
    return 0, 0


CONNECTORS = {
    "nvd": sync_nvd,
    "cisa_kev": sync_kev,
    "epss": sync_epss,
    "exploitdb": sync_exploitdb,
    "github_advisories": sync_github_advisories,
    "mitre_attack": sync_mitre_attack,
    "feodo_tracker": sync_feodo_tracker,
    "threatfox": sync_threatfox,
    "urlhaus": sync_urlhaus,
    "vendor_advisories": sync_vendor_stub,
    "osv": sync_osv_stub,
}


async def run_source_sync(db: Session, source_key: str) -> dict[str, Any]:
    ensure_sources(db)
    source = db.scalar(select(IntelSource).where(IntelSource.key == source_key))
    if not source:
        raise ValueError(f"Unknown intelligence source: {source_key}")
    if not source.enabled:
        raise ValueError("Source is disabled")
    sync_job = IntelSyncJob(source_key=source_key, status="running", started_at=datetime.now(timezone.utc))
    db.add(sync_job)
    source.status = "syncing"
    source.last_attempt_at = datetime.now(timezone.utc)
    source.error_message = ""
    db.commit()
    try:
        added, updated = await CONNECTORS[source_key](db)
        source = db.scalar(select(IntelSource).where(IntelSource.key == source_key))
        sync_job.status = "skipped" if source.status in ("needs_configuration", "awaiting_package_inventory") else "completed"
        sync_job.records_added = added
        sync_job.records_updated = updated
        sync_job.finished_at = datetime.now(timezone.utc)
        source.records_added = added
        source.records_updated = updated
        if source.status not in ("needs_configuration", "awaiting_package_inventory"):
            edb_urls = (source.metadata_json or {}).get("source_urls", {}) if source_key == "exploitdb" else {}
            used_local_cache = source_key == "exploitdb" and any(str(url).startswith("local-cache:") for url in edb_urls.values())
            official_origins = ("gitlab.com/exploit-database/exploitdb",)
            used_mirror = source_key == "exploitdb" and any(not any(origin in str(url) for origin in official_origins) for url in edb_urls.values())
            if used_local_cache:
                source.status = "degraded"
                source.error_message = "Official Exploit-DB upstream is unavailable; imported cached metadata. Freshness is not confirmed."
            elif used_mirror:
                source.status = "degraded"
                source.error_message = "Official Exploit-DB sources were unavailable; a third-party mirror was used. Verify upstream record counts and freshness."
                source.last_success_at = datetime.now(timezone.utc)
            else:
                source.status = "healthy"
                source.last_success_at = datetime.now(timezone.utc)
        db.add(ActivityLog(actor="system", action="intelligence_sync_completed", resource_type="intel_source", resource_id=source_key, details={"added": added, "updated": updated}))
        db.commit()
        return {"source": source_key, "status": source.status, "added": added, "updated": updated}
    except Exception as exc:
        db.rollback()
        source = db.scalar(select(IntelSource).where(IntelSource.key == source_key))
        sync_job = db.get(IntelSyncJob, sync_job.id)
        if sync_job:
            sync_job.status = "failed"
            sync_job.error_message = str(exc)[:2000]
            sync_job.finished_at = datetime.now(timezone.utc)
        if source:
            source.status = "failed"
            source.error_message = str(exc)[:2000]
        db.commit()
        raise
