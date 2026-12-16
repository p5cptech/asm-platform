"""Server-side download of crawled resources, restricted to authorized scope.

Rules enforced for every URL (and every redirect hop):
* the URL row must belong to an asset in the requested Asset Group;
* scheme must be http/https and the hostname must sit under an *active*
  authorized root domain of that group (complete DNS-label suffix match);
* the hostname must not resolve to loopback, link-local (cloud metadata),
  multicast, unspecified or reserved addresses;
* at most 3 redirects, each re-validated; per-file and total size caps.

Duplicate URLs (after fragment removal / normalisation) are downloaded once.
Failures never abort the batch: they are reported in ``_manifest.json``.
"""
from __future__ import annotations

import io
import ipaddress
import json
import mimetypes
import re
import socket
import zipfile
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Asset, AssetGroupMembership, DiscoveredURL
from .scope import get_authorized_roots, hostname_in_root

MAX_FILE_BYTES = 25 * 1024 * 1024
MAX_TOTAL_BYTES = 150 * 1024 * 1024
MAX_REDIRECTS = 3
TIMEOUT = httpx.Timeout(20.0, connect=8.0)
USER_AGENT = "ADR-ASM/1.0 (authorized resource collection)"


def normalize_url(url: str) -> str:
    parts = urlsplit((url or "").strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower().rstrip(".")
    port = parts.port
    netloc = host if not port or (scheme, port) in (("http", 80), ("https", 443)) else f"{host}:{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def _check_host(host: str, roots: list[str]) -> None:
    if not host:
        raise ValueError("URL has no hostname")
    if not any(hostname_in_root(host, root) for root in roots):
        raise ValueError(f"{host} is outside the group's authorized scope")
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {host}") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            raise ValueError(f"{host} resolves to a blocked address ({ip})")


def _validate(url: str, roots: list[str]) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ValueError("Only http/https URLs can be downloaded")
    _check_host((parts.hostname or "").lower().rstrip("."), roots)
    return url


def _safe_name(url: str, content_type: str) -> str:
    parts = urlsplit(url)
    path = parts.path or "/"
    name = path.rstrip("/").rsplit("/", 1)[-1] or "index"
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name)[:120] or "file"
    if "." not in name:
        ext = mimetypes.guess_extension((content_type or "").split(";")[0].strip()) or ".bin"
        name += ext
    host = re.sub(r"[^A-Za-z0-9._-]+", "_", parts.hostname or "host")
    return f"{host}/{name}"


def _fetch(client: httpx.Client, url: str, roots: list[str], budget: int) -> tuple[str, str, bytes]:
    current = _validate(url, roots)
    for _ in range(MAX_REDIRECTS + 1):
        with client.stream("GET", current) as resp:
            if resp.is_redirect:
                location = resp.headers.get("location", "")
                if not location:
                    raise ValueError(f"Redirect without Location ({resp.status_code})")
                current = _validate(urljoin(current, location), roots)
                continue
            if resp.status_code >= 400:
                raise ValueError(f"HTTP {resp.status_code}")
            declared = int(resp.headers.get("content-length") or 0)
            limit = min(MAX_FILE_BYTES, budget)
            if declared and declared > limit:
                raise ValueError(f"File too large ({declared} bytes, limit {limit})")
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > limit:
                    raise ValueError(f"File exceeds size limit ({limit} bytes)")
            return current, resp.headers.get("content-type", ""), bytes(buf)
    raise ValueError("Too many redirects")


def download_group_urls(db: Session, group_id: int, url_ids: list[int]):
    roots = get_authorized_roots(db, group_id)
    if not roots:
        raise ValueError("This asset group has no active authorized scope; downloads are disabled.")
    requested = list(dict.fromkeys(int(i) for i in url_ids))
    rows = db.execute(
        select(DiscoveredURL, Asset)
        .join(Asset, DiscoveredURL.asset_id == Asset.id)
        .join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
        .where(AssetGroupMembership.group_id == group_id, DiscoveredURL.id.in_(requested))
    ).all()
    found = {row.id: row for row, _ in rows}
    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "group_id": group_id,
        "authorized_roots": roots,
        "requested": len(requested),
        "downloaded": 0,
        "files": [],
        "duplicates": [],
        "skipped": [],
        "failed": [],
    }
    seen_urls: dict[str, int] = {}
    queue: list[tuple[int, str]] = []
    for url_id in requested:
        row = found.get(url_id)
        if not row:
            manifest["skipped"].append({"id": url_id, "reason": "URL not found in this asset group"})
            continue
        norm = normalize_url(row.url)
        if norm in seen_urls:
            manifest["duplicates"].append({"id": url_id, "url": row.url, "duplicate_of": seen_urls[norm]})
            continue
        seen_urls[norm] = url_id
        queue.append((url_id, norm))

    results: list[tuple[str, str, bytes]] = []
    used_names: set[str] = set()
    total = 0
    with httpx.Client(timeout=TIMEOUT, follow_redirects=False, verify=False, headers={"User-Agent": USER_AGENT}) as client:
        for url_id, url in queue:
            if total >= MAX_TOTAL_BYTES:
                manifest["skipped"].append({"id": url_id, "url": url, "reason": "Total download size limit reached"})
                continue
            try:
                final_url, content_type, body = _fetch(client, url, roots, MAX_TOTAL_BYTES - total)
            except (ValueError, httpx.HTTPError) as exc:
                manifest["failed"].append({"id": url_id, "url": url, "error": str(exc) or exc.__class__.__name__})
                continue
            name = _safe_name(final_url, content_type)
            base, dot, ext = name.rpartition(".")
            n = 1
            while name in used_names:
                name = f"{base}_{n}.{ext}" if dot else f"{name}_{n}"
                n += 1
            used_names.add(name)
            total += len(body)
            results.append((name, content_type, body))
            manifest["files"].append({"id": url_id, "url": url, "final_url": final_url, "file": name, "bytes": len(body), "content_type": content_type})
    manifest["downloaded"] = len(results)

    if len(requested) == 1:
        if not results:
            reason = (manifest["failed"] or manifest["skipped"] or [{"error": "unknown error"}])[0]
            raise ValueError(f"Download failed: {reason.get('error') or reason.get('reason')}")
        name, content_type, body = results[0]
        return name.rsplit("/", 1)[-1], content_type or "application/octet-stream", body, manifest

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, _, body in results:
            archive.writestr(name, body)
        archive.writestr("_manifest.json", json.dumps(manifest, indent=2))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"asset-group-{group_id}-resources-{stamp}.zip", "application/zip", buf.getvalue(), manifest
