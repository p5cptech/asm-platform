"""TLS certificate and DNS inventory collectors (stdlib only).

TLS: connects to host:443 (read-only handshake) and records the presented
certificate - expiry, issuer, SANs, self-signed and hostname-match status.
DNS: resolves known hosts (A/AAAA) and flags dangling names (no resolution),
and can query crt.sh for certificate-transparency subdomains of a root domain.

Only hosts already in the user's inventory are checked. Everything is
best-effort: a failing host is recorded with an error, never raised.
"""
from __future__ import annotations

import os
import socket
import ssl
import tempfile
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Asset, DnsRecord, TlsCertificate

_TIMEOUT = 6
EXPIRY_WARN_DAYS = 30


def _parse_cert_time(val: str) -> datetime | None:
    try:
        return datetime.strptime(val, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _name_from(seq) -> str:
    # seq is a tuple of RDNs: ((('commonName','x'),), ...)
    try:
        for rdn in seq:
            for k, v in rdn:
                if k in ("commonName", "organizationName"):
                    return v
    except (TypeError, ValueError):
        pass
    return ""


def _host_matches(host: str, cn: str, sans: list[str]) -> bool:
    candidates = [cn] + sans
    host = host.lower()
    for c in candidates:
        c = (c or "").lower()
        if not c:
            continue
        if c.startswith("*."):
            if host.endswith(c[1:]) and host.count(".") >= c.count("."):
                return True
        elif c == host:
            return True
    return False


def _decode_der(der: bytes) -> dict:
    """Decode a DER certificate into the same dict shape as getpeercert().

    Needed for the non-verifying path: an unverified handshake returns an empty
    getpeercert() dict, so we read the cert in binary form and decode it via the
    stdlib's PEM decoder (no third-party crypto library required).
    """
    pem = ssl.DER_cert_to_PEM_cert(der)
    tf = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
    try:
        tf.write(pem)
        tf.flush()
        tf.close()
        return ssl._ssl._test_decode_cert(tf.name)  # type: ignore[attr-defined]
    finally:
        try:
            os.unlink(tf.name)
        except OSError:
            pass


def _build_tls_result(host: str, cert: dict, version: str) -> dict:
    subject_cn = _name_from(cert.get("subject", ()))
    issuer_cn = _name_from(cert.get("issuer", ()))
    sans = [v for t, v in cert.get("subjectAltName", ()) if t == "DNS"]
    not_before = _parse_cert_time(cert.get("notBefore", ""))
    not_after = _parse_cert_time(cert.get("notAfter", ""))
    now = datetime.now(timezone.utc)
    status = "valid"
    if not_after:
        if not_after < now:
            status = "expired"
        elif (not_after - now).days <= EXPIRY_WARN_DAYS:
            status = "expiring"
    return {
        "status": status,
        "subject_cn": subject_cn,
        "issuer": issuer_cn,
        "san": sans,
        "not_before": not_before,
        "not_after": not_after,
        "self_signed": bool(subject_cn and subject_cn == issuer_cn),
        "hostname_match": _host_matches(host, subject_cn, sans),
        "tls_version": version,
        "error": "",
    }


def probe_tls(host: str, port: int = 443) -> dict:
    # Stage 1: a verifying handshake. For a trusted, in-date, correctly-named
    # certificate this populates getpeercert() with the full parsed dict.
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                version = ssock.version() or ""
        if cert:
            return _build_tls_result(host, cert, version)
    except ssl.SSLCertVerificationError:
        pass  # expired / self-signed / hostname mismatch — read details below
    except (socket.timeout, TimeoutError):
        return {"status": "error", "error": "connection timed out"}
    except (ConnectionError, OSError) as exc:
        return {"status": "error", "error": str(exc)[:200]}

    # Stage 2: a non-verifying handshake so we can still inspect an untrusted,
    # expired, self-signed or mis-named certificate (getpeercert() would be
    # empty here, so read the DER form and decode it ourselves).
    try:
        ctx = ssl._create_unverified_context()
        with socket.create_connection((host, port), timeout=_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
                version = ssock.version() or ""
        if not der:
            return {"status": "error", "error": "no certificate returned"}
        return _build_tls_result(host, _decode_der(der), version)
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": str(exc)[:200]}


def _https_hosts(db: Session, asset_ids: list[int] | None) -> list[tuple[str, int | None]]:
    stmt = select(Asset)
    if asset_ids:
        stmt = stmt.where(Asset.id.in_(asset_ids))
    out = []
    for a in db.scalars(stmt).all():
        host = (a.value or "").strip()
        if not host or "/" in host or " " in host:
            continue
        out.append((host, a.id))
    return out


def collect_tls(db: Session, asset_ids: list[int] | None = None, limit: int = 100) -> dict:
    targets = _https_hosts(db, asset_ids)[:limit]
    checked = ok = expiring = expired = errors = 0
    now = datetime.now(timezone.utc)
    for host, asset_id in targets:
        res = probe_tls(host)
        checked += 1
        row = db.scalar(select(TlsCertificate).where(TlsCertificate.host == host, TlsCertificate.port == 443))
        if not row:
            row = TlsCertificate(host=host, port=443)
            db.add(row)
        row.asset_id = asset_id
        row.collected_at = now
        row.status = res["status"]
        row.error = res.get("error", "")
        if res["status"] != "error":
            row.subject_cn = res["subject_cn"]
            row.issuer = res["issuer"]
            row.san = res["san"]
            row.not_before = res["not_before"]
            row.not_after = res["not_after"]
            row.self_signed = res["self_signed"]
            row.hostname_match = res["hostname_match"]
            row.tls_version = res["tls_version"]
        if res["status"] == "error":
            errors += 1
        elif res["status"] == "expired":
            expired += 1
        elif res["status"] == "expiring":
            expiring += 1
        else:
            ok += 1
    db.commit()
    return {"checked": checked, "valid": ok, "expiring": expiring, "expired": expired, "errors": errors}


def collect_dns(db: Session, asset_ids: list[int] | None = None, limit: int = 200) -> dict:
    stmt = select(Asset)
    if asset_ids:
        stmt = stmt.where(Asset.id.in_(asset_ids))
    assets = db.scalars(stmt).all()[:limit]
    now = datetime.now(timezone.utc)
    resolved = dangling = 0
    seen_hosts = set()
    for a in assets:
        host = (a.value or "").strip()
        if not host or "/" in host or " " in host or host in seen_hosts:
            continue
        seen_hosts.add(host)
        ips: list[str] = []
        try:
            infos = socket.getaddrinfo(host, None)
            ips = sorted({i[4][0] for i in infos})
        except Exception:  # noqa: BLE001
            ips = []
        if ips:
            resolved += 1
            for ip in ips:
                rtype = "AAAA" if ":" in ip else "A"
                row = db.scalar(select(DnsRecord).where(DnsRecord.host == host, DnsRecord.record_type == rtype, DnsRecord.value == ip))
                if not row:
                    row = DnsRecord(host=host, record_type=rtype, value=ip)
                    db.add(row)
                row.resolved = True
                row.collected_at = now
        else:
            dangling += 1
            row = db.scalar(select(DnsRecord).where(DnsRecord.host == host, DnsRecord.record_type == "A", DnsRecord.value == ""))
            if not row:
                row = DnsRecord(host=host, record_type="A", value="")
                db.add(row)
            row.resolved = False
            row.collected_at = now
    db.commit()
    return {"hosts": len(seen_hosts), "resolved": resolved, "dangling": dangling}


def discover_crtsh(domain: str) -> dict:
    """Certificate-transparency subdomain discovery via crt.sh (best-effort, read-only)."""
    import httpx

    domain = domain.strip().lstrip("*.").lower()
    if not domain or "/" in domain or " " in domain:
        return {"domain": domain, "subdomains": [], "error": "invalid domain"}
    try:
        r = httpx.get(
            "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
            timeout=15, headers={"User-Agent": "asm-ct-lookup"},
        )
        r.raise_for_status()
        names: set[str] = set()
        for row in r.json():
            for n in str(row.get("name_value", "")).splitlines():
                n = n.strip().lstrip("*.").lower()
                if n.endswith(domain) and "@" not in n:
                    names.add(n)
        return {"domain": domain, "subdomains": sorted(names), "error": ""}
    except Exception as exc:  # noqa: BLE001
        return {"domain": domain, "subdomains": [], "error": str(exc)[:200]}
