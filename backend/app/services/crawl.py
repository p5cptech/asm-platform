"""On-demand web crawl (Katana) for authorized targets.

Runs the already-bundled `katana` binary with a bounded crawl budget and
returns the discovered URLs. Scope enforcement and persistence are handled by
the caller via the scanner's _store_url (authorized roots only).
"""
from __future__ import annotations

import shutil
import subprocess
from urllib.parse import urlsplit


def katana_available() -> bool:
    return shutil.which("katana") is not None


def run_katana_crawl(target_url: str, depth: int = 3, duration_seconds: int = 60,
                     rate: int = 100) -> list[str]:
    """Crawl target_url and return a de-duplicated list of discovered URLs.

    Bounded by katana's own crawl-duration (-ct) plus a hard subprocess timeout.
    Raises RuntimeError on a missing binary; returns [] on crawl failure/timeout
    with whatever was captured.
    """
    binary = shutil.which("katana")
    if not binary:
        raise RuntimeError("katana binary is not available")
    depth = max(1, min(int(depth), 8))
    duration_seconds = max(10, min(int(duration_seconds), 300))
    cmd = [
        binary, "-u", target_url, "-silent",
        "-d", str(depth),
        "-ct", f"{duration_seconds}s",
        "-jc", "-kf", "all",
        "-rl", str(max(1, min(int(rate), 200))),
        "-timeout", "15",
        "-fs", "rdn",
    ]
    hard_timeout = duration_seconds + 45
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=hard_timeout, check=False,
        )
        out = proc.stdout or ""
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout.decode() if isinstance(exc.stdout, bytes) else exc.stdout) or ""
    seen: dict[str, None] = {}
    for line in out.splitlines():
        u = line.strip()
        if not u:
            continue
        parts = urlsplit(u)
        if parts.scheme in ("http", "https") and parts.hostname:
            seen.setdefault(u, None)
    return list(seen.keys())
