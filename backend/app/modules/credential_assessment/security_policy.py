from __future__ import annotations
from .credential_parser import build_approved_pairs
from .target_manager import validate_target_in_scope

ALLOWED_PROTOCOLS = {"ssh": 22, "telnet": 23, "ftp": 21, "http": 80, "https": 443}
MAX_PAIRS = 5
MIN_DELAY_SECONDS = 5
MAX_TIMEOUT_SECONDS = 15


def validate_assessment(payload, scope):
    if not scope or scope.status != "authorized":
        raise ValueError("Select a network scope with active authorization")
    if not payload.get("authorized"):
        raise ValueError("Explicit authorization confirmation is required")
    if not (payload.get("authorization_reference") or "").strip():
        raise ValueError("Authorization reference is required")
    target = validate_target_in_scope(payload.get("target", ""), scope.cidr, [x.get("ip") for x in (scope.targets or [])])
    protocol = str(payload.get("protocol", "ssh")).lower()
    if protocol not in ALLOWED_PROTOCOLS:
        raise ValueError("Protocol must be SSH, Telnet, FTP, HTTP, or HTTPS")
    port = int(payload.get("port") or ALLOWED_PROTOCOLS[protocol])
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    pairs = build_approved_pairs(payload.get("usernames", ""), payload.get("passwords", ""), MAX_PAIRS)
    max_attempts = int(payload.get("max_attempts") or len(pairs))
    if max_attempts < 1 or max_attempts > len(pairs):
        raise ValueError(f"Max Attempts must be between 1 and the number of approved pairs ({len(pairs)})")
    delay = max(MIN_DELAY_SECONDS, min(int(payload.get("delay_seconds") or MIN_DELAY_SECONDS), 30))
    timeout = max(3, min(int(payload.get("timeout_seconds") or 10), MAX_TIMEOUT_SECONDS))
    return {
        "target": target, "protocol": protocol, "port": port,
        "pairs": pairs[:max_attempts], "max_attempts": max_attempts,
        "delay_seconds": delay, "timeout_seconds": timeout,
    }
