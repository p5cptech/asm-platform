from __future__ import annotations
import ipaddress


def validate_target_in_scope(target: str, cidr: str | None, allowed_ips=None) -> str:
    try:
        ip = ipaddress.ip_address(target.strip())
        network = ipaddress.ip_network(cidr, strict=False) if cidr else None
    except ValueError as exc:
        raise ValueError("Target must be a valid IP address and scope must be a valid CIDR or explicit IP list") from exc
    allowed = set(allowed_ips or [])
    if not ((network and ip.version == network.version and ip in network) or str(ip) in allowed):
        raise ValueError("Credential assessment target is outside the approved network scope")
    return str(ip)
