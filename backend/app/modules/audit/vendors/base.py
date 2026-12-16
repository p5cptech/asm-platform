from __future__ import annotations


def common_service_observations(services: list[dict]) -> list[dict]:
    """Report observable management-plane exposure; do not infer configuration state."""
    findings: list[dict] = []
    for service in services:
        port = int(service.get("port") or 0)
        proto = str(service.get("protocol") or "tcp").lower()
        name = str(service.get("service_name") or "").lower()
        product = str(service.get("product") or "")
        if proto == "tcp" and port == 23:
            findings.append({"severity": "high", "title": "Telnet management service exposed", "evidence": f"{port}/tcp {name} {product}".strip(), "recommendation": "Disable Telnet and use SSH restricted to trusted management networks."})
        elif proto == "tcp" and port == 21:
            findings.append({"severity": "medium", "title": "FTP service exposed", "evidence": f"{port}/tcp {name} {product}".strip(), "recommendation": "Prefer SFTP or FTPS and restrict access to approved clients."})
        elif port == 161 and proto in {"udp", "tcp"}:
            findings.append({"severity": "medium", "title": "SNMP service exposed", "evidence": f"{port}/{proto} {name} {product}".strip(), "recommendation": "Restrict SNMP to management hosts and use SNMPv3 where supported."})
        elif proto == "tcp" and port in {80, 8080, 8443, 8888} and any(token in name + " " + product.lower() for token in ("http", "web", "unknown")):
            findings.append({"severity": "low", "title": "Web management interface may be exposed", "evidence": f"{port}/tcp {name} {product}".strip(), "recommendation": "Confirm the interface purpose, enforce HTTPS and limit source networks."})
    return findings
