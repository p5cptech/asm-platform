from .base import common_service_observations

def audit(services: list[dict]) -> list[dict]:
    findings = common_service_observations(services)
    ports = {int(s.get("port") or 0) for s in services}
    for port, label in ((7391, "Winbox"), (8728, "RouterOS API"), (2000, "Bandwidth Test")):
        if port in ports:
            findings.append({"severity":"medium" if port != 2000 else "high","title":f"MikroTik {label} service exposed","evidence":f"{port}/tcp observed","recommendation":"Restrict the service to trusted management addresses; disable unused management services and review RouterOS hardening."})
    if any("mikrotik" in f"{s.get('product','')} {s.get('service_name','')}".lower() or "routeros" in f"{s.get('product','')} {s.get('service_name','')}".lower() for s in services):
        findings.append({"severity":"informational","title":"MikroTik / RouterOS fingerprint observed","evidence":"Service banner or product string indicates RouterOS.","recommendation":"Compare configuration with the approved MikroTik baseline; this passive audit does not read device configuration."})
    return findings
