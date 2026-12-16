from .base import common_service_observations

def audit(services: list[dict]) -> list[dict]:
    findings = common_service_observations(services)
    if any("ubiquiti" in f"{s.get('product','')} {s.get('service_name','')}".lower() or "unifi" in f"{s.get('product','')} {s.get('service_name','')}".lower() for s in services):
        findings.append({"severity":"informational","title":"Ubiquiti / UniFi platform fingerprint observed","evidence":"Service banner or product string indicates Ubiquiti.","recommendation":"Review controller exposure, administrator access policy and firmware lifecycle."})
    return findings
