from .base import common_service_observations

def audit(services: list[dict]) -> list[dict]:
    findings = common_service_observations(services)
    if any("tp-link" in f"{s.get('product','')} {s.get('service_name','')}".lower() or "tplink" in f"{s.get('product','')} {s.get('service_name','')}".lower() for s in services):
        findings.append({"severity":"informational","title":"TP-Link platform fingerprint observed","evidence":"Service banner or product string indicates TP-Link.","recommendation":"Review management ACLs, firmware support status and secure management protocol settings."})
    return findings
