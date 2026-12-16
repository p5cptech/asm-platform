from .base import common_service_observations

def audit(services: list[dict]) -> list[dict]:
    findings = common_service_observations(services)
    if any("ruijie" in f"{s.get('product','')} {s.get('service_name','')}".lower() or "reyee" in f"{s.get('product','')} {s.get('service_name','')}".lower() for s in services):
        findings.append({"severity":"informational","title":"Ruijie / Reyee platform fingerprint observed","evidence":"Service banner or product string indicates Ruijie.","recommendation":"Review management ACLs, firmware lifecycle and vendor baseline settings."})
    return findings
