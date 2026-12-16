from .base import common_service_observations

def audit(services: list[dict]) -> list[dict]:
    findings = common_service_observations(services)
    for service in services:
        text = f"{service.get('product','')} {service.get('service_name','')}".lower()
        if "cisco" in text or "ios" in text:
            findings.append({"severity":"informational","title":"Cisco platform fingerprint observed","evidence":text[:240],"recommendation":"Validate management-plane ACLs, SSH policy, AAA and firmware against the approved Cisco baseline."})
            break
    return findings
