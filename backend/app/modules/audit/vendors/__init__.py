from __future__ import annotations
from . import cisco, mikrotik, tplink, ubiquiti, ruijie

VENDOR_AUDITORS = {
    "cisco": cisco.audit,
    "mikrotik": mikrotik.audit,
    "tp-link": tplink.audit,
    "ubiquiti": ubiquiti.audit,
    "ruijie": ruijie.audit,
}


def identify_vendor(services: list[dict], explicit_vendor: str = "") -> str:
    haystack = " ".join(f"{x.get('product','')} {x.get('service_name','')}" for x in services).lower()
    explicit = (explicit_vendor or "").lower()
    combined = explicit + " " + haystack
    for token, label in (("mikrotik", "MikroTik"), ("routeros", "MikroTik"), ("cisco", "Cisco"), ("ios", "Cisco"), ("tp-link", "TP-Link"), ("tplink", "TP-Link"), ("ubiquiti", "Ubiquiti"), ("unifi", "Ubiquiti"), ("ruijie", "Ruijie"), ("reyee", "Ruijie")):
        if token in combined:
            return label
    return explicit_vendor or "Unknown"


def run_vendor_audit(vendor: str, services: list[dict]) -> list[dict]:
    normalized = (vendor or "").lower()
    for key, auditor in VENDOR_AUDITORS.items():
        if key in normalized or (key == "mikrotik" and "routeros" in normalized):
            return auditor(services)
    from .base import common_service_observations
    return common_service_observations(services)
