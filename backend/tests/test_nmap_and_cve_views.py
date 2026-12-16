import json
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.models import Asset, AssetGroup, AssetGroupMembership, Finding, ScanJob, ScopeEntry, Service, Vulnerability
from app.services import scanner
from app.services.scanner import TOOL_MAP, TOOL_CATALOG, _command, _extract_cve_ids_from_nuclei, _process_tool_output
from app.services.intelligence import upsert_vulnerability
from app.services.vulnerability_views import list_detected_vulnerabilities, list_threat_intelligence_cves


@pytest.fixture()
def db_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    session = Session()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def _authorized_group(db):
    group = AssetGroup(name="example.com", owner="test", criticality="high")
    db.add(group)
    db.flush()
    db.add(ScopeEntry(group_id=group.id, value="example.com", scope_type="domain", status="authorized"))
    asset = Asset(
        asset_type="subdomain",
        value="www.example.com",
        normalized_value="www.example.com",
        status="http_live",
        ip_address="203.0.113.10",
        source="dnsx",
    )
    db.add(asset)
    db.flush()
    db.add(AssetGroupMembership(group_id=group.id, asset_id=asset.id, membership_type="discovered"))
    db.commit()
    return group, asset


def test_naabu_removed_and_nmap_is_registered(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda _binary: "/usr/bin/nmap")
    from pathlib import Path
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as targets:
        targets.write("192.0.2.10\n192.0.2.11\n")
        targets.flush()
        command, stdin_text = _command("nmap", "example.com", {"top_ports": 100}, targets.name)

    assert "naabu" not in TOOL_MAP
    assert all(item["key"] != "naabu" for item in TOOL_CATALOG)
    assert command == ["nmap", "-sV", "-v", "-p-", "--open", "-oX", "-", "192.0.2.10", "192.0.2.11"]
    assert stdin_text is None


def test_nmap_xml_parser_updates_in_scope_service_inventory(db_session):
    group, asset = _authorized_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()

    xml = '''<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up" />
        <address addr="203.0.113.10" addrtype="ipv4" />
        <ports>
          <port protocol="tcp" portid="443">
            <state state="open" />
            <service name="https" product="nginx" version="1.24.0" />
          </port>
        </ports>
      </host>
    </nmaprun>'''

    result = _process_tool_output(db_session, job, group.id, "nmap", "example.com", xml, input_path="targets.txt")
    service = db_session.scalar(select(Service).where(Service.asset_id == asset.id, Service.port == 443))

    assert result["parsed_records"] == 1
    assert service is not None
    assert service.service_name == "https"
    assert service.product == "nginx"
    assert service.version == "1.24.0"
    assert service.evidence["source"] == "nmap"
    technology = db_session.scalar(select(scanner.Technology).where(scanner.Technology.asset_id == asset.id, scanner.Technology.product == "nginx", scanner.Technology.version == "1.24.0"))
    assert technology is not None


def test_nuclei_cve_extraction_uses_template_and_classification():
    item = {
        "template-id": "cves/2021/CVE-2021-44228",
        "info": {
            "name": "Apache Log4j RCE",
            "classification": {"cve-id": ["CVE-2021-44228"], "cvss-score": 10.0},
        },
    }
    assert _extract_cve_ids_from_nuclei(item) == ["CVE-2021-44228"]


def test_vulnerabilities_page_api_returns_scanned_cves_only(db_session):
    group, asset = _authorized_group(db_session)
    now = datetime.now(timezone.utc)
    finding = Finding(
        asset_id=asset.id,
        title="Apache Log4j Remote Code Execution",
        category="vulnerability",
        severity="critical",
        source="nuclei",
        status="needs_validation",
        confidence="potential",
        description="Detected by a Nuclei template.",
        evidence={"cve_ids": ["CVE-2021-44228"], "template_id": "CVE-2021-44228", "scan_job_id": 7},
        fingerprint="scanned-cve-fingerprint",
        first_seen=now,
        last_seen=now,
    )
    global_only = Vulnerability(canonical_id="CVE-2024-99999", title="Global-only intelligence", cvss_severity="high", source_names=["NVD"])
    non_cve_advisory = Vulnerability(canonical_id="GHSA-xxxx-yyyy-zzzz", title="Package advisory without CVE", cvss_severity="high", source_names=["GitHub Advisory"])
    detected_intel = Vulnerability(canonical_id="CVE-2021-44228", title="Apache Log4j", cvss_score=10.0, cvss_severity="critical", is_kev=True, source_names=["NVD", "CISA KEV"])
    db_session.add_all([finding, global_only, non_cve_advisory, detected_intel])
    db_session.commit()

    detected = list_detected_vulnerabilities(db_session, q="", severity="", status="", kev=None)
    catalog = list_threat_intelligence_cves(db_session, q="", severity="", kev=None)

    assert len(detected) == 1
    assert detected[0]["cve_id"] == "CVE-2021-44228"
    assert detected[0]["asset"] == "www.example.com"
    assert detected[0]["is_kev"] is True
    assert detected[0]["scan_job_id"] == 7
    assert {row["canonical_id"] for row in catalog} == {"CVE-2021-44228", "CVE-2024-99999"}


def test_intelligence_upsert_deduplicates_pending_cve_with_autoflush_disabled(db_session):
    first, created_first = upsert_vulnerability(db_session, "CVE-2025-12345", title="First source", source_names=["NVD"])
    second, created_second = upsert_vulnerability(db_session, "CVE-2025-12345", title="Enriched from Exploit-DB", source_names=["Exploit-DB"])
    db_session.commit()

    assert created_first is True
    assert created_second is False
    assert first.id == second.id
    assert db_session.scalar(select(func.count(Vulnerability.id)).where(Vulnerability.canonical_id == "CVE-2025-12345")) == 1
    assert set(second.source_names) == {"NVD", "Exploit-DB"}
