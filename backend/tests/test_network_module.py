from types import SimpleNamespace
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.models import NetworkScope, NetworkAssessment, NetworkSnapshot, NetworkDevice, NetworkService, TrafficCapture, Finding
from app.services import network as network_service
from app.services import traffic_capture as capture_service


@pytest.fixture()
def test_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    session = Session()
    try:
        yield session, Session
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_network_scan_uses_all_tcp_ports_open_only_and_handles_missing_hostnames(monkeypatch, test_db):
    db, Session = test_db
    scope = NetworkScope(cidr="192.0.2.0/24", authorization_reference="CHANGE-123", status="authorized")
    db.add(scope)
    db.flush()
    assessment = NetworkAssessment(scope_id=scope.id, target="192.0.2.0/24", status="queued")
    db.add(assessment)
    db.commit()

    xml = '''<?xml version="1.0"?><nmaprun>
      <host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
      <ports><port protocol="tcp" portid="22"><state state="open"/>
      <service name="ssh" product="OpenSSH" version="9.2"/></port>
      <port protocol="tcp" portid="23"><state state="open"/>
      <service name="telnet" product="MikroTik RouterOS"/></port></ports></host>
    </nmaprun>'''
    calls = []
    monkeypatch.setattr(network_service, "SessionLocal", lambda: Session())
    monkeypatch.setattr(network_service.shutil, "which", lambda name: "/usr/bin/nmap" if name == "nmap" else None)
    def fake_run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(stdout=xml, stderr="", returncode=0)
    monkeypatch.setattr(network_service.subprocess, "run", fake_run)

    result = network_service.run_network_assessment(assessment.id)
    db.expire_all()
    stored_device = db.scalar(select(NetworkDevice).where(NetworkDevice.ip_address == "192.0.2.10"))
    stored_service = db.scalar(select(NetworkService).where(NetworkService.port == 22))

    assert result["status"] == "completed"
    assert calls[0][1:7] == ["-sV", "-v", "-p-", "--open", "-oX", "-"]
    assert calls[0][-1] == "192.0.2.0/24"
    assert result["ports_profile"] == "All TCP ports (1-65535); report open ports only"
    assert stored_device is not None and stored_device.hostname == ""
    assert stored_service is not None and stored_service.product == "OpenSSH" and stored_service.version == "9.2"
    assert result["risk_level"] == "high"
    assert db.scalar(select(Finding).where(Finding.category == "network_vendor_audit")) is not None


def test_traffic_capture_is_bounded_and_stores_only_artifact_metadata(monkeypatch, tmp_path, test_db):
    db, Session = test_db
    scope = NetworkScope(cidr="192.0.2.0/30", authorization_reference="CHANGE-456", status="authorized")
    db.add(scope)
    db.flush()
    capture = TrafficCapture(scope_id=scope.id, target="192.0.2.0/30", duration_seconds=5, packet_limit=5000, status="queued")
    db.add(capture)
    db.commit()

    monkeypatch.setattr(capture_service, "SessionLocal", lambda: Session())
    monkeypatch.setattr(capture_service.shutil, "which", lambda name: "/usr/bin/tcpdump" if name == "tcpdump" else None)
    monkeypatch.setattr(capture_service.settings, "artifact_dir", str(tmp_path))
    calls = []
    def fake_run(command, **kwargs):
        calls.append(command)
        output_path = Path(command[command.index("-w") + 1])
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(b"0" * 64)
        return SimpleNamespace(stdout="", stderr="2 packets captured\n", returncode=0)
    monkeypatch.setattr(capture_service.subprocess, "run", fake_run)

    result = capture_service.run_traffic_capture(capture.id)
    db.expire_all()
    stored = db.get(TrafficCapture, capture.id)

    assert result["status"] == "completed"
    assert "-s" in calls[0] and calls[0][calls[0].index("-s") + 1] == "0"
    assert "--signal=INT" in calls[0] and calls[0][0] == "timeout"
    assert "-c" not in calls[0]
    assert stored.packet_count == 2
    assert stored.capture_size == 64
    assert stored.status == "completed"


def test_snmp_public_probe_checks_more_than_64_nmap_up_hosts(monkeypatch, test_db):
    db, Session = test_db
    scope = NetworkScope(cidr="192.0.2.0/24", authorization_reference="CHANGE-SNMP-65", status="authorized")
    db.add(scope)
    db.flush()
    assessment = NetworkAssessment(scope_id=scope.id, target="192.0.2.0/24", status="queued", snmp_public_check=True)
    db.add(assessment)
    db.commit()

    hosts = []
    for octet in range(1, 66):
        hosts.append(
            f'<host><status state="up"/><address addr="192.0.2.{octet}" addrtype="ipv4"/><ports/></host>'
        )
    xml = '<?xml version="1.0"?><nmaprun>' + "".join(hosts) + "</nmaprun>"
    snmp_calls = []
    monkeypatch.setattr(network_service, "SessionLocal", lambda: Session())
    monkeypatch.setattr(network_service.shutil, "which", lambda name: f"/usr/bin/{name}" if name in {"nmap", "snmpget"} else None)

    def fake_run(command, **kwargs):
        if command[0].endswith("nmap"):
            return SimpleNamespace(stdout=xml, stderr="", returncode=0)
        if command[0].endswith("snmpget"):
            snmp_calls.append(command)
            return SimpleNamespace(stdout="", stderr="Timeout", returncode=1)
        raise AssertionError(f"Unexpected command: {command}")

    monkeypatch.setattr(network_service.subprocess, "run", fake_run)
    result = network_service.run_network_assessment(assessment.id)

    assert result["status"] == "completed"
    assert result["snmp_audit"]["tested_hosts"] == 65
    assert len(snmp_calls) == 65
    assert all(command[command.index("-c") + 1] == "public" for command in snmp_calls)


def test_ip_list_scope_scans_only_explicit_targets_and_creates_snapshot(monkeypatch, test_db):
    db, Session = test_db
    scope = NetworkScope(cidr=None, targets=[{"ip": "198.51.100.10", "description": "Core router"}, {"ip": "198.51.100.20", "description": "Firewall"}], description="HQ network", authorization_reference="CHANGE-IP-LIST", status="authorized")
    db.add(scope); db.flush()
    assessment = NetworkAssessment(scope_id=scope.id, target="198.51.100.10,198.51.100.20", status="queued")
    db.add(assessment); db.commit()
    xml = '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="198.51.100.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.7"/></port></ports></host><host><status state="up"/><address addr="198.51.100.99" addrtype="ipv4"/><ports/></host></nmaprun>'
    calls=[]
    monkeypatch.setattr(network_service, "SessionLocal", lambda: Session())
    monkeypatch.setattr(network_service.shutil, "which", lambda name: "/usr/bin/nmap" if name == "nmap" else None)
    monkeypatch.setattr(network_service.subprocess, "run", lambda command, **kwargs: (calls.append(command) or SimpleNamespace(stdout=xml, stderr="", returncode=0)))
    result=network_service.run_network_assessment(assessment.id)
    db.expire_all()
    snapshot=db.scalar(select(NetworkSnapshot).where(NetworkSnapshot.assessment_id == assessment.id))
    devices=db.scalars(select(NetworkDevice).where(NetworkDevice.scope_id == scope.id)).all()
    assert result["status"] == "completed"
    assert calls[0][-2:] == ["198.51.100.10", "198.51.100.20"]
    assert [x.ip_address for x in devices] == ["198.51.100.10"]
    assert snapshot is not None and snapshot.inventory[0]["ip_address"] == "198.51.100.10"
