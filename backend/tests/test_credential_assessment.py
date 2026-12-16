import pytest
from app.modules.credential_assessment.credential_parser import build_approved_pairs
from app.modules.credential_assessment.target_manager import validate_target_in_scope
from app.modules.audit.vendors import identify_vendor, run_vendor_audit


def test_credential_pairs_are_one_to_one_and_deduplicated():
    assert build_approved_pairs("admin\nadmin\noperator", "test-1\ntest-1\ntest-2") == [("admin", "test-1"), ("operator", "test-2")]


def test_credential_pairs_reject_cartesian_spray_inputs():
    with pytest.raises(ValueError, match="same number"):
        build_approved_pairs("admin\nroot", "one-password")
    with pytest.raises(ValueError, match="limited to 5"):
        build_approved_pairs("a\nb\nc\nd\ne\nf", "1\n2\n3\n4\n5\n6")


def test_credential_pair_parser_rejects_colon_delimiter_injection():
    with pytest.raises(ValueError, match="cannot contain"):
        build_approved_pairs("admin:extra", "safe-password")


def test_credential_target_must_be_in_approved_scope():
    assert validate_target_in_scope("192.168.10.5", "192.168.10.0/24") == "192.168.10.5"
    with pytest.raises(ValueError, match="outside"):
        validate_target_in_scope("192.168.11.5", "192.168.10.0/24")


def test_vendor_audit_flags_telnet_and_identifies_mikrotik():
    services = [{"port": 23, "protocol": "tcp", "service_name": "telnet", "product": "RouterOS telnetd"}, {"port": 8728, "protocol": "tcp", "service_name": "routeros-api", "product": "MikroTik RouterOS"}]
    vendor = identify_vendor(services)
    assert vendor == "MikroTik"
    rows = run_vendor_audit(vendor, services)
    assert any(x["severity"] == "high" and "Telnet" in x["title"] for x in rows)
    assert any("RouterOS API" in x["title"] for x in rows)
