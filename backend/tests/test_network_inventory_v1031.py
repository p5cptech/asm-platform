
import pytest
pytest.importorskip("croniter")

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.models import Asset, AssetGroup, AssetGroupMembership, AssetIntelMatch, Service, Technology, Vulnerability
from app.services.tech_dedupe import canonical_technology_name, dedupe_technologies
from app.services.inventory_cve import correlate_inventory
from app.services.vulnerability_views import list_detected_vulnerabilities


def make_session():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()


def test_canonical_names_merge_fingerprinter_variants():
    assert canonical_technology_name("Apache httpd") == "Apache"
    assert canonical_technology_name("Apache") == "Apache"
    assert canonical_technology_name("Dovecot pop3d") == canonical_technology_name("Dovecot imapd") == "Dovecot"
    assert canonical_technology_name("Exim smtpd") == "Exim"


def test_dedupe_keeps_one_row_with_best_version_and_drops_service_labels():
    rows = [
        {"product": "Apache", "version": "", "source": "whatweb", "confidence": "potential"},
        {"product": "Apache httpd", "version": "2.4.41", "source": "nmap", "confidence": "probable"},
        {"product": "Apache", "version": "", "source": "whatweb", "confidence": "potential"},
        {"product": "infowave", "version": "", "source": "nmap"},
        {"product": "PHP", "version": "5.3.5", "source": "curl"},
    ]
    rows.append({"product": "PasswordField", "version": "pass", "source": "whatweb"})
    out = dedupe_technologies(rows, {"infowave", "http"})
    names = [r["product"] for r in out]
    assert names == ["Apache", "PHP"]
    apache = out[0]
    assert apache["version"] == "2.4.41" and apache["confidence"] == "probable"
    assert apache["duplicates_merged"] == 2 and set(apache["sources"]) == {"whatweb", "nmap"}


def _cpe(criteria, **bounds):
    base = {"criteria": criteria, "versionStartIncluding": None, "versionStartExcluding": None, "versionEndIncluding": None, "versionEndExcluding": None}
    base.update(bounds)
    return base


def test_inventory_correlation_uses_services_and_technologies_per_group():
    engine, db = make_session()
    try:
        db.add_all([
            Vulnerability(canonical_id="CVE-2011-1111", title="php", description="", cvss_score=9.8, cvss_severity="critical", cvss_vector="", cwe="",
                          cpe_matches=[_cpe("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", versionEndExcluding="5.3.7")], intel_details={}, references=[], is_kev=False,
                          kev_date_added="", exploit_available=False, exploit_references=[], source_names=[]),
            Vulnerability(canonical_id="CVE-2016-2222", title="ssh", description="", cvss_score=7.5, cvss_severity="high", cvss_vector="", cwe="",
                          cpe_matches=[_cpe("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", versionEndExcluding="7.3")], intel_details={}, references=[], is_kev=False,
                          kev_date_added="", exploit_available=False, exploit_references=[], source_names=[]),
        ])
        group = AssetGroup(name="example.com"); db.add(group); db.commit()
        asset = Asset(asset_type="subdomain", value="app.example.com", normalized_value="app.example.com", status="http_live")
        db.add(asset); db.commit()
        db.add(AssetGroupMembership(group_id=group.id, asset_id=asset.id))
        db.add(Technology(asset_id=asset.id, product="PHP", version="5.3.5", evidence={"source": "curl"}))
        db.add(Service(asset_id=asset.id, port=22, protocol="tcp", service_name="ssh", product="OpenSSH", version="7.2p2 Ubuntu 4ubuntu2.10"))
        db.commit()
        result = correlate_inventory(db, group_id=group.id)
        assert result["matches_added"] == 2
        rows = {r["cve_id"]: r for r in list_detected_vulnerabilities(db)}
        assert rows["CVE-2011-1111"]["observed_source"] == "technology"
        assert rows["CVE-2016-2222"]["observed_source"] == "service"
        assert rows["CVE-2016-2222"]["observed_source_detail"].startswith("22/tcp")
        assert rows["CVE-2011-1111"]["group_name"] == "example.com"
        # removing the technology removes the derived (untriaged) match on rebuild
        db.query(Technology).delete(); db.commit()
        result = correlate_inventory(db, group_id=group.id)
        assert result["matches_removed"] == 1
        assert db.query(AssetIntelMatch).count() == 1
    finally:
        db.close(); engine.dispose()
