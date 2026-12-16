import pytest
pytest.importorskip("croniter")

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.models import Asset, AssetGroup, AssetGroupMembership, AssetIntelMatch, DiscoveredURL, ScopeEntry, Vulnerability
from app.services.tech_cve import lookup_technology_cves, parse_product_version_query, resolve_cpe_pairs
from app.services.vulnerability_views import list_detected_vulnerabilities
from app.services.url_download import download_group_urls, normalize_url


def make_session():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()


def cpe(criteria, **bounds):
    base = {"criteria": criteria, "versionStartIncluding": None, "versionStartExcluding": None, "versionEndIncluding": None, "versionEndExcluding": None}
    base.update(bounds)
    return base


def vuln(cid, matches, score=7.5, sev="high", kev=False):
    return Vulnerability(canonical_id=cid, title=cid, description="", cvss_score=score, cvss_severity=sev, cvss_vector="", cwe="",
                         cpe_matches=matches, intel_details={}, references=[], is_kev=kev, kev_date_added="", exploit_available=False,
                         exploit_references=[], source_names=["nvd"])


def seed(db):
    db.add_all([
        vuln("CVE-2011-0001", [cpe("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", versionEndExcluding="5.3.7")], 10.0, "critical"),
        vuln("CVE-2011-0002", [cpe("cpe:2.3:a:php:php:5.3.2:*:*:*:*:*:*:*")]),
        vuln("CVE-2016-0003", [cpe("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", versionStartIncluding="7.0.0", versionEndExcluding="7.0.5")]),
        vuln("CVE-2019-0004", [cpe("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", versionStartIncluding="1.9.5", versionEndIncluding="1.17.2")], kev=True),
        vuln("CVE-2019-0005", [cpe("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", versionEndExcluding="1.17.7")], 5.3, "medium"),
        vuln("CVE-2022-0006", [cpe("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", versionStartIncluding="1.18.0", versionEndExcluding="1.22.1")]),
    ])
    db.commit()


def test_branch_lookup_counts_any_release_in_branch():
    engine, db = make_session()
    try:
        seed(db)
        php = lookup_technology_cves(db, "PHP", "5.3")
        assert php["mode"] == "branch"
        assert {i["canonical_id"] for i in php["items"]} == {"CVE-2011-0001", "CVE-2011-0002"}
        nginx = lookup_technology_cves(db, "nginx", "1.17")
        # nginx is published under the f5 vendor in NVD
        assert {i["canonical_id"] for i in nginx["items"]} == {"CVE-2019-0004", "CVE-2019-0005"}
        assert nginx["items"][0]["canonical_id"] == "CVE-2019-0004"  # KEV first
        assert nginx["kev"] == 1
    finally:
        db.close(); engine.dispose()


def test_exact_lookup_respects_patch_level():
    engine, db = make_session()
    try:
        seed(db)
        ids = {i["canonical_id"] for i in lookup_technology_cves(db, "nginx", "1.17.5")["items"]}
        assert ids == {"CVE-2019-0005"}
        ids = {i["canonical_id"] for i in lookup_technology_cves(db, "php", "5.3.2")["items"]}
        assert ids == {"CVE-2011-0001", "CVE-2011-0002"}
    finally:
        db.close(); engine.dispose()


def test_query_parser_and_aliases():
    assert parse_product_version_query("php 5.3") == ("php", "5.3")
    assert parse_product_version_query("nginx/1.17.10") == ("nginx", "1.17.10")
    assert parse_product_version_query("CVE-2021 1234") is None
    assert parse_product_version_query("wordpress") is None
    assert ("f5", "nginx") in resolve_cpe_pairs("nginx")


def test_vulnerability_view_includes_technology_correlation():
    engine, db = make_session()
    try:
        seed(db)
        asset = Asset(asset_type="subdomain", value="a.example.com", normalized_value="a.example.com", status="http_live")
        db.add(asset); db.commit()
        v = db.query(Vulnerability).filter_by(canonical_id="CVE-2019-0004").one()
        db.add(AssetIntelMatch(asset_id=asset.id, vulnerability_id=v.id, confidence="probable", priority="critical", status="needs_validation",
                               evidence={"cpe": "cpe:2.3:a:f5:nginx", "observed_product": "nginx", "observed_version": "1.17.1"}))
        db.commit()
        rows = list_detected_vulnerabilities(db)
        assert len(rows) == 1
        assert rows[0]["detection_type"] == "technology_correlation"
        assert rows[0]["observed_technology"] == "nginx 1.17.1"
        assert rows[0]["is_kev"] is True
    finally:
        db.close(); engine.dispose()


def test_url_download_rejects_out_of_scope_and_reports_duplicates():
    engine, db = make_session()
    try:
        group = AssetGroup(name="example.com")
        db.add(group); db.commit()
        db.add(ScopeEntry(group_id=group.id, scope_type="domain", value="example.com", status="authorized"))
        asset = Asset(asset_type="subdomain", value="cdn.other.net", normalized_value="cdn.other.net", status="http_live")
        db.add(asset); db.commit()
        db.add(AssetGroupMembership(group_id=group.id, asset_id=asset.id))
        db.add(DiscoveredURL(asset_id=asset.id, url="https://cdn.other.net/app.js"))
        db.commit()
        url_id = db.query(DiscoveredURL).one().id
        with pytest.raises(ValueError, match="outside"):
            download_group_urls(db, group.id, [url_id])
        _, media, _, manifest = download_group_urls(db, group.id, [url_id, url_id, 99999])
        assert media == "application/zip"
        assert manifest["downloaded"] == 0
        assert len(manifest["failed"]) == 1 and "outside" in manifest["failed"][0]["error"]
        assert manifest["skipped"][0]["id"] == 99999
        assert normalize_url("HTTPS://A.Example.com:443/x.js#frag") == "https://a.example.com/x.js"
    finally:
        db.close(); engine.dispose()
