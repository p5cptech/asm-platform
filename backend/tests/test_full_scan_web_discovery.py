import json
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.models import Asset, AssetGroupMembership, DiscoveredURL, Finding, ScanJob, Technology, HttpSecurityHeader
from app.services import scanner
from app.services.scanner import TOOL_MAP, _command, _process_tool_output, _stream_process


@pytest.fixture()
def db_session():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    session = Session()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_full_scan_web_tools_are_registered(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda _binary: "/usr/bin/tool")
    assert {"curl", "katana", "waybackurls", "gau", "whatweb", "dirsearch", "ffuf"}.issubset(TOOL_MAP)


def test_katana_uses_jsonl_and_list_file(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda _binary: "/usr/bin/katana")
    command, _ = _command("katana", "example.com", {"rate_limit": 5}, "/tmp/live-urls.txt")
    assert command[0] == "katana"
    assert "-list" in command and "/tmp/live-urls.txt" in command
    assert "-jsonl" in command
    assert "-jc" in command
    assert "-kf" in command
    assert "-fs" in command and "rdn" in command


def test_nmap_uses_requested_service_version_verbose_profile(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda _binary: "/usr/bin/nmap")
    command, _ = _command("nmap", "example.com", {}, None)
    assert command == ["nmap", "-sV", "-v", "-p-", "--open", "-oX", "-", "example.com"]


def test_httpx_output_stores_root_url_and_server_technology(db_session):
    group, asset = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()
    output = json.dumps({
        "input": "www.example.com",
        "host": "www.example.com",
        "url": "https://www.example.com/",
        "status_code": 200,
        "title": "Example",
        "webserver": "nginx/1.24.0",
        "host_ip": "203.0.113.10",
        "tech": ["WordPress", "PHP"],
    })
    result = _process_tool_output(db_session, job, group.id, "httpx", "example.com", output)
    db_asset = db_session.scalar(select(Asset).where(Asset.normalized_value == "www.example.com"))
    url = db_session.scalar(select(DiscoveredURL).where(DiscoveredURL.url == "https://www.example.com/"))
    nginx = db_session.scalar(select(Technology).where(Technology.asset_id == db_asset.id, Technology.product == "nginx", Technology.version == "1.24.0"))
    assert result["parsed_records"] == 1
    assert url is not None and url.source == "httpx"
    assert nginx is not None
    assert db_asset.web_server == "nginx/1.24.0"


def test_curl_output_stores_server_version_and_url(db_session):
    group, asset = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()
    output = json.dumps({
        "url": "https://www.example.com/",
        "response": {
            "status_code": 200,
            "content_type": "text/html; charset=utf-8",
            "server": "Apache/2.4.58 (Ubuntu)",
            "x_powered_by": "PHP/8.2.12",
            "remote_ip": "203.0.113.10",
            "headers": {"server": "Apache/2.4.58 (Ubuntu)"},
        },
    })
    result = _process_tool_output(db_session, job, group.id, "curl", "example.com", output)
    db_asset = db_session.scalar(select(Asset).where(Asset.normalized_value == "www.example.com"))
    url = db_session.scalar(select(DiscoveredURL).where(DiscoveredURL.url == "https://www.example.com/"))
    apache = db_session.scalar(select(Technology).where(Technology.asset_id == db_asset.id, Technology.product == "Apache", Technology.version == "2.4.58"))
    php = db_session.scalar(select(Technology).where(Technology.asset_id == db_asset.id, Technology.product == "PHP", Technology.version == "8.2.12"))
    assert result["parsed_records"] == 1
    assert url is not None
    assert db_asset.web_server.startswith("Apache/")
    assert apache is not None
    assert php is not None


def test_scanner_finding_is_saved_from_nuclei_jsonl(db_session):
    group, asset = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()
    output = json.dumps({
        "template-id": "exposed-panels/test-panel",
        "host": "https://www.example.com/admin",
        "matched-at": "https://www.example.com/admin",
        "info": {"name": "Exposed Admin Panel", "severity": "medium", "description": "Potentially exposed admin panel."},
    })
    result = _process_tool_output(db_session, job, group.id, "nuclei", "example.com", output)
    finding = db_session.scalar(select(Finding).where(Finding.source == "nuclei"))
    assert result["findings"] == 1
    assert finding is not None
    assert finding.asset_id is not None


def scanner_test_group(db):
    from app.models import AssetGroup, ScopeEntry
    group = AssetGroup(name="example.com")
    db.add(group)
    db.flush()
    db.add(ScopeEntry(group_id=group.id, value="example.com", scope_type="domain", status="authorized"))
    asset = Asset(asset_type="subdomain", value="www.example.com", normalized_value="www.example.com", status="http_live", ip_address="203.0.113.10", source="dnsx")
    db.add(asset)
    db.flush()
    db.add(AssetGroupMembership(group_id=group.id, asset_id=asset.id, membership_type="discovered"))
    db.commit()
    return group, asset


def test_katana_jsonl_output_populates_url_inventory(db_session):
    group, _ = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()
    output = json.dumps({
        "request": {"endpoint": "https://www.example.com/api/v1/status", "method": "GET"},
        "response": {"status_code": 200, "content_type": "application/json"},
    })
    result = _process_tool_output(db_session, job, group.id, "katana", "example.com", output)
    url = db_session.scalar(select(DiscoveredURL).where(DiscoveredURL.url == "https://www.example.com/api/v1/status"))
    assert result["parsed_records"] == 1
    assert url is not None
    assert url.source == "katana"
    assert url.status_code == 200


def test_dirsearch_accepts_jsonl_records_and_stores_directory_paths(db_session):
    group, _ = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()
    output = "\n".join([
        json.dumps({"url": "https://www.example.com/admin/", "status": 200, "content_length": 1234}),
        json.dumps({"path": "/uploads/", "status": 403}),
    ])
    result = _process_tool_output(db_session, job, group.id, "dirsearch", "www.example.com", output)
    rows = db_session.scalars(select(DiscoveredURL).where(DiscoveredURL.source == "dirsearch")).all()
    assert result["parsed_records"] == 2
    assert {row.url for row in rows} == {"https://www.example.com/admin/", "https://www.example.com/uploads/"}


def test_dirsearch_sensitive_path_creates_potential_exposure_finding(db_session):
    group, _ = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()
    output = json.dumps({
        "target": "https://www.example.com",
        "results": [{"path": "/.env", "status": 200, "content-length": 124}],
    })
    result = _process_tool_output(db_session, job, group.id, "dirsearch", "www.example.com", output)
    finding = db_session.scalar(select(Finding).where(Finding.source == "dirsearch"))
    url = db_session.scalar(select(DiscoveredURL).where(DiscoveredURL.url == "https://www.example.com/.env"))
    assert result["parsed_records"] == 1
    assert result["findings"] == 1
    assert finding is not None and finding.severity == "high"
    assert url is not None


def test_dirsearch_command_is_bounded_and_exports_json(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda _binary: "/usr/bin/dirsearch")
    command, _ = _command("dirsearch", "https://www.example.com", {"rate_limit": 5, "report_path": "/tmp/dirsearch.json"})
    assert command[0] == "dirsearch"
    assert "--max-rate" in command and command[command.index("--max-rate") + 1] == "5"
    assert "--max-time" in command and command[command.index("--max-time") + 1] == "90"
    assert "--crawl" in command
    assert "--format" in command and command[command.index("--format") + 1] == "json"


def test_whatweb_batch_command_uses_input_file(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda _binary: "/usr/bin/whatweb")
    command, _ = _command("whatweb", "example.com", {}, "/tmp/live.txt")
    assert command[0] == "whatweb"
    assert "-i" in command and "/tmp/live.txt" in command


def test_waybackurls_reads_authorized_root_from_stdin(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda _binary: "/usr/bin/waybackurls")
    command, stdin_text = _command("waybackurls", "example.com", {})
    assert command == ["waybackurls"]
    assert stdin_text == "example.com\n"


def test_nmap_http_service_updates_server_technology(db_session):
    group, asset = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()
    xml = """<?xml version=\"1.0\"?>
<nmaprun><host><status state=\"up\"/><address addr=\"203.0.113.10\" addrtype=\"ipv4\"/><hostnames><hostname name=\"www.example.com\" type=\"user\"/></hostnames><ports><port protocol=\"tcp\" portid=\"443\"><state state=\"open\"/><service name=\"http\" product=\"nginx\" version=\"1.24.0\"/></port></ports></host></nmaprun>"""
    _process_tool_output(db_session, job, group.id, "nmap", "example.com", xml)
    db_session.refresh(asset)
    assert asset.web_server == "nginx/1.24.0"
    nginx = db_session.scalar(select(Technology).where(Technology.asset_id == asset.id, Technology.product == "nginx"))
    assert nginx is not None and nginx.version == "1.24.0"


def test_curl_crawler_discovers_same_scope_links_and_server(monkeypatch, db_session):
    from app.services.scanner import _curl_crawl
    group, _ = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()

    def fake_fetch(url, timeout=12):
        if url.endswith("/login"):
            body = "<html><title>Login</title></html>"
        else:
            body = '<html><a href="/login">Login</a><a href="https://outside.invalid/path">outside</a></html>'
        return {
            "status_code": 200,
            "content_type": "text/html",
            "effective_url": url,
            "remote_ip": "203.0.113.10",
            "headers": {"server": "nginx/1.24.0", "content-type": "text/html"},
            "body": body,
            "curl_exit_code": 0,
            "stderr": "",
        }

    monkeypatch.setattr(scanner, "_curl_fetch", fake_fetch)
    raw = _curl_crawl(db_session, job, group.id, ["https://www.example.com"], {"max_hosts": 5, "max_pages_per_host": 5})
    _process_tool_output(db_session, job, group.id, "curl", "example.com", raw)
    urls = db_session.scalars(select(DiscoveredURL)).all()
    assert {row.url for row in urls} == {"https://www.example.com/", "https://www.example.com/login"}
    asset = db_session.scalar(select(Asset).where(Asset.normalized_value == "www.example.com"))
    assert asset.web_server == "nginx/1.24.0"


def test_dnsx_parser_accepts_single_ip_string(db_session):
    group, asset = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()
    output = json.dumps({"host": "www.example.com", "a": "203.0.113.10"})
    _process_tool_output(db_session, job, group.id, "dnsx", "example.com", output)
    db_session.refresh(asset)
    assert asset.ip_address == "203.0.113.10"


def test_whatweb_json_report_populates_technology_inventory(db_session):
    group, _ = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()
    output = json.dumps([{
        "target": "https://www.example.com/",
        "http_status": 200,
        "plugins": {
            "Apache": {"version": ["2.4.58"]},
            "PHP": {"version": ["8.2.12"]},
            "WordPress": {"version": ["6.5.1"]},
        },
    }])
    result = _process_tool_output(db_session, job, group.id, "whatweb", "example.com", output)
    products = {(row.product, row.version) for row in db_session.scalars(select(Technology)).all()}
    assert result["parsed_records"] == 3
    assert ("Apache", "2.4.58") in products
    assert ("PHP", "8.2.12") in products
    assert ("WordPress", "6.5.1") in products


def test_nmap_stream_uses_plain_verbose_output_and_parses_services(db_session, monkeypatch):
    import io

    group, _ = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()
    monkeypatch.setattr(scanner.shutil, "which", lambda _binary: "/usr/bin/nmap")

    class FakeProcess:
        def __init__(self, command, **_kwargs):
            assert command[:6] == ["nmap", "-sV", "-v", "-p-", "--open", "-oX"]
            assert command[6].endswith(".xml")
            xml = '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="203.0.113.10" addrtype="ipv4"/><hostnames><hostname name="example.com" type="user"/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24.0"/></port></ports></host></nmaprun>'
            from pathlib import Path
            Path(command[6]).write_text(xml, encoding="utf-8")
            # Simulate verbose Nmap output: it must remain visible in logs but
            # must not be mistaken for the structured XML parser input.
            self.stdout = io.StringIO('Scanning example.com (203.0.113.10) [65535 ports]\nDiscovered open port 443/tcp on 203.0.113.10\n')
            self.stdin = None

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0

        def kill(self):
            return None

    monkeypatch.setattr(scanner.subprocess, "Popen", FakeProcess)
    output = _stream_process(db_session, job, "nmap", "example.com", {}, group_id=group.id)
    assert "<nmaprun>" in output
    assert "Discovered open port" not in output
    result = _process_tool_output(db_session, job, group.id, "nmap", "example.com", output)
    # Nmap reports the root hostname and resolved IP; shared-IP evidence is
    # associated with both the root and any inventoried hostname alias.
    assert result["parsed_records"] == 2
    service = db_session.scalar(select(scanner.Service).where(scanner.Service.port == 443))
    assert service is not None
    assert service.product == "nginx"
    tech = db_session.scalar(select(Technology).where(Technology.product == "nginx", Technology.version == "1.24.0"))
    assert tech is not None


def test_ip_normalizer_accepts_scalar_and_list_values():
    assert scanner._ip_values("203.0.113.10") == ["203.0.113.10"]
    assert scanner._ip_values(["203.0.113.10", "2001:db8::1", "not-an-ip"]) == ["203.0.113.10", "2001:db8::1"]


def test_httpx_scalar_a_record_is_saved_as_full_ip(db_session):
    group, _ = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()
    output = json.dumps({
        "input": "www.example.com",
        "host": "www.example.com",
        "url": "https://www.example.com/",
        "status_code": 200,
        "a": "203.0.113.10",
    })
    _process_tool_output(db_session, job, group.id, "httpx", "example.com", output)
    asset = db_session.scalar(select(Asset).where(Asset.normalized_value == "www.example.com"))
    assert asset.ip_address == "203.0.113.10"


def test_group_live_urls_uses_curl_http_fallback(db_session):
    from app.services.scanner import _group_live_urls
    group, asset = scanner_test_group(db_session)
    asset.status = "http_live"
    db_session.add(DiscoveredURL(
        asset_id=asset.id,
        url="http://www.example.com/",
        source="curl",
        method="GET",
        status_code=200,
    ))
    db_session.commit()
    assert _group_live_urls(db_session, group.id) == ["http://www.example.com/"]


def test_asset_membership_insert_is_idempotent_with_autoflush_disabled(db_session):
    group, _ = scanner_test_group(db_session)
    from app.services.scanner import _asset
    first = _asset(db_session, group.id, "api.example.com", "test", commit=False)
    second = _asset(db_session, group.id, "api.example.com", "test", commit=False)
    db_session.commit()
    memberships = db_session.scalars(select(AssetGroupMembership).where(
        AssetGroupMembership.group_id == group.id,
        AssetGroupMembership.asset_id == first.id,
    )).all()
    assert first.id == second.id
    assert len(memberships) == 1


def test_duplicate_discovered_url_is_upserted_without_aborting_session(db_session):
    group, _asset = scanner_test_group(db_session)
    url = "https://www.example.com/"

    first = scanner._store_url(db_session, group.id, url, "curl", {
        "request": {"method": "GET"},
        "response": {"status_code": 200, "content_type": "text/html"},
    })
    second = scanner._store_url(db_session, group.id, url, "katana", {
        "request": {"method": "GET"},
        "response": {"status_code": 301, "content_type": "text/html"},
    })
    db_session.commit()

    rows = db_session.scalars(select(DiscoveredURL).where(DiscoveredURL.url == url)).all()
    assert first is True
    assert second is False
    assert len(rows) == 1
    assert rows[0].source == "katana"
    assert rows[0].status_code == 301


def test_repeated_discovered_url_does_not_poison_following_session_work(db_session):
    group, _asset = scanner_test_group(db_session)
    for source in ("curl", "httpx", "katana", "waybackurls"):
        scanner._store_url(db_session, group.id, "https://www.example.com/login", source, {"raw": source})
    # A subsequent query and insert must still work; no failed transaction.
    db_session.add(DiscoveredURL(asset_id=_asset.id, url="https://www.example.com/health", source="test"))
    db_session.commit()
    assert db_session.scalar(select(DiscoveredURL).where(DiscoveredURL.url == "https://www.example.com/login")) is not None
    assert db_session.scalar(select(DiscoveredURL).where(DiscoveredURL.url == "https://www.example.com/health")) is not None


def test_http_security_headers_are_saved_separately_from_technologies(db_session):
    group, _ = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job); db_session.commit()
    output = json.dumps({
        "url": "https://www.example.com/",
        "response": {
            "status_code": 200,
            "headers": {"strict-transport-security": "max-age=31536000; includeSubDomains", "x-frame-options": "SAMEORIGIN"},
        },
    })
    _process_tool_output(db_session, job, group.id, "curl", "example.com", output)
    asset = db_session.scalar(select(Asset).where(Asset.normalized_value == "www.example.com"))
    rows = db_session.scalars(select(HttpSecurityHeader).where(HttpSecurityHeader.asset_id == asset.id)).all()
    tech_rows = db_session.scalars(select(Technology).where(Technology.asset_id == asset.id)).all()
    by_name = {row.header_name: row for row in rows}
    assert by_name["Strict-Transport-Security"].present is True
    assert by_name["X-Frame-Options"].header_value == "SAMEORIGIN"
    assert by_name["Content-Security-Policy"].present is False
    assert not any("security header" in (row.vendor + " " + row.product).lower() for row in tech_rows)


def test_whatweb_console_output_extracts_products_and_versions(db_session):
    group, _ = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job); db_session.commit()
    output = (
        "INFO[whatweb] https://www.example.com/ [200 OK] Bootstrap[5.0.2], "
        "HTTPServer[cloudflare], JQuery[3.7.1], "
        "MetaGenerator[Elementor 3.32.4; features: additional_custom_breakpoints; "
        "settings: css_print_method-external,Site Kit by Google 1.192.0,WordPress 7.1.5], "
        "WordPress[7.1.5], X-Powered-By[PleskLin]"
    )
    result = _process_tool_output(db_session, job, group.id, "whatweb", "example.com", output)
    asset = db_session.scalar(select(Asset).where(Asset.normalized_value == "www.example.com"))
    tech_rows = db_session.scalars(select(Technology).where(Technology.asset_id == asset.id)).all()
    pairs = {(row.product, row.version) for row in tech_rows}
    assert result["parsed_records"] >= 5
    assert ("Bootstrap", "5.0.2") in pairs
    assert ("jQuery", "3.7.1") in pairs
    assert ("WordPress", "7.1.5") in pairs
    assert ("Elementor", "3.32.4") in pairs
    assert ("Site Kit by Google", "1.192.0") in pairs
    assert ("Plesk", "") in pairs
    assert not any(row.product.lower() in {"title", "uncommonheaders", "metagenerator", "x-frame-options"} for row in tech_rows)


def test_full_scan_has_no_application_output_line_ceiling():
    assert not hasattr(scanner, "MAX_TOOL_OUTPUT_LINES")


def test_recheck_existing_hosts_resets_all_in_scope_hosts_only(db_session):
    from app.models import Asset, AssetGroupMembership

    group, _ = scanner_test_group(db_session)
    in_scope = Asset(asset_type="subdomain", value="api.example.com", normalized_value="api.example.com",
                     status="http_live", dns_status="resolved", http_status=200, ip_address="203.0.113.20")
    out_scope = Asset(asset_type="subdomain", value="outside.invalid", normalized_value="outside.invalid",
                      status="http_live", dns_status="resolved", http_status=200, ip_address="203.0.113.21")
    db_session.add_all([in_scope, out_scope])
    db_session.flush()
    db_session.add_all([
        AssetGroupMembership(group_id=group.id, asset_id=in_scope.id, membership_type="discovered"),
        AssetGroupMembership(group_id=group.id, asset_id=out_scope.id, membership_type="discovered"),
    ])
    db_session.commit()

    hosts = scanner._recheck_existing_group_hosts(db_session, group.id, ["example.com"])
    db_session.refresh(in_scope)
    db_session.refresh(out_scope)

    assert hosts == ["api.example.com", "www.example.com"]
    assert in_scope.status == "discovered"
    assert in_scope.dns_status == "unknown"
    assert in_scope.http_status is None
    assert in_scope.ip_address == ""
    assert out_scope.status == "http_live"
    assert out_scope.ip_address == "203.0.113.21"


def test_httpx_redirect_to_shared_off_scope_host_keeps_seed_url_for_each_asset(db_session):
    group, _ = scanner_test_group(db_session)
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()

    output = json.dumps({
        "input": "www.example.com",
        "host": "www.example.com",
        "url": "https://login.identity-provider.invalid/session",
        "status_code": 200,
        "title": "Sign in",
        "host_ip": "203.0.113.10",
    })
    result = _process_tool_output(db_session, job, group.id, "httpx", "example.com", output)
    seed = db_session.scalar(select(DiscoveredURL).where(DiscoveredURL.url == "https://www.example.com/"))
    assert result["parsed_records"] == 1
    assert seed is not None
    assert seed.asset_id is not None



def test_group_live_urls_returns_all_alive_hosts_and_reports_coverage(db_session):
    from app.models import Service

    group, initial_asset = scanner_test_group(db_session)
    initial_asset.status = "http_live"
    initial_asset.http_status = 200
    scanner._store_url(db_session, group.id, "https://www.example.com/", "httpx", {"response": {"status_code": 200}})
    for index in range(1, 24):
        host = f"host{index}.example.com"
        asset = scanner._asset(db_session, group.id, host, "httpx", commit=False)
        asset.status = "http_live"
        asset.http_status = 200
        scanner._store_url(db_session, group.id, f"https://{host}/", "httpx", {"response": {"status_code": 200}})
    service = Service(asset_id=initial_asset.id, port=443, protocol="tcp", service_name="https", product="nginx", version="1.24")
    db_session.add(service)
    db_session.commit()

    urls = scanner._group_live_urls(db_session, group.id)
    coverage = scanner._group_web_coverage(db_session, group.id)

    assert len(urls) == 24
    assert coverage == {"http_live_hosts": 24, "url_hosts": 24, "directory_hosts": 0, "service_hosts": 1}


def test_ensure_live_host_seed_urls_persists_every_http_live_host(db_session):
    group, first = scanner_test_group(db_session)
    first.status = "http_live"
    first.http_status = 200
    for index in range(1, 24):
        host = f"live{index}.example.com"
        asset = scanner._asset(db_session, group.id, host, "httpx", commit=False)
        asset.status = "http_live"
        asset.http_status = 200 + (index % 4)
    db_session.commit()

    inserted = scanner._ensure_live_host_seed_urls(db_session, group.id)
    rows = db_session.scalars(
        select(DiscoveredURL).join(Asset, DiscoveredURL.asset_id == Asset.id)
        .join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
        .where(AssetGroupMembership.group_id == group.id, DiscoveredURL.source == "live-host-seed")
    ).all()

    assert inserted == 24
    assert {row.asset_id for row in rows} == {
        asset.id for asset in db_session.scalars(
            select(Asset).join(AssetGroupMembership)
            .where(AssetGroupMembership.group_id == group.id, Asset.status == "http_live")
        ).all()
    }
    assert len(scanner._group_live_urls(db_session, group.id)) == 24


def test_nmap_service_is_associated_to_all_known_authorized_aliases_of_shared_ip(db_session):
    from app.models import Service

    group, first = scanner_test_group(db_session)
    first.status = "http_live"
    first.ip_address = "203.0.113.10"
    second = scanner._asset(db_session, group.id, "api.example.com", "dnsx", commit=False)
    second.status = "http_live"
    second.ip_address = "203.0.113.10"
    job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
    db_session.add(job)
    db_session.commit()

    xml_output = '''<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="203.0.113.10" addrtype="ipv4"/>
        <hostnames><hostname name="www.example.com" type="user"/></hostnames>
        <ports>
          <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.3"/></port>
        </ports>
      </host>
    </nmaprun>'''
    result = _process_tool_output(db_session, job, group.id, "nmap", "example.com", xml_output)
    service_assets = set(db_session.scalars(select(Service.asset_id)).all())

    assert result["parsed_records"] == 2
    assert {first.id, second.id}.issubset(service_assets)
    services = db_session.scalars(select(Service).where(Service.asset_id.in_([first.id, second.id]))).all()
    assert all((item.evidence or {}).get("asset_association") == "shared_resolved_ip" for item in services)
