from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.models import ExploitRecord, Vulnerability
from app.services.intelligence import (
    _import_exploit_batch,
    _csv_list,
    _as_bool,
    reconcile_legacy_exploit_flags,
)


def make_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    return engine, session


def test_exploitdb_import_keeps_non_cve_records_and_all_listing_metadata():
    engine, db = make_session()
    try:
        records = [
            {
                "edb_id": "99901",
                "file_path": "linux/remote/99901.py",
                "title": "RouterOS Remote Service Vulnerability",
                "date_published": "2026-09-24",
                "author": "Researcher",
                "exploit_type": "remote",
                "platform": "hardware",
                "port": "8291",
                "date_added": "2026-09-24",
                "date_updated": "2026-09-25",
                "verified": False,
                "codes": "CVE-2026-99999;OSVDB-12345",
                "cves": ["CVE-2026-99999"],
                "tags": ["routeros", "network"],
                "aliases": ["MikroTik"],
                "screenshot_url": "https://example.test/screenshot.png",
                "application_url": "https://example.test/product",
                "source_url": "https://www.exploit-db.com/exploits/99901",
            },
            {
                "edb_id": "99902",
                "file_path": "windows/local/99902.c",
                "title": "RouterOS Local Privilege Escalation PoC",
                "date_published": "2026-09-25",
                "author": "Another Researcher",
                "exploit_type": "local",
                "platform": "windows",
                "port": "",
                "date_added": "2026-09-25",
                "date_updated": "2026-09-25",
                "verified": True,
                "codes": "",
                "cves": [],
                "tags": ["routeros"],
                "aliases": [],
                "screenshot_url": "",
                "application_url": "",
                "source_url": "https://www.exploit-db.com/exploits/99902",
            },
        ]
        added, updated, links = _import_exploit_batch(db, records, "exploit")
        db.commit()

        assert added == 2
        assert updated == 0
        assert len(links) == 1
        assert db.scalar(select(func.count(ExploitRecord.id))) == 2
        no_cve = db.scalar(select(ExploitRecord).where(ExploitRecord.edb_id == "99902"))
        assert no_cve is not None
        assert no_cve.cves == []
        assert no_cve.verified is True
        assert no_cve.file_path == "windows/local/99902.c"
    finally:
        db.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_exploitdb_import_updates_only_changed_rows():
    engine, db = make_session()
    try:
        item = {
            "edb_id": "99903", "file_path": "linux/remote/99903.py", "title": "Test entry",
            "date_published": "2026-09-24", "author": "Analyst", "exploit_type": "remote",
            "platform": "linux", "port": "443", "date_added": "2026-09-24", "date_updated": "2026-09-24",
            "verified": False, "codes": "", "cves": [], "tags": [], "aliases": [],
            "screenshot_url": "", "application_url": "", "source_url": "https://www.exploit-db.com/exploits/99903",
        }
        assert _import_exploit_batch(db, [item], "exploit")[:2] == (1, 0)
        db.commit()
        assert _import_exploit_batch(db, [item], "exploit")[:2] == (0, 0)
        changed = {**item, "verified": True}
        assert _import_exploit_batch(db, [changed], "exploit")[:2] == (0, 1)
    finally:
        db.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_legacy_kev_flag_is_not_counted_as_public_exploit():
    engine, db = make_session()
    try:
        kev_only = Vulnerability(
            canonical_id="CVE-2026-00001", title="KEV only", is_kev=True,
            exploit_available=True, exploit_references=[],
        )
        true_exploit = Vulnerability(
            canonical_id="CVE-2026-00002", title="Public exploit", is_kev=False,
            exploit_available=True, exploit_references=[{"id": "99999", "source": "Exploit-DB"}],
        )
        db.add_all([kev_only, true_exploit])
        db.commit()

        changed = reconcile_legacy_exploit_flags(db)
        db.commit()

        assert changed == 1
        assert kev_only.exploit_available is False
        assert true_exploit.exploit_available is True
    finally:
        db.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_exploitdb_csv_metadata_parsing():
    assert _csv_list("routeros;network|mikrotik") == ["routeros", "network", "mikrotik"]
    assert _as_bool("true") is True
    assert _as_bool("0") is False


def test_exploitdb_current_17_column_schema_keeps_all_source_metadata():
    from app.services.intelligence import _normalise_exploitdb_row

    raw = {
        "id": "99123",
        "file": "hardware/remote/99123.py",
        "description": "MikroTik RouterOS Remote Code Execution",
        "date_published": "2026-09-24",
        "author": "Researcher",
        "type": "remote",
        "platform": "hardware",
        "port": "8291",
        "date_added": "2026-09-24",
        "date_updated": "2026-09-25",
        "verified": "1",
        "codes": "CVE-2026-12345;OSVDB-11111",
        "tags": "RouterOS;MikroTik",
        "aliases": "RouterOS RCE;MikroTik RCE",
        "screenshot_url": "https://www.exploit-db.com/screenshots/99123",
        "application_url": "https://mikrotik.com/",
        "source_url": "https://www.exploit-db.com/exploits/99123",
    }
    item = _normalise_exploitdb_row(raw, "exploit")
    assert item is not None
    assert item["edb_id"] == "99123"
    assert item["cves"] == ["CVE-2026-12345"]
    assert item["tags"] == ["RouterOS", "MikroTik"]
    assert item["aliases"] == ["RouterOS RCE", "MikroTik RCE"]
    assert item["verified"] is True
    assert len(item["source_record"]) == 17
    assert item["source_record"]["application_url"] == "https://mikrotik.com/"


def test_exploitdb_legacy_shellcode_schema_is_supported():
    from app.services.intelligence import _normalise_exploitdb_row

    item = _normalise_exploitdb_row({
        "id": "1234",
        "file": "linux/x86/1234.c",
        "description": "Linux x86 bind shell",
        "date": "2008-02-04",
        "author": "Example Author",
        "type": "linux",
        "platform": "linux",
    }, "shellcode")
    assert item is not None
    assert item["edb_id"] == "1234"
    assert item["date_published"] == "2008-02-04"
    assert item["source_record"]["date"] == "2008-02-04"


def test_exploitdb_date_parser_never_returns_unix_epoch_and_uses_real_source_dates():
    from app.services.intelligence import _clean_edb_date, _normalise_exploitdb_row

    assert _clean_edb_date("1970-01-01", "2026-09-24") == "2026-09-24"
    assert _clean_edb_date("24/09/2026") == "2026-09-24"
    assert _clean_edb_date("") == ""

    normalized = _normalise_exploitdb_row({
        "id": "52683",
        "file": "linux/remote/52683.py",
        "description": "MikroTik RouterOS Remote Code Execution",
        "date_published": "2026-09-24",
        "author": "DigiProSec",
        "type": "remote",
        "platform": "multiple",
        "codes": "CVE-2026-86060",
    }, "exploit")
    assert normalized is not None
    assert normalized["date_published"] == "2026-09-24"
    assert normalized["cves"] == ["CVE-2026-86060"]


def test_exploitdb_csv_reader_preserves_routeros_current_record_shape():
    from app.services.intelligence import _exploitdb_dict_reader, _normalise_exploitdb_row

    csv_bytes = (
        "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url\n"
        "52683,linux/remote/52683.py,MikroTik RouterOS Remote Code Execution,2026-09-24,DigiProSec,remote,Multiple,,2026-09-24,2026-09-24,1,CVE-2026-86060,RouterOS,MikroTik,,,https://www.exploit-db.com/exploits/52683\n"
    ).encode()
    row = next(iter(_exploitdb_dict_reader(csv_bytes)))
    normalized = _normalise_exploitdb_row(row, "exploit")
    assert normalized is not None
    assert normalized["edb_id"] == "52683"
    assert normalized["date_published"] == "2026-09-24"
    assert normalized["source_record"]["source_url"] == "https://www.exploit-db.com/exploits/52683"


def test_exploitdb_sync_prefers_current_official_gitlab_feed(monkeypatch, tmp_path):
    import asyncio
    from app.services import intelligence

    calls = []
    class FakeResponse:
        content = (
            "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url\\n"
            "52683,linux/remote/52683.py,MikroTik RouterOS RCE,2026-09-24,DigiProSec,remote,Multiple,,2026-09-24,2026-09-24,1,CVE-2026-86060,RouterOS,MikroTik,,,https://www.exploit-db.com/exploits/52683\\n"
        + ("\n# test fixture padding to exercise the minimum-size guard\n" + ("#" * 1100))
    ).encode()

    async def fake_get(client, url, attempts=3):
        calls.append(url)
        return FakeResponse()

    monkeypatch.setattr(intelligence, "_get_with_backoff", fake_get)
    content, url = asyncio.run(
        intelligence._download_exploitdb_csv(object(), "files_exploits.csv", tmp_path / "files_exploits.csv")
    )
    assert url.startswith("https://gitlab.com/exploit-database/exploitdb/-/raw/main/")
    assert calls[0] == url
    assert content.startswith(b"id,file,description")
