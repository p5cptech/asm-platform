import pytest
pytest.importorskip("croniter")

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.models import ExploitRecord
from app.main import threat_hunt_exploits, threat_hunt_exploit_detail


def make_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    return engine, session


def test_exploit_catalog_search_and_detail_return_complete_source_fields():
    engine, db = make_session()
    try:
        db.add_all([
            ExploitRecord(
                edb_id="99123", record_kind="exploit", title="MikroTik RouterOS Remote Code Execution",
                date_published="2026-09-24", author="Researcher", exploit_type="remote", platform="hardware",
                file_path="hardware/remote/99123.py", port="8291", verified=True,
                codes="CVE-2026-12345", cves=["CVE-2026-12345"], tags=["RouterOS", "MikroTik"],
                aliases=["RouterOS RCE"], screenshot_url="https://example.test/99123.png",
                application_url="https://mikrotik.com/", source_url="https://www.exploit-db.com/exploits/99123",
                source_record={"id": "99123", "description": "MikroTik RouterOS Remote Code Execution", "codes": "CVE-2026-12345", "tags": "RouterOS;MikroTik"},
            ),
            ExploitRecord(
                edb_id="99124", record_kind="exploit", title="RouterOS local privilege escalation",
                date_published="2025-01-01", author="Analyst", exploit_type="local", platform="hardware",
                file_path="hardware/local/99124.py", source_record={"description": "RouterOS local privilege escalation"},
            ),
            ExploitRecord(
                edb_id="99125", record_kind="exploit", title="Unrelated Linux issue",
                date_published="2024-01-01", author="Analyst", exploit_type="remote", platform="linux",
                file_path="linux/remote/99125.py", source_record={"description": "Unrelated Linux issue"},
            ),
        ])
        db.commit()

        result = threat_hunt_exploits(q="RouterOS", kind="exploit", page=1, page_size=15, db=db)
        assert result["total"] == 2
        assert {item["edb_id"] for item in result["items"]} == {"99123", "99124"}

        detail = threat_hunt_exploit_detail("99123", db=db)
        assert detail["edb_id"] == "99123"
        assert detail["source_record"]["codes"] == "CVE-2026-12345"
        assert detail["download_url"].endswith("/99123")
        assert detail["source_url"].endswith("/99123")
    finally:
        db.close()
        Base.metadata.drop_all(engine)
        engine.dispose()
