import gzip
import hashlib

from sqlalchemy import create_engine, select, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from unittest.mock import patch

from app.database import Base
from app.models import Asset, AssetGroup, AssetGroupMembership, AssetSnapshot, Finding, ScanArtifact, ScanJob, ScopeEntry
from app.services.scanner import _store_artifact, run_scan_job


def test_raw_scan_artifact_is_stored_in_database_and_bound_to_job():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    @event.listens_for(engine, "connect")
    def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    db = Session()
    try:
        group = AssetGroup(name="example.com")
        db.add(group)
        db.flush()
        job = ScanJob(job_type="full_scan", group_id=group.id, target="example.com", status="running")
        db.add(job)
        db.commit()

        content = '{"url":"https://www.example.com/","status_code":200}\n'
        metadata = _store_artifact(db, job.id, "katana", "example.com", content)
        row = db.scalar(select(ScanArtifact).where(ScanArtifact.id == metadata["id"]))

        assert row is not None
        assert row.job_id == job.id
        assert gzip.decompress(row.content_gzip).decode() == content
        assert row.sha256 == hashlib.sha256(content.encode()).hexdigest()
        assert row.original_size == len(content.encode())
        assert row.compressed_size < row.original_size + 64

        # Deleting only the job through SQLAlchemy/database FK cascades its raw artefacts.
        db.delete(job)
        db.commit()
        assert db.scalar(select(ScanArtifact).where(ScanArtifact.id == metadata["id"])) is None
    finally:
        db.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_snapshot_completes_job_with_open_findings():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    try:
        with Session() as db:
            group = AssetGroup(name="example.com")
            asset = Asset(value="example.com", normalized_value="example.com")
            db.add_all([
                AssetGroupMembership(group=group, asset=asset),
                ScopeEntry(group=group, value="example.com", status="authorized"),
                Finding(asset=asset, title="Multiple CVEs", severity="high", fingerprint="modern",
                        evidence={"cve_ids": ["cve-2025-0002", "CVE-2025-0001", "CVE-2025-0002"]}),
                Finding(asset=asset, title="Legacy CVE", severity="medium", fingerprint="legacy",
                        evidence={"classification": {"cve-id": "CVE-2024-0001"}}),
                Finding(asset=asset, title="Header missing", severity="low", fingerprint="header"),
                Finding(asset=asset, title="Closed finding", status="resolved", fingerprint="closed"),
            ])
            db.flush()
            job = ScanJob(job_type="incident_check", group_id=group.id, target="example.com", status="queued")
            db.add(job)
            db.commit()
            job_id = job.id

        with patch("app.database.SessionLocal", Session):
            run_scan_job(job_id)

        with Session() as db:
            assert db.get(ScanJob, job_id).status == "completed"
            snapshot = db.scalar(select(AssetSnapshot).where(AssetSnapshot.scan_job_id == job_id))
            assert snapshot.inventory["example.com"]["vulnerabilities"] == [
                "high:Multiple CVEs:CVE-2025-0001",
                "high:Multiple CVEs:CVE-2025-0002",
                "low:Header missing:",
                "medium:Legacy CVE:CVE-2024-0001",
            ]
    finally:
        engine.dispose()
