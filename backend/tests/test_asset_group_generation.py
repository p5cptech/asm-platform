from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
import pytest

from app.database import Base
from app.models import Asset, AssetGroup, AssetGroupMembership, ScanJob, ScopeEntry
from app.services.scanner import _ensure_scan_group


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


def test_first_authorized_full_scan_generates_asset_group(db_session):
    job = ScanJob(
        job_type="full_scan",
        target="Example.COM",
        parameters={
            "authorization_confirmed": True,
            "authorization_reference": "CR-ASM-001",
        },
        status="running",
    )
    db_session.add(job)
    db_session.commit()
    db_session.refresh(job)

    group = _ensure_scan_group(db_session, job)

    assert group.name == "example.com"
    assert job.group_id == group.id
    assert db_session.scalar(select(func.count(AssetGroup.id))) == 1
    assert db_session.scalar(select(func.count(ScopeEntry.id))) == 1
    assert db_session.scalar(select(func.count(Asset.id))) == 1
    membership = db_session.scalar(select(AssetGroupMembership))
    assert membership is not None
    assert membership.membership_type == "root"


def test_second_scan_reuses_existing_root_domain_group(db_session):
    first = ScanJob(
        job_type="full_scan",
        target="example.com",
        parameters={"authorization_confirmed": True},
        status="running",
    )
    db_session.add(first)
    db_session.commit()
    group = _ensure_scan_group(db_session, first)

    second = ScanJob(
        job_type="full_scan",
        target="EXAMPLE.com.",
        parameters={"authorization_confirmed": True},
        status="running",
    )
    db_session.add(second)
    db_session.commit()

    reused = _ensure_scan_group(db_session, second)

    assert reused.id == group.id
    assert second.group_id == group.id
    assert db_session.scalar(select(func.count(AssetGroup.id))) == 1


def test_full_scan_without_authorization_does_not_generate_group(db_session):
    job = ScanJob(job_type="full_scan", target="example.com", parameters={}, status="running")
    db_session.add(job)
    db_session.commit()

    with pytest.raises(ValueError, match="not confirmed as authorized"):
        _ensure_scan_group(db_session, job)

    assert db_session.scalar(select(func.count(AssetGroup.id))) == 0
