import pytest
pytest.importorskip("croniter")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import main as main_module
from app.database import Base, get_db
from app.models import AccountRequest, ApiSession, ApiUser


@pytest.fixture()
def client(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    def override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    main_module.app.dependency_overrides[get_db] = override
    # Admin calls run as the local operator (RBAC off); public routes bypass the guard either way.
    monkeypatch.setattr(main_module.settings, "rbac_enabled", False)
    main_module._ACCOUNT_REQUEST_RATE.clear()
    yield TestClient(main_module.app), Session
    main_module.app.dependency_overrides.clear()


def test_registration_needs_admin_approval_before_login(client):
    http, Session = client
    r = http.post("/api/v1/auth/register-requests", json={"username": "new.analyst", "password": "a-very-long-pass-123", "full_name": "New Analyst", "reason": "SOC onboarding", "requested_role": "analyst"})
    assert r.status_code == 202
    assert http.post("/api/v1/auth/login", json={"username": "new.analyst", "password": "a-very-long-pass-123"}).status_code == 401
    pending = http.get("/api/v1/auth/users/requests").json()
    assert pending["pending"] == 1 and pending["items"][0]["requested_role"] == "analyst"
    assert "password_hash" not in pending["items"][0]
    req_id = pending["items"][0]["id"]
    ok = http.post(f"/api/v1/auth/users/requests/{req_id}/approve", json={"role": "viewer"})
    assert ok.status_code == 200 and ok.json()["role"] == "viewer"
    login = http.post("/api/v1/auth/login", json={"username": "new.analyst", "password": "a-very-long-pass-123"})
    assert login.status_code == 200 and login.json()["user"]["role"] == "viewer"
    assert http.post(f"/api/v1/auth/users/requests/{req_id}/approve", json={}).status_code == 409
    with Session() as db:
        assert db.get(AccountRequest, req_id).password_hash == "consumed"


def test_registration_rejects_taken_username_and_admin_role(client):
    http, Session = client
    with Session() as db:
        db.add(ApiUser(username="taken", password_hash=main_module._hash_password("x" * 12), role="viewer")); db.commit()
    assert http.post("/api/v1/auth/register-requests", json={"username": "taken", "password": "a-very-long-pass-123", "full_name": "X Y", "reason": "please"}).status_code == 409
    assert http.post("/api/v1/auth/register-requests", json={"username": "eve", "password": "a-very-long-pass-123", "full_name": "Eve", "reason": "please", "requested_role": "admin"}).status_code == 422


def test_password_reset_applies_only_after_approval_and_revokes_sessions(client):
    http, Session = client
    with Session() as db:
        db.add(ApiUser(username="ops", password_hash=main_module._hash_password("old-password-123"), role="network_operator")); db.commit()
    assert http.post("/api/v1/auth/login", json={"username": "ops", "password": "old-password-123"}).status_code == 200
    # Unknown user gets the identical response and creates nothing.
    a = http.post("/api/v1/auth/reset-requests", json={"username": "ghost", "new_password": "new-password-456"})
    b = http.post("/api/v1/auth/reset-requests", json={"username": "ops", "new_password": "new-password-456"})
    assert a.status_code == b.status_code == 202 and a.json() == b.json()
    assert http.post("/api/v1/auth/login", json={"username": "ops", "password": "old-password-123"}).status_code == 200
    items = http.get("/api/v1/auth/users/requests").json()["items"]
    assert len(items) == 1 and items[0]["request_type"] == "password_reset"
    assert http.post(f"/api/v1/auth/users/requests/{items[0]['id']}/approve", json={}).status_code == 200
    assert http.post("/api/v1/auth/login", json={"username": "ops", "password": "old-password-123"}).status_code == 401
    assert http.post("/api/v1/auth/login", json={"username": "ops", "password": "new-password-456"}).status_code == 200
    with Session() as db:
        user = db.scalar(select(ApiUser).where(ApiUser.username == "ops"))
        assert db.scalar(select(ApiSession).where(ApiSession.user_id == user.id)) is not None  # only the fresh login


def test_reject_and_rate_limit(client):
    http, _ = client
    http.post("/api/v1/auth/register-requests", json={"username": "bob", "password": "a-very-long-pass-123", "full_name": "Bob", "reason": "access"})
    rid = http.get("/api/v1/auth/users/requests").json()["items"][0]["id"]
    assert http.post(f"/api/v1/auth/users/requests/{rid}/reject", json={"note": "unknown person"}).json()["status"] == "rejected"
    assert http.post("/api/v1/auth/login", json={"username": "bob", "password": "a-very-long-pass-123"}).status_code == 401
    codes = [http.post("/api/v1/auth/reset-requests", json={"username": "x", "new_password": "new-password-456"}).status_code for _ in range(6)]
    assert codes[-1] == 429
