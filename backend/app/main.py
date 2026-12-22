from datetime import datetime, timezone, timedelta
import gzip
import re
import json
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from croniter import croniter
import hmac
import hashlib
import secrets
import ipaddress
import os
from urllib.parse import urlsplit
from pathlib import Path
import httpx
from fastapi import FastAPI, Depends, HTTPException, Request, Header, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, Response, FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, func, desc, inspect, String, text, case
from sqlalchemy.orm import Session
from .config import settings
from .database import Base, engine, get_db, SessionLocal
from .models import (
    AssetGroup, ScopeEntry, Asset, AssetGroupMembership, Service, Technology, Finding,
    Vulnerability, ExploitRecord, AssetIntelMatch, IntelSource, IntelSyncJob, ScanJob, ScanLog, DiscoveredURL,
    Incident, ActivityLog, ScanSchedule, ThreatIntelRecord, ScanArtifact, HttpSecurityHeader,
    NetworkScope, NetworkScopeRequest, NetworkAssessment, NetworkSnapshot, NetworkDevice, NetworkService, CredentialAssessment, TrafficCapture, ApiUser, ApiSession, AssetSnapshot, AccountRequest, SnmpAudit, NetworkDeviceSnmp, NetworkDeviceCve, CveReplayRun, NotificationChannel, NotificationLog, TlsCertificate, DnsRecord, TicketIntegration, WorkItem, VaptReport,
)
from .services.scope import normalize_domain, hostname_in_root, get_authorized_roots
from .services.intelligence import ensure_sources
from .services.scanner import TOOL_CATALOG, is_nested_below_file_path
from .services.technology import TECHNOLOGY_CATEGORIES, technology_category as _technology_category, is_displayable_technology as _is_displayable_technology
from .services.tech_dedupe import dedupe_technologies as _dedupe_technologies, technology_key as _technology_key, canonical_technology_name as _canonical_technology_name
from .services.vulnerability_views import list_detected_vulnerabilities, list_threat_intelligence_cves
from .services.tech_cve import lookup_technology_cves, parse_product_version_query
from .services.url_download import download_group_urls
from .services.inventory_cve import correlate_inventory
from .tasks import execute_scan_job, sync_source, sync_all_sources, run_correlation, execute_network_assessment, execute_credential_assessment, execute_traffic_capture, execute_snmp_audit

app = FastAPI(title="ADR ASM", version="1.0.32", description="ADR Attack Surface Management API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def token_guard(request: Request, call_next):
    # Browser CORS preflight and health/login/bootstrap status routes are public.
    if request.method == "OPTIONS" or request.url.path == "/health" or request.url.path in {
        "/api/v1/auth/login", "/api/v1/auth/status", "/api/v1/auth/register-requests", "/api/v1/auth/reset-requests"
    }:
        return await call_next(request)
    if request.url.path.startswith("/api/"):
        provided = request.headers.get("x-asm-token", "")
        principal = None
        if settings.api_token and provided and hmac.compare_digest(provided, settings.api_token):
            principal = {"id": 0, "username": "api-token", "role": "admin", "session_id": None}
        elif provided:
            session_db = SessionLocal()
            try:
                token_hash = hashlib.sha256(provided.encode()).hexdigest()
                session = session_db.scalar(select(ApiSession).where(ApiSession.token_hash == token_hash))
                expires_at = session.expires_at if session else None
                # SQLite may return timezone-aware DateTime columns as naive values.
                # Treat stored naive session expiries as UTC to keep test/dev and PostgreSQL behavior aligned.
                if expires_at is not None and expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
                if session and expires_at > datetime.now(timezone.utc):
                    user = session_db.get(ApiUser, session.user_id)
                    if user and user.active:
                        principal = {"id": user.id, "username": user.username, "role": user.role, "session_id": session.id, "token_hash": token_hash}
            finally:
                session_db.close()
        if settings.rbac_enabled and principal is None:
            from fastapi.responses import JSONResponse
            return JSONResponse(status_code=401, content={"detail": "Authentication required. Login with an ADR user account or API token."})
        principal = principal or {"id": 0, "username": "local-operator", "role": "admin", "session_id": None}
        request.state.principal = principal
        role = principal.get("role", "viewer")
        path = request.url.path
        method = request.method.upper()
        if path.startswith("/api/v1/auth/users") and role != "admin":
            from fastapi.responses import JSONResponse
            return JSONResponse(status_code=403, content={"detail": "Only administrators can list or manage user accounts and roles."})
        if path == "/api/v1/network/scopes" and method == "POST" and role != "admin":
            from fastapi.responses import JSONResponse
            return JSONResponse(status_code=403, content={"detail": "Only an Administrator can approve and register an authorized network scope."})
        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            if path.startswith("/api/v1/network/credential-assessments") and method == "POST" and role not in {"admin", "network_operator"}:
                from fastapi.responses import JSONResponse
                return JSONResponse(status_code=403, content={"detail": "Credential assessment requires the Network Operator or Admin role."})
            if path.startswith("/api/v1/network/assessments") and method == "POST" and role not in {"admin", "network_operator"}:
                from fastapi.responses import JSONResponse
                return JSONResponse(status_code=403, content={"detail": "Network assessment requires the Network Operator or Admin role."})
            scope_request_action = path == "/api/v1/network/scope-requests" and method == "POST"
            group_criticality_action = method == "PATCH" and bool(re.fullmatch(r"/api/v1/asset-groups/\d+", path))
            if role == "viewer" and path not in {"/api/v1/auth/logout"} and not scope_request_action:
                from fastapi.responses import JSONResponse
                return JSONResponse(status_code=403, content={"detail": "Viewer role is read-only."})
            if role == "analyst" and method in {"POST", "PUT", "PATCH", "DELETE"}:
                allowed = path.startswith(("/api/v1/scans", "/api/v1/intel/", "/api/v1/findings/", "/api/v1/incidents", "/api/v1/threat-hunt/matches/")) or path == "/api/v1/auth/logout" or scope_request_action or group_criticality_action or (path.startswith("/api/v1/asset-groups/") and path.endswith("/scan-targets"))
                if not allowed:
                    from fastapi.responses import JSONResponse
                    return JSONResponse(status_code=403, content={"detail": "Analyst role does not have permission for this operation."})
            if role == "network_operator" and method in {"POST", "PUT", "PATCH", "DELETE"}:
                allowed = path.startswith(("/api/v1/network/", "/api/v1/scans")) or path == "/api/v1/auth/logout"
                if not allowed:
                    from fastapi.responses import JSONResponse
                    return JSONResponse(status_code=403, content={"detail": "Network Operator role is limited to network and scan operations."})
    return await call_next(request)


@app.on_event("startup")
def startup():
    Base.metadata.create_all(bind=engine)
    # Existing v1.0.2 PostgreSQL databases created intel_sources.status as
    # VARCHAR(24), which truncates the valid OSV state "awaiting_package_inventory".
    # Widen this column in-place; no data or volume is replaced.
    # Additive, non-destructive migrations for databases created by v1.0.0-v1.0.5.
    columns = {column["name"] for column in inspect(engine).get_columns("vulnerabilities")}
    exploit_columns = {column["name"] for column in inspect(engine).get_columns("exploit_records")}
    group_columns = {column["name"] for column in inspect(engine).get_columns("asset_groups")}
    network_scope_columns = {column["name"] for column in inspect(engine).get_columns("network_scopes")}
    network_assessment_columns = {column["name"] for column in inspect(engine).get_columns("network_assessments")}
    network_scope_indexes = inspect(engine).get_indexes("network_scopes")
    finding_columns = {column["name"] for column in inspect(engine).get_columns("findings")}
    with engine.begin() as connection:
        if "risk_reason" not in finding_columns:
            connection.exec_driver_sql("ALTER TABLE findings ADD COLUMN risk_reason TEXT NOT NULL DEFAULT ''")
            connection.exec_driver_sql("ALTER TABLE findings ADD COLUMN risk_accepted_by VARCHAR(80) NOT NULL DEFAULT ''")
            connection.exec_driver_sql("ALTER TABLE findings ADD COLUMN risk_accepted_at TIMESTAMPTZ NULL" if engine.dialect.name == "postgresql" else "ALTER TABLE findings ADD COLUMN risk_accepted_at DATETIME NULL")
            connection.exec_driver_sql("ALTER TABLE findings ADD COLUMN risk_valid_until TIMESTAMPTZ NULL" if engine.dialect.name == "postgresql" else "ALTER TABLE findings ADD COLUMN risk_valid_until DATETIME NULL")
        if "assignee" not in finding_columns:
            connection.exec_driver_sql("ALTER TABLE findings ADD COLUMN assignee VARCHAR(80) NOT NULL DEFAULT ''")
            connection.exec_driver_sql("ALTER TABLE findings ADD COLUMN ticket_url VARCHAR(500) NOT NULL DEFAULT ''")
            connection.exec_driver_sql("ALTER TABLE findings ADD COLUMN ticket_ref VARCHAR(80) NOT NULL DEFAULT ''")
            connection.exec_driver_sql("ALTER TABLE findings ADD COLUMN resolved_at TIMESTAMPTZ NULL" if engine.dialect.name == "postgresql" else "ALTER TABLE findings ADD COLUMN resolved_at DATETIME NULL")
        if "work_item_id" not in finding_columns:
            connection.exec_driver_sql("ALTER TABLE findings ADD COLUMN work_item_id INTEGER NULL")
        work_item_columns = {column["name"] for column in inspect(engine).get_columns("work_items")} if inspect(engine).has_table("work_items") else set()
        if work_item_columns and "due_date" not in work_item_columns:
            connection.exec_driver_sql("ALTER TABLE work_items ADD COLUMN due_date TIMESTAMPTZ NULL" if engine.dialect.name == "postgresql" else "ALTER TABLE work_items ADD COLUMN due_date DATETIME NULL")
        vapt_columns = {column["name"] for column in inspect(engine).get_columns("vapt_reports")} if inspect(engine).has_table("vapt_reports") else set()
        if vapt_columns and "group_id" not in vapt_columns:
            connection.exec_driver_sql("ALTER TABLE vapt_reports ADD COLUMN group_id INTEGER NULL")
            connection.exec_driver_sql("ALTER TABLE vapt_reports ADD COLUMN group_name VARCHAR(200) NOT NULL DEFAULT ''")
        if "user_owner" not in group_columns:
            connection.exec_driver_sql("ALTER TABLE asset_groups ADD COLUMN user_owner VARCHAR(160) NOT NULL DEFAULT ''")
        # Older releases stored every scan requester as "operator". Keep that
        # shared legacy history with the administrator during the ownership cutover.
        legacy_owner = connection.execute(text("SELECT username FROM api_users WHERE role = 'admin' ORDER BY id LIMIT 1")).scalar() or "admin"
        connection.execute(text("UPDATE scan_jobs SET requested_by = :owner WHERE requested_by IN ('operator', 'scheduler', 'local-operator')"), {"owner": legacy_owner})
        connection.execute(text("UPDATE asset_groups SET user_owner = COALESCE(NULLIF((SELECT requested_by FROM scan_jobs WHERE scan_jobs.group_id = asset_groups.id ORDER BY scan_jobs.id LIMIT 1), ''), :owner) WHERE user_owner = ''"), {"owner": legacy_owner})
        if "user_owner" not in network_scope_columns:
            connection.exec_driver_sql("ALTER TABLE network_scopes ADD COLUMN user_owner VARCHAR(160) NOT NULL DEFAULT ''")
        if "visibility" not in network_scope_columns:
            connection.exec_driver_sql("ALTER TABLE network_scopes ADD COLUMN visibility VARCHAR(16) NOT NULL DEFAULT 'private'")
        for index in network_scope_indexes:
            if index.get("unique") and index.get("column_names") == ["cidr"]:
                connection.exec_driver_sql(f'DROP INDEX IF EXISTS "{index["name"]}"')
        connection.execute(text("UPDATE network_scopes SET user_owner = COALESCE(NULLIF(approved_by, ''), :owner) WHERE user_owner = ''"), {"owner": legacy_owner})
        connection.execute(text("UPDATE network_scopes SET user_owner = :owner WHERE user_owner IN ('operator', 'local-operator', 'scheduler')"), {"owner": legacy_owner})
        connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_network_scopes_cidr ON network_scopes (cidr)")
        connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_network_scopes_user_owner ON network_scopes (user_owner)")
        connection.exec_driver_sql("CREATE UNIQUE INDEX IF NOT EXISTS uq_network_scope_owner_cidr ON network_scopes (user_owner, cidr)")
        for table, actor_column in (("network_assessments", "requested_by"), ("snmp_audits", "requested_by"), ("traffic_captures", "requested_by"), ("credential_assessments", "requested_by")):
            connection.execute(text(f"UPDATE {table} SET {actor_column} = COALESCE((SELECT user_owner FROM network_scopes WHERE network_scopes.id = {table}.scope_id), :owner) WHERE {actor_column} IN ('operator', 'scheduler', 'local-operator')"), {"owner": legacy_owner})
        if "cvss_vector" not in columns:
            connection.exec_driver_sql("ALTER TABLE vulnerabilities ADD COLUMN cvss_vector VARCHAR(160) NOT NULL DEFAULT ''")
        if "intel_details" not in columns:
            if engine.dialect.name == "postgresql":
                connection.exec_driver_sql("ALTER TABLE vulnerabilities ADD COLUMN intel_details JSONB NOT NULL DEFAULT '{}'::jsonb")
            else:
                connection.exec_driver_sql("ALTER TABLE vulnerabilities ADD COLUMN intel_details JSON NOT NULL DEFAULT '{}'")
        if "source_record" not in exploit_columns:
            if engine.dialect.name == "postgresql":
                connection.exec_driver_sql("ALTER TABLE exploit_records ADD COLUMN source_record JSONB NOT NULL DEFAULT '{}'::jsonb")
            else:
                connection.exec_driver_sql("ALTER TABLE exploit_records ADD COLUMN source_record JSON NOT NULL DEFAULT '{}'")
        if "celery_task_id" not in network_assessment_columns:
            if engine.dialect.name == "postgresql":
                connection.exec_driver_sql("ALTER TABLE network_assessments ADD COLUMN celery_task_id VARCHAR(128) NOT NULL DEFAULT ''")
            else:
                connection.exec_driver_sql("ALTER TABLE network_assessments ADD COLUMN celery_task_id VARCHAR(128) NOT NULL DEFAULT ''")
        if "targets" not in network_scope_columns:
            if engine.dialect.name == "postgresql":
                connection.exec_driver_sql("ALTER TABLE network_scopes ADD COLUMN targets JSONB NOT NULL DEFAULT '[]'::jsonb")
            else:
                connection.exec_driver_sql("ALTER TABLE network_scopes ADD COLUMN targets JSON NOT NULL DEFAULT '[]'")
        if "description" not in network_scope_columns:
            connection.exec_driver_sql("ALTER TABLE network_scopes ADD COLUMN description TEXT NOT NULL DEFAULT ''")
        if engine.dialect.name == "postgresql":
            connection.exec_driver_sql("ALTER TABLE network_scopes ALTER COLUMN cidr DROP NOT NULL")
            connection.exec_driver_sql("ALTER TABLE network_assessments ALTER COLUMN target TYPE TEXT")
        if engine.dialect.name == "postgresql":
            connection.exec_driver_sql("ALTER TABLE intel_sources ALTER COLUMN status TYPE VARCHAR(64)")
            # CVSS v4 vectors and source-specific vector metadata can exceed the old 160-char column.
            connection.exec_driver_sql("ALTER TABLE vulnerabilities ALTER COLUMN cvss_vector TYPE VARCHAR(1024)")
        # Older importer versions converted missing Exploit-DB dates to the Unix epoch.
        # A blank value is honest and is rendered as an em dash by the UI.
        connection.exec_driver_sql("UPDATE exploit_records SET date_published = '' WHERE date_published = '1970-01-01'")
    db = SessionLocal()
    try:
        ensure_sources(db)
        # Remove legacy pseudo-technologies: HTTP security headers now live in their own observation table.
        db.query(Technology).filter(
            (Technology.vendor == "HTTP Security Header") |
            (Technology.product.in_([
                "Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
                "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
                "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy", "Cross-Origin-Embedder-Policy",
            ]))
        ).delete(synchronize_session=False)
        # Optional first administrator bootstrap; no insecure default password is shipped.
        if settings.initial_admin_username and settings.initial_admin_password:
            if not db.scalar(select(ApiUser).where(ApiUser.username == settings.initial_admin_username)):
                db.add(ApiUser(username=settings.initial_admin_username, password_hash=_hash_password(settings.initial_admin_password), role="admin", active=True))
        db.commit()
    finally:
        db.close()


ROLE_NAMES = {"admin", "analyst", "network_operator", "viewer"}


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
    return "pbkdf2_sha256$310000$" + salt.hex() + "$" + digest.hex()


def _verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, rounds, salt_hex, digest_hex = stored.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(rounds))
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def _principal(request: Request) -> dict:
    return getattr(request.state, "principal", {"id": 0, "username": "anonymous", "role": "viewer", "session_id": None})


def _user_group(db: Session, group_id: int, request: Request) -> AssetGroup:
    """Return a group only when it belongs to the authenticated user."""
    username = _principal(request).get("username", "local-operator")
    group = db.scalar(select(AssetGroup).where(AssetGroup.id == group_id, AssetGroup.user_owner == username))
    if not group:
        raise HTTPException(404, "Asset group not found")
    return group


def _user_scan(db: Session, job_id: int, request: Request) -> ScanJob:
    username = _principal(request).get("username", "local-operator")
    job = db.scalar(select(ScanJob).where(ScanJob.id == job_id, ScanJob.requested_by == username))
    if not job:
        raise HTTPException(404, "Scan job not found")
    return job


def _user_network_scope(db: Session, scope_id: int, request: Request) -> NetworkScope:
    username = _principal(request).get("username", "local-operator")
    scope = db.scalar(select(NetworkScope).where(NetworkScope.id == scope_id, (NetworkScope.user_owner == username) | (NetworkScope.visibility == "public")))
    if not scope:
        raise HTTPException(404, "Network scope not found")
    return scope


def _user_network_device(db: Session, device_id: int, request: Request) -> NetworkDevice:
    device = db.get(NetworkDevice, device_id)
    if not device:
        raise HTTPException(404, "Network device not found")
    _user_network_scope(db, device.scope_id, request)
    return device


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=256)


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=80, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=256)
    role: Literal["admin", "analyst", "network_operator", "viewer"] = "viewer"


class UserUpdate(BaseModel):
    role: Literal["admin", "analyst", "network_operator", "viewer"] | None = None
    active: bool | None = None
    password: str | None = Field(default=None, min_length=12, max_length=256)


class NetworkScopeCreate(BaseModel):
    cidr: str = Field(default="", max_length=64)
    targets: list[dict] = Field(default_factory=list, max_length=65536)
    description: str = Field(default="", max_length=500)
    authorization_reference: str = Field(min_length=3, max_length=255)
    authorized: bool = False
    visibility: Literal["public", "private"] = "private"


class NetworkAssessmentCreate(BaseModel):
    scope_id: int
    target: str = ""
    authorized: bool = False
    snmp_public_check: bool = False


class SnmpAuditCreate(BaseModel):
    scope_id: int
    target: str = ""
    communities: str = Field(default="", max_length=4000)
    collect_details: bool = True
    authorized: bool = False


class TrafficCaptureCreate(BaseModel):
    scope_id: int
    target: str = ""
    duration_seconds: int = Field(default=1800, ge=60, le=1800)
    authorized: bool = False


class CredentialAssessmentCreate(BaseModel):
    scope_id: int
    target: str
    protocol: Literal["ssh", "telnet", "ftp", "http", "https"] = "ssh"
    port: int | None = None
    timeout_seconds: int = 10
    delay_seconds: int = 5
    max_attempts: int = 1
    usernames: str = Field(min_length=1, max_length=2000)
    passwords: str = Field(min_length=1, max_length=2000)
    authorized: bool = False
    authorization_reference: str = Field(min_length=3, max_length=255)


class TechnologyCreate(BaseModel):
    vendor: str = ""
    product: str = Field(min_length=1, max_length=160)
    version: str = ""
    confidence: Literal["confirmed", "probable", "potential"] = "confirmed"
    evidence_note: str = "Manually recorded by analyst"


class JobCreate(BaseModel):
    job_type: Literal["full_scan", "vulnerability_scan", "incident_check", "threat_hunt", "tool"]
    group_id: int | None = None
    target: str = ""
    tool_name: str = ""
    authorized: bool = False
    authorization_reference: str = ""
    parameters: dict = Field(default_factory=dict)


class DirectSubdomainScanCreate(BaseModel):
    targets: list[str] = Field(min_length=1, max_length=100)
    authorized: bool = False
    authorization_reference: str = ""


class FindingUpdate(BaseModel):
    status: Literal["new", "needs_validation", "confirmed", "in_progress", "accepted_risk", "false_positive", "resolved", "reopened"]
    risk_reason: str | None = Field(default=None, max_length=2000)
    risk_valid_until: str | None = None  # ISO date (YYYY-MM-DD) or datetime; required-by-UI when accepting risk


class ScheduleCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    group_id: int
    job_type: Literal["full_scan", "vulnerability_scan"] = "full_scan"
    cron_expression: str = "0 2 * * 1"
    timezone_name: str = "Asia/Jakarta"
    enabled: bool = True


class ScheduleUpdate(BaseModel):
    enabled: bool | None = None
    name: str | None = Field(default=None, min_length=2, max_length=160)
    cron_expression: str | None = None
    timezone_name: str | None = None


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    severity: Literal["critical", "high", "medium", "low"] = "medium"
    description: str = ""
    source: str = "manual"
    owner: str = ""


class IncidentUpdate(BaseModel):
    status: Literal["new", "triage", "investigating", "contained", "eradication", "recovery", "closed", "reopened"]
    owner: str | None = None


class ThreatMatchBulkUpdate(BaseModel):
    match_ids: list[int] = Field(min_length=1, max_length=500)
    status: Literal["accepted_risk", "needs_validation", "confirmed"]
    note: str = Field(default="", max_length=1000)


def _dt(value):
    return value.isoformat() if value else None


def _group_dict(db: Session, group: AssetGroup):
    scopes = db.scalars(select(ScopeEntry).where(ScopeEntry.group_id == group.id)).all()
    members = db.scalars(select(AssetGroupMembership).where(AssetGroupMembership.group_id == group.id)).all()
    asset_ids = [m.asset_id for m in members]
    total_assets = len(set(asset_ids))
    live_count = db.scalar(select(func.count(Asset.id)).join(AssetGroupMembership).where(AssetGroupMembership.group_id == group.id, Asset.status == "http_live", Asset.http_status >= 200, Asset.http_status < 400)) or 0
    findings_count = db.scalar(select(func.count(Finding.id)).join(Asset, Finding.asset_id == Asset.id).join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id).where(AssetGroupMembership.group_id == group.id, Finding.status.notin_(["resolved", "false_positive", "accepted_risk"]))) or 0
    scan_count = db.scalar(select(func.count(ScanJob.id)).where(ScanJob.group_id == group.id)) or 0
    last_scan = db.scalar(select(ScanJob).where(ScanJob.group_id == group.id).order_by(desc(ScanJob.created_at)).limit(1))
    return {
        "id": group.id, "name": group.name, "owner": group.owner, "criticality": group.criticality,
        "description": group.description, "created_at": _dt(group.created_at),
        "root_domains": [{"id": s.id, "value": s.value, "status": s.status, "authorization_reference": s.authorization_reference, "valid_until": _dt(s.valid_until)} for s in scopes],
        "root_domain_count": len(scopes), "asset_count": total_assets, "live_count": live_count, "findings_count": findings_count,
        "scan_count": scan_count, "last_scanned_at": _dt(last_scan.finished_at or last_scan.started_at or last_scan.created_at) if last_scan else None,
        "scope_status": "authorized" if any(s.status == "authorized" for s in scopes) else "pending",
    }


def _asset_dict(db: Session, asset: Asset):
    groups = db.scalars(select(AssetGroup).join(AssetGroupMembership).where(AssetGroupMembership.asset_id == asset.id)).all()
    service_count = db.scalar(select(func.count(Service.id)).where(Service.asset_id == asset.id)) or 0
    techs = db.scalars(select(Technology).where(Technology.asset_id == asset.id)).all()
    return {
        "id": asset.id, "asset_type": asset.asset_type, "value": asset.value, "status": asset.status,
        "dns_status": asset.dns_status, "http_status": asset.http_status, "title": asset.title,
        "web_server": asset.web_server, "ip_address": asset.ip_address, "source": asset.source,
        "first_seen": _dt(asset.first_seen), "last_seen": _dt(asset.last_seen),
        "groups": [{"id": g.id, "name": g.name} for g in groups], "service_count": service_count,
        "technologies": _dedupe_technologies([{"id": t.id, "vendor": t.vendor, "product": t.product, "version": t.version, "category": _technology_category(t), "confidence": t.confidence, "source": (t.evidence or {}).get("source", "unknown"), "evidence": t.evidence or {}, "observed_at": _dt(t.observed_at)} for t in techs if _is_displayable_technology(t.vendor, t.product, t.version)], {s.service_name for s in db.scalars(select(Service).where(Service.asset_id == asset.id)).all()}),
        "vulnerability_count": db.scalar(select(func.count(Finding.id)).where(Finding.asset_id == asset.id, Finding.status.notin_(["resolved", "false_positive", "accepted_risk"]))) or 0,
        "services": [{"port": s.port, "protocol": s.protocol, "service_name": s.service_name, "product": s.product, "version": s.version} for s in db.scalars(select(Service).where(Service.asset_id == asset.id).order_by(Service.port)).all()],
        "http_security_headers": [{"header_name": h.header_name, "header_value": h.header_value, "present": h.present, "source": h.source, "observed_at": _dt(h.observed_at)} for h in db.scalars(select(HttpSecurityHeader).where(HttpSecurityHeader.asset_id == asset.id).order_by(HttpSecurityHeader.header_name)).all()],
        "missing_http_security_headers": [h.header_name for h in db.scalars(select(HttpSecurityHeader).where(HttpSecurityHeader.asset_id == asset.id, HttpSecurityHeader.present.is_(False)).order_by(HttpSecurityHeader.header_name)).all()],
    }


SLA_DAYS = {"critical": 7, "high": 14, "medium": 30, "low": 60, "informational": 0}
_CLOSED_STATUSES = {"resolved", "false_positive", "accepted_risk"}


def _finding_sla(finding: Finding) -> dict:
    now = datetime.now(timezone.utc)
    first = _aware_dt(finding.first_seen) or now
    age_days = (now - first).days
    sla_days = SLA_DAYS.get(finding.severity, 0)
    out = {"age_days": age_days, "sla_days": sla_days, "due_at": None, "days_remaining": None, "overdue": False}
    if sla_days and finding.status not in _CLOSED_STATUSES:
        due = first + timedelta(days=sla_days)
        out["due_at"] = _dt(due)
        out["days_remaining"] = (due - now).days
        out["overdue"] = due < now
    return out


def _finding_dict(db: Session, finding: Finding):
    asset = db.get(Asset, finding.asset_id) if finding.asset_id else None
    evidence = finding.evidence or {}
    # Network findings (SNMP, vendor audit) carry the host IP in their evidence; web findings use the asset.
    ev_ip = evidence.get("ip_address") or evidence.get("ip") or ""
    ev_host = evidence.get("hostname") or ""
    host = asset.value if asset else (ev_host or ev_ip or "—")
    ip_address = (asset.ip_address if asset and asset.ip_address else "") or ev_ip
    # A single human-readable "affected target": web host (with IP) or network device IP.
    if asset:
        affected = asset.value + (f" ({asset.ip_address})" if asset.ip_address and asset.ip_address != asset.value else "")
    elif ev_host and ev_ip:
        affected = f"{ev_host} ({ev_ip})"
    else:
        affected = ev_host or ev_ip or "—"
    return {
        "id": finding.id, "title": finding.title, "category": finding.category, "severity": finding.severity,
        "source": finding.source, "status": finding.status, "confidence": finding.confidence,
        "description": finding.description, "evidence": finding.evidence,
        "asset": asset.value if asset else "—", "asset_id": asset.id if asset else None,
        "host": host, "ip_address": ip_address, "affected": affected,
        "http_status": asset.http_status if asset else None, "asset_type": asset.asset_type if asset else ("network_device" if ev_ip else ""),
        "risk_reason": finding.risk_reason, "risk_accepted_by": finding.risk_accepted_by,
        "risk_accepted_at": _dt(finding.risk_accepted_at), "risk_valid_until": _dt(finding.risk_valid_until),
        "risk_expired": bool(finding.risk_valid_until and finding.risk_valid_until < datetime.now(timezone.utc)) if finding.status == "accepted_risk" else False,
        "assignee": finding.assignee, "ticket_url": finding.ticket_url, "ticket_ref": finding.ticket_ref,
        "work_item_id": finding.work_item_id,
        "work_item_key": f"ASM-{finding.work_item_id}" if finding.work_item_id else "",
        **_finding_sla(finding),
        "first_seen": _dt(finding.first_seen), "last_seen": _dt(finding.last_seen),
    }


@app.get("/api/v1/auth/status")
def auth_status(db: Session = Depends(get_db)):
    count = db.scalar(select(func.count(ApiUser.id))) or 0
    return {"rbac_enabled": settings.rbac_enabled, "user_count": count, "bootstrap_required": count == 0, "api_token_configured": bool(settings.api_token)}


@app.post("/api/v1/auth/login")
def auth_login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.scalar(select(ApiUser).where(ApiUser.username == payload.username))
    if not user or not user.active or not _verify_password(payload.password, user.password_hash):
        raise HTTPException(401, "Invalid username or password")
    raw_token = secrets.token_urlsafe(48)
    session = ApiSession(user_id=user.id, token_hash=hashlib.sha256(raw_token.encode()).hexdigest(), expires_at=datetime.now(timezone.utc) + timedelta(hours=max(1, settings.auth_session_hours)))
    db.add(session)
    db.add(ActivityLog(actor=user.username, action="user_login", resource_type="user", resource_id=str(user.id), details={"role": user.role}))
    db.commit()
    return {"access_token": raw_token, "token_type": "bearer", "expires_in": max(1, settings.auth_session_hours) * 3600, "user": {"id": user.id, "username": user.username, "role": user.role}}


@app.get("/api/v1/auth/me")
def auth_me(request: Request):
    principal = _principal(request)
    return {"id": principal.get("id"), "username": principal.get("username"), "role": principal.get("role"), "is_api_token": principal.get("username") == "api-token"}


@app.post("/api/v1/auth/logout")
def auth_logout(request: Request, db: Session = Depends(get_db)):
    principal = _principal(request)
    if principal.get("session_id"):
        session = db.get(ApiSession, principal["session_id"])
        if session:
            db.delete(session)
            db.commit()
    return {"status": "logged_out"}


@app.post("/api/v1/auth/bootstrap", status_code=201)
def auth_bootstrap(payload: UserCreate, request: Request, db: Session = Depends(get_db)):
    if db.scalar(select(func.count(ApiUser.id))) != 0:
        raise HTTPException(409, "Bootstrap is available only before the first user is created")
    if _principal(request).get("role") != "admin":
        raise HTTPException(403, "Use the configured ASM API token to bootstrap the first administrator")
    user = ApiUser(username=payload.username, password_hash=_hash_password(payload.password), role="admin", active=True)
    db.add(user)
    db.add(ActivityLog(actor="api-token", action="rbac_bootstrap", resource_type="user", resource_id=payload.username, details={"role": "admin"}))
    db.commit(); db.refresh(user)
    return {"id": user.id, "username": user.username, "role": user.role, "active": user.active}


@app.get("/api/v1/auth/users")
def auth_list_users(db: Session = Depends(get_db)):
    rows = db.scalars(select(ApiUser).order_by(ApiUser.username)).all()
    return [{"id": u.id, "username": u.username, "role": u.role, "active": u.active, "created_at": _dt(u.created_at)} for u in rows]


@app.post("/api/v1/auth/users", status_code=201)
def auth_create_user(payload: UserCreate, request: Request, db: Session = Depends(get_db)):
    if db.scalar(select(ApiUser).where(ApiUser.username == payload.username)):
        raise HTTPException(409, "Username already exists")
    user = ApiUser(username=payload.username, password_hash=_hash_password(payload.password), role=payload.role, active=True)
    db.add(user); db.flush()
    db.add(ActivityLog(actor=_principal(request).get("username", "admin"), action="user_created", resource_type="user", resource_id=str(user.id), details={"username": user.username, "role": user.role}))
    db.commit(); db.refresh(user)
    return {"id": user.id, "username": user.username, "role": user.role, "active": user.active}


@app.patch("/api/v1/auth/users/{user_id}")
def auth_update_user(user_id: int, payload: UserUpdate, request: Request, db: Session = Depends(get_db)):
    user = db.get(ApiUser, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    if payload.role is not None: user.role = payload.role
    if payload.active is not None: user.active = payload.active
    if payload.password: user.password_hash = _hash_password(payload.password)
    if not user.active:
        db.query(ApiSession).filter(ApiSession.user_id == user.id).delete(synchronize_session=False)
    db.add(ActivityLog(actor=_principal(request).get("username", "admin"), action="user_updated", resource_type="user", resource_id=str(user.id), details={"role": user.role, "active": user.active}))
    db.commit()
    return {"id": user.id, "username": user.username, "role": user.role, "active": user.active}


@app.delete("/api/v1/auth/users/{user_id}", status_code=204)
def auth_delete_user(user_id: int, request: Request, db: Session = Depends(get_db)):
    user = db.get(ApiUser, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    if user.id == _principal(request).get("id"):
        raise HTTPException(409, "You cannot delete your own active account")
    db.add(ActivityLog(actor=_principal(request).get("username", "admin"), action="user_deleted", resource_type="user", resource_id=str(user.id), details={"username": user.username}))
    db.delete(user); db.commit()
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# Self-service registration and password reset — both require admin approval.
# ---------------------------------------------------------------------------
ACCOUNT_REQUEST_TTL_DAYS = 7
ACCOUNT_REQUEST_MAX_PENDING = 200
_ACCOUNT_REQUEST_RATE: dict[str, list[float]] = {}
_ACCOUNT_REQUEST_RATE_LIMIT = (5, 900)  # 5 submissions per IP per 15 minutes


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else ""
    real = request.headers.get("x-real-ip", "").strip()
    # Only trust X-Real-IP when it was set by our own reverse proxy (private/loopback peer).
    try:
        if real and ipaddress.ip_address(peer).is_private:
            return real[:64]
    except ValueError:
        pass
    return peer[:64]


def _account_request_rate_check(ip: str) -> None:
    import time
    limit, window = _ACCOUNT_REQUEST_RATE_LIMIT
    now = time.monotonic()
    hits = [t for t in _ACCOUNT_REQUEST_RATE.get(ip, []) if now - t < window]
    if len(hits) >= limit:
        raise HTTPException(429, "Too many requests from this address. Try again in a few minutes.")
    hits.append(now)
    _ACCOUNT_REQUEST_RATE[ip] = hits


def _account_request_dict(r: AccountRequest) -> dict:
    created = r.created_at if r.created_at and r.created_at.tzinfo else (r.created_at.replace(tzinfo=timezone.utc) if r.created_at else None)
    expired = r.status == "pending" and created is not None and created < datetime.now(timezone.utc) - timedelta(days=ACCOUNT_REQUEST_TTL_DAYS)
    user_exists = None
    return {"id": r.id, "request_type": r.request_type, "username": r.username, "full_name": r.full_name, "email": r.email,
            "reason": r.reason, "requested_role": r.requested_role, "status": "expired" if expired else r.status,
            "client_ip": r.client_ip, "reviewed_by": r.reviewed_by, "review_note": r.review_note,
            "reviewed_at": _dt(r.reviewed_at), "created_at": _dt(r.created_at), "user_exists": user_exists}


class RegisterRequestIn(BaseModel):
    username: str = Field(min_length=3, max_length=80, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=256)
    full_name: str = Field(min_length=2, max_length=160)
    email: str = Field(default="", max_length=255)
    reason: str = Field(min_length=5, max_length=1000)
    requested_role: Literal["analyst", "network_operator", "viewer"] = "viewer"


class ResetRequestIn(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    new_password: str = Field(min_length=12, max_length=256)
    reason: str = Field(default="", max_length=1000)


class AccountRequestDecision(BaseModel):
    role: Literal["admin", "analyst", "network_operator", "viewer"] | None = None
    note: str = Field(default="", max_length=1000)


def _pending_guard(db: Session) -> None:
    if (db.scalar(select(func.count(AccountRequest.id)).where(AccountRequest.status == "pending")) or 0) >= ACCOUNT_REQUEST_MAX_PENDING:
        raise HTTPException(503, "The approval queue is full. Contact an administrator directly.")


def _supersede_pending(db: Session, username: str, request_type: str) -> None:
    for old in db.scalars(select(AccountRequest).where(AccountRequest.username == username, AccountRequest.request_type == request_type, AccountRequest.status == "pending")).all():
        old.status = "superseded"


@app.post("/api/v1/auth/register-requests", status_code=202)
def auth_register_request(payload: RegisterRequestIn, request: Request, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    _account_request_rate_check(ip)
    _pending_guard(db)
    if payload.email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", payload.email.strip()):
        raise HTTPException(422, "Enter a valid email address or leave it empty")
    if db.scalar(select(ApiUser).where(func.lower(ApiUser.username) == payload.username.lower())):
        raise HTTPException(409, "That username is already taken")
    _supersede_pending(db, payload.username, "register")
    row = AccountRequest(request_type="register", username=payload.username, password_hash=_hash_password(payload.password),
                         full_name=payload.full_name.strip(), email=payload.email.strip(), reason=payload.reason.strip(),
                         requested_role=payload.requested_role, client_ip=ip)
    db.add(row); db.flush()
    db.add(ActivityLog(actor=payload.username, action="registration_requested", resource_type="account_request", resource_id=str(row.id), details={"requested_role": payload.requested_role, "ip": ip}))
    db.commit()
    return {"status": "pending_approval", "request_id": row.id, "message": "Registration submitted. An administrator must approve it before you can sign in."}


@app.post("/api/v1/auth/reset-requests", status_code=202)
def auth_reset_request(payload: ResetRequestIn, request: Request, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    _account_request_rate_check(ip)
    _pending_guard(db)
    user = db.scalar(select(ApiUser).where(ApiUser.username == payload.username.strip()))
    # Same response whether or not the account exists, so the form cannot be used to enumerate usernames.
    if user:
        _supersede_pending(db, user.username, "password_reset")
        row = AccountRequest(request_type="password_reset", username=user.username, password_hash=_hash_password(payload.new_password),
                             reason=payload.reason.strip(), requested_role=user.role, client_ip=ip)
        db.add(row); db.flush()
        db.add(ActivityLog(actor=user.username, action="password_reset_requested", resource_type="account_request", resource_id=str(row.id), details={"ip": ip}))
        db.commit()
    return {"status": "pending_approval", "message": "If the account exists, the reset request was sent to an administrator. Your current password keeps working until it is approved."}


@app.get("/api/v1/auth/users/requests")
def auth_list_account_requests(status: str = Query("pending"), db: Session = Depends(get_db)):
    stmt = select(AccountRequest).order_by(desc(AccountRequest.created_at)).limit(500)
    if status != "all":
        stmt = stmt.where(AccountRequest.status == status)
    rows = db.scalars(stmt).all()
    existing = {u.username.lower(): u for u in db.scalars(select(ApiUser)).all()}
    out = []
    for r in rows:
        d = _account_request_dict(r)
        u = existing.get(r.username.lower())
        d["user_exists"] = bool(u)
        d["user_active"] = bool(u.active) if u else None
        d["current_role"] = u.role if u else None
        out.append(d)
    pending = db.scalar(select(func.count(AccountRequest.id)).where(AccountRequest.status == "pending")) or 0
    return {"items": out, "pending": pending}


def _load_pending_request(db: Session, request_id: int) -> AccountRequest:
    row = db.get(AccountRequest, request_id)
    if not row:
        raise HTTPException(404, "Request not found")
    if row.status != "pending":
        raise HTTPException(409, f"Request is already {row.status}")
    if _account_request_dict(row)["status"] == "expired":
        row.status = "expired"; db.commit()
        raise HTTPException(410, f"Request expired after {ACCOUNT_REQUEST_TTL_DAYS} days; ask the user to submit a new one")
    return row


@app.post("/api/v1/auth/users/requests/{request_id}/approve")
def auth_approve_account_request(request_id: int, payload: AccountRequestDecision, request: Request, db: Session = Depends(get_db)):
    row = _load_pending_request(db, request_id)
    actor = _principal(request).get("username", "admin")
    if row.request_type == "register":
        if db.scalar(select(ApiUser).where(func.lower(ApiUser.username) == row.username.lower())):
            raise HTTPException(409, "A user with this username now exists; reject this request instead")
        role = payload.role or row.requested_role or "viewer"
        user = ApiUser(username=row.username, password_hash=row.password_hash, role=role, active=True)
        db.add(user); db.flush()
        detail = {"username": user.username, "role": role}
        action = "registration_approved"
    else:
        user = db.scalar(select(ApiUser).where(ApiUser.username == row.username))
        if not user:
            raise HTTPException(409, "The account no longer exists; reject this request instead")
        user.password_hash = row.password_hash
        # Sign out every existing session of that account.
        db.query(ApiSession).filter(ApiSession.user_id == user.id).delete(synchronize_session=False)
        detail = {"username": user.username, "active": user.active}
        action = "password_reset_approved"
    row.status = "approved"; row.reviewed_by = actor; row.review_note = payload.note.strip(); row.reviewed_at = datetime.now(timezone.utc)
    row.password_hash = "consumed"
    db.add(ActivityLog(actor=actor, action=action, resource_type="account_request", resource_id=str(row.id), details=detail))
    db.commit()
    return {"status": "approved", "request": _account_request_dict(row), **detail}


@app.post("/api/v1/auth/users/requests/{request_id}/reject")
def auth_reject_account_request(request_id: int, payload: AccountRequestDecision, request: Request, db: Session = Depends(get_db)):
    row = _load_pending_request(db, request_id)
    actor = _principal(request).get("username", "admin")
    row.status = "rejected"; row.reviewed_by = actor; row.review_note = payload.note.strip(); row.reviewed_at = datetime.now(timezone.utc)
    row.password_hash = "discarded"
    db.add(ActivityLog(actor=actor, action=f"{row.request_type}_rejected", resource_type="account_request", resource_id=str(row.id), details={"username": row.username, "note": row.review_note}))
    db.commit()
    return {"status": "rejected", "request": _account_request_dict(row)}


@app.get("/api/v1/network/scopes")
def network_scopes(request: Request, db: Session = Depends(get_db)):
    username = _principal(request).get("username", "local-operator")
    visibility = (NetworkScope.user_owner == username) | (NetworkScope.visibility == "public")
    rows = db.scalars(select(NetworkScope).where(visibility).order_by(desc(NetworkScope.created_at))).all()
    return [{"id": r.id, "cidr": r.cidr, "targets": r.targets or [], "description": r.description, "authorization_reference": r.authorization_reference, "approved_by": r.approved_by, "status": r.status, "visibility": r.visibility, "created_at": _dt(r.created_at)} for r in rows]


def _scope_request_dict(r: NetworkScopeRequest):
    return {"id": r.id, "cidr": r.cidr, "targets": r.targets or [], "description": r.description, "authorization_reference": r.authorization_reference, "requested_by": r.requested_by, "status": r.status, "reviewed_by": r.reviewed_by, "review_note": r.review_note, "created_at": _dt(r.created_at)}


@app.get("/api/v1/network/scope-requests")
def list_network_scope_requests(request: Request, db: Session = Depends(get_db)):
    principal = _principal(request)
    query = select(NetworkScopeRequest).order_by(desc(NetworkScopeRequest.created_at))
    if principal.get("role") != "admin": query = query.where(NetworkScopeRequest.requested_by == principal.get("username"))
    return [_scope_request_dict(r) for r in db.scalars(query).all()]


@app.post("/api/v1/network/scope-requests", status_code=201)
def create_network_scope_request(payload: NetworkScopeCreate, request: Request, db: Session = Depends(get_db)):
    if not payload.authorized: raise HTTPException(403, "Confirm ownership or written authorization for this network range")
    canonical = None
    if payload.cidr.strip():
        try: canonical = str(ipaddress.ip_network(payload.cidr.strip(), strict=False))
        except ValueError as exc: raise HTTPException(422, "Enter a valid IPv4 or IPv6 CIDR") from exc
    targets = []
    for item in payload.targets:
        try: ip = str(ipaddress.ip_address(str(item.get("ip", "")).strip()))
        except ValueError as exc: raise HTTPException(422, "Invalid IP address in target list") from exc
        desc = str(item.get("description", "")).strip()[:255]
        if not desc: raise HTTPException(422, f"Description is required for IP address {ip}")
        targets.append({"ip": ip, "description": desc})
    targets = list({x["ip"]: x for x in targets}.values())
    if not canonical and not targets: raise HTTPException(422, "Provide a CIDR/subnet or at least one IP address")
    if canonical and any(ipaddress.ip_address(x["ip"]) not in ipaddress.ip_network(canonical) for x in targets): raise HTTPException(422, "IP list contains addresses outside the declared CIDR")
    row = NetworkScopeRequest(requested_by=_principal(request).get("username", ""), cidr=canonical, targets=targets, description=payload.description.strip(), authorization_reference=payload.authorization_reference.strip())
    db.add(row); db.commit(); db.refresh(row)
    db.add(ActivityLog(actor=row.requested_by, action="network_scope_requested", resource_type="network_scope_request", resource_id=str(row.id), details={"cidr": canonical, "targets": targets}))
    db.commit()
    return _scope_request_dict(row)


@app.post("/api/v1/network/scope-requests/{request_id}/{decision}")
def decide_network_scope_request(request_id: int, decision: Literal["approve", "reject"], request: Request, db: Session = Depends(get_db)):
    if _principal(request).get("role") != "admin": raise HTTPException(403, "Only an Administrator can review scope requests")
    row = db.get(NetworkScopeRequest, request_id)
    if not row or row.status != "pending": raise HTTPException(404, "Pending scope request not found")
    actor = _principal(request).get("username", "admin")
    row.status = "approved" if decision == "approve" else "rejected"; row.reviewed_by = actor; row.reviewed_at = datetime.now(timezone.utc)
    if decision == "approve":
        exists = db.scalar(select(NetworkScope).where(NetworkScope.user_owner == actor, NetworkScope.cidr == row.cidr)) if row.cidr else None
        scope = exists or NetworkScope(user_owner=actor, cidr=row.cidr, targets=row.targets or [], description=row.description, authorization_reference=row.authorization_reference, approved_by=actor, status="authorized", visibility="private")
        if exists:
            scope.targets = row.targets or []; scope.description = row.description; scope.authorization_reference = row.authorization_reference; scope.approved_by = actor; scope.status = "authorized"
        else: db.add(scope)
    db.add(ActivityLog(actor=actor, action=f"network_scope_request_{decision}", resource_type="network_scope_request", resource_id=str(row.id), details={"requested_by": row.requested_by, "cidr": row.cidr}))
    db.commit(); db.refresh(row)
    return {"request": _scope_request_dict(row), "status": row.status}


@app.post("/api/v1/network/scopes", status_code=201)
def create_network_scope(payload: NetworkScopeCreate, request: Request, db: Session = Depends(get_db)):
    if not payload.authorized:
        raise HTTPException(403, "Explicitly confirm ownership or written authorization for this network range")
    canonical = None
    targets = []
    if payload.cidr.strip():
        try:
            network = ipaddress.ip_network(payload.cidr.strip(), strict=False)
        except ValueError as exc:
            raise HTTPException(422, "Enter a valid IPv4 or IPv6 CIDR") from exc
        canonical = str(network)
    for item in payload.targets:
        raw = str(item.get("ip", "")).strip()
        description = str(item.get("description", "")).strip()[:255]
        try:
            ip = str(ipaddress.ip_address(raw))
        except ValueError as exc:
            raise HTTPException(422, f"Invalid IP address in target list: {raw}") from exc
        if not description:
            raise HTTPException(422, f"Description is required for IP address {ip}")
        targets.append({"ip": ip, "description": description})
    targets = list({x["ip"]: x for x in targets}.values())
    if not canonical and not targets:
        raise HTTPException(422, "Provide a CIDR/subnet or at least one IP address with a description")
    if canonical and targets:
        net = ipaddress.ip_network(canonical, strict=False)
        outside = [x["ip"] for x in targets if ipaddress.ip_address(x["ip"]) not in net]
        if outside:
            raise HTTPException(422, "IP list contains addresses outside the declared CIDR: " + ", ".join(outside[:10]))
    username = _principal(request).get("username", "operator")
    existing = db.scalar(select(NetworkScope).where(NetworkScope.cidr == canonical, NetworkScope.user_owner == username)) if canonical else None
    if existing:
        existing.status = "authorized"; existing.authorization_reference = payload.authorization_reference.strip(); existing.visibility = payload.visibility
        existing.approved_by = username; existing.targets = targets; existing.description = payload.description.strip()
        row = existing
    else:
        row = NetworkScope(cidr=canonical, targets=targets, description=payload.description.strip(), authorization_reference=payload.authorization_reference.strip(), approved_by=username, user_owner=username, status="authorized", visibility=payload.visibility)
        db.add(row)
    db.commit(); db.refresh(row)
    db.add(ActivityLog(actor=_principal(request).get("username", "operator"), action="network_scope_authorized", resource_type="network_scope", resource_id=str(row.id), details={"cidr": canonical, "targets": targets, "authorization_reference": row.authorization_reference}))
    db.commit()
    return {"id": row.id, "cidr": row.cidr, "targets": row.targets or [], "description": row.description, "status": row.status, "visibility": row.visibility}


@app.delete("/api/v1/network/scopes/{scope_id}")
def delete_network_scope(scope_id: int, request: Request, db: Session = Depends(get_db)):
    principal = _principal(request)
    if principal.get("role") != "admin":
        raise HTTPException(403, "Only an Administrator can delete network scopes")
    username = principal.get("username", "admin")
    scope = db.get(NetworkScope, scope_id)
    if not scope or (scope.user_owner != username and scope.visibility != "public"):
        raise HTTPException(404, "Network scope not found")
    active_models = (NetworkAssessment, SnmpAudit, TrafficCapture, CredentialAssessment)
    for model in active_models:
        active = db.scalar(select(model.id).where(model.scope_id == scope_id, model.status.in_(["queued", "running"])).limit(1))
        if active:
            raise HTTPException(409, "Cancel or wait for active scope jobs before deleting this scope")
    capture_names = [name for name in db.scalars(select(TrafficCapture.artifact_name).where(TrafficCapture.scope_id == scope_id)).all() if name]
    db.add(ActivityLog(actor=username, action="network_scope_deleted", resource_type="network_scope", resource_id=str(scope.id), details={"cidr": scope.cidr, "description": scope.description, "visibility": scope.visibility}))
    db.delete(scope)
    db.commit()
    capture_dir = Path(settings.artifact_dir) / "network-captures"
    for artifact_name in capture_names:
        if Path(artifact_name).name == artifact_name:
            (capture_dir / artifact_name).unlink(missing_ok=True)
    return {"deleted": True, "id": scope_id}


@app.post("/api/v1/network/assessments", status_code=202)
def create_network_assessment(payload: NetworkAssessmentCreate, request: Request, db: Session = Depends(get_db)):
    scope = _user_network_scope(db, payload.scope_id, request)
    if not scope or scope.status != "authorized":
        raise HTTPException(404, "Authorized network scope not found")
    if not payload.authorized:
        raise HTTPException(403, "Explicit authorization confirmation is required")
    target_text = (payload.target or (scope.cidr or ",".join(x["ip"] for x in (scope.targets or [])))).strip()
    allowed_ips = {x["ip"] for x in (scope.targets or [])}
    target_tokens = [x.strip() for x in target_text.split(",") if x.strip()]
    if not target_tokens:
        raise HTTPException(422, "No IP/CIDR targets are configured in this scope")
    normalized_targets = []
    total_addresses = 0
    try:
        approved = ipaddress.ip_network(scope.cidr, strict=False) if scope.cidr else None
        for token in target_tokens:
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
                if not approved or net.version != approved.version or not net.subnet_of(approved):
                    raise HTTPException(403, f"Target {token} is outside the authorized scope")
                if net.num_addresses > 256:
                    raise HTTPException(422, "Each network assessment is limited to 256 IP addresses")
                total_addresses += net.num_addresses
                normalized_targets.append(str(net))
            else:
                ip = ipaddress.ip_address(token)
                if not ((approved and ip in approved) or str(ip) in allowed_ips):
                    raise HTTPException(403, f"Target {ip} is outside the authorized scope")
                normalized_targets.append(str(ip)); total_addresses += 1
    except ValueError as exc:
        raise HTTPException(422, "Targets must be valid IP addresses or CIDR ranges") from exc
    if total_addresses > 256 or len(normalized_targets) > 256:
        raise HTTPException(422, "Each network assessment is limited to 256 addresses")
    target_text = ",".join(normalized_targets)
    row = NetworkAssessment(scope_id=scope.id, target=target_text, snmp_public_check=payload.snmp_public_check, requested_by=_principal(request).get("username", "operator"), status="queued")
    db.add(row); db.commit(); db.refresh(row)
    try:
        async_result = execute_network_assessment.apply_async(args=[row.id])
        row.celery_task_id = async_result.id or ""
        db.commit()
    except Exception as exc:
        row.status = "queue_error"; row.error_message = str(exc)[:1000]; row.finished_at = datetime.now(timezone.utc); db.commit()
        raise HTTPException(503, "Network worker queue is unavailable; assessment was not queued")
    return {"id": row.id, "status": row.status, "celery_task_id": row.celery_task_id}


@app.get("/api/v1/network/assessments")
def list_network_assessments(request: Request, db: Session = Depends(get_db)):
    username = _principal(request).get("username", "local-operator")
    rows = db.scalars(select(NetworkAssessment).join(NetworkScope, NetworkScope.id == NetworkAssessment.scope_id).where((NetworkScope.user_owner == username) | (NetworkScope.visibility == "public")).order_by(desc(NetworkAssessment.created_at)).limit(100)).all()
    return [{"id": r.id, "scope_id": r.scope_id, "target": r.target, "status": r.status, "progress": r.progress, "summary": r.summary, "logs": r.logs, "snmp_public_check": r.snmp_public_check, "error_message": r.error_message, "celery_task_id": r.celery_task_id, "created_at": _dt(r.created_at), "started_at": _dt(r.started_at), "finished_at": _dt(r.finished_at)} for r in rows]


@app.post("/api/v1/network/assessments/{assessment_id}/cancel")
def cancel_network_assessment(assessment_id: int, request: Request, db: Session = Depends(get_db)):
    principal = _principal(request)
    if principal.get("role") not in {"admin", "network_operator"}:
        raise HTTPException(403, "Network Operator or Administrator role is required to cancel a network scan")
    row = db.get(NetworkAssessment, assessment_id)
    if not row:
        raise HTTPException(404, "Network assessment not found")
    _user_network_scope(db, row.scope_id, request)
    if row.status not in {"queued", "running"}:
        raise HTTPException(409, f"Assessment is already {row.status}; only queued or running scans can be cancelled")
    previous_status = row.status
    row.status = "cancelled"
    row.error_message = f"Cancellation requested by {principal.get('username', 'operator')}."
    row.finished_at = datetime.now(timezone.utc)
    db.add(ActivityLog(actor=principal.get("username", "operator"), action="network_assessment_cancelled", resource_type="network_assessment", resource_id=str(row.id), details={"target": row.target, "previous_status": previous_status, "celery_task_id": row.celery_task_id}))
    db.commit()
    revoke_requested = False
    if row.celery_task_id:
        try:
            from .celery_app import celery_app
            celery_app.control.revoke(row.celery_task_id, terminate=previous_status == "running", signal="SIGTERM")
            revoke_requested = True
        except Exception as exc:
            row.error_message = f"Cancellation stored, but worker termination could not be confirmed: {str(exc)[:400]}"
            db.commit()
    return {"cancelled": True, "id": row.id, "status": row.status, "celery_revoke_requested": revoke_requested}


@app.delete("/api/v1/network/assessments/{assessment_id}")
def delete_network_assessment_history(assessment_id: int, request: Request, db: Session = Depends(get_db)):
    principal = _principal(request)
    if principal.get("role") != "admin":
        raise HTTPException(403, "Only Administrators can delete network assessment history")
    row = db.get(NetworkAssessment, assessment_id)
    if not row:
        raise HTTPException(404, "Network assessment not found")
    _user_network_scope(db, row.scope_id, request)
    if row.status in {"queued", "running"}:
        raise HTTPException(409, "Cancel or wait for the active network scan before deleting its history")
    db.add(ActivityLog(actor=principal.get("username", "admin"), action="network_assessment_history_deleted", resource_type="network_assessment", resource_id=str(row.id), details={"target": row.target, "status": row.status, "scope_id": row.scope_id}))
    db.delete(row)
    db.commit()
    return {"deleted": True, "id": assessment_id}


@app.get("/api/v1/network/snapshots")
def list_network_snapshots(request: Request, scope_id: int | None = None, db: Session = Depends(get_db)):
    username = _principal(request).get("username", "local-operator")
    query = select(NetworkSnapshot).join(NetworkScope, NetworkScope.id == NetworkSnapshot.scope_id).where((NetworkScope.user_owner == username) | (NetworkScope.visibility == "public")).order_by(desc(NetworkSnapshot.created_at))
    if scope_id:
        _user_network_scope(db, scope_id, request)
        query = query.where(NetworkSnapshot.scope_id == scope_id)
    rows = db.scalars(query.limit(250)).all()
    return [{"id": r.id, "scope_id": r.scope_id, "assessment_id": r.assessment_id, "summary": r.summary or {}, "inventory": r.inventory or [], "vendor_audit": r.vendor_audit or [], "snmp_audit": r.snmp_audit or {}, "created_at": _dt(r.created_at)} for r in rows]


@app.get("/api/v1/network/scopes/{scope_id}/report")
def network_scope_report(scope_id: int, request: Request, db: Session = Depends(get_db)):
    scope = _user_network_scope(db, scope_id, request)
    devices = db.scalars(select(NetworkDevice).where(NetworkDevice.scope_id == scope_id).order_by(NetworkDevice.ip_address)).all()
    inventory = []
    for d in devices:
        services = db.scalars(select(NetworkService).where(NetworkService.device_id == d.id).order_by(NetworkService.port)).all()
        inventory.append({"ip_address": d.ip_address, "description": next((x.get("description", "") for x in (scope.targets or []) if x.get("ip") == d.ip_address), ""), "hostname": d.hostname, "vendor": d.vendor, "os_name": d.os_name, "status": d.status, "last_seen": _dt(d.last_seen), "services": [{"port": x.port, "protocol": x.protocol, "service_name": x.service_name, "product": x.product, "version": x.version, "state": x.state} for x in services]})
    assessments = db.scalars(select(NetworkAssessment).where(NetworkAssessment.scope_id == scope_id).order_by(desc(NetworkAssessment.created_at))).all()
    snapshots = db.scalars(select(NetworkSnapshot).where(NetworkSnapshot.scope_id == scope_id).order_by(desc(NetworkSnapshot.created_at))).all()
    return {"scope": {"id": scope.id, "cidr": scope.cidr, "targets": scope.targets or [], "description": scope.description, "authorization_reference": scope.authorization_reference, "approved_by": scope.approved_by, "status": scope.status}, "inventory": inventory, "assessments": [{"id": a.id, "target": a.target, "status": a.status, "summary": a.summary or {}, "created_at": _dt(a.created_at), "finished_at": _dt(a.finished_at)} for a in assessments], "snapshots": [{"id": x.id, "assessment_id": x.assessment_id, "summary": x.summary or {}, "inventory": x.inventory or [], "vendor_audit": x.vendor_audit or [], "snmp_audit": x.snmp_audit or {}, "created_at": _dt(x.created_at)} for x in snapshots]}


def _network_cve_dict(c: NetworkDeviceCve) -> dict:
    return {"id": c.id, "cve_id": c.cve_id, "product": c.product, "version": c.version, "port": c.port,
            "service_name": c.service_name, "severity": c.severity, "cvss_score": c.cvss_score, "epss_score": c.epss_score,
            "is_kev": c.is_kev, "exploit_available": c.exploit_available, "title": c.title, "matched_cpe": c.matched_cpe,
            "status": c.status, "last_seen": _dt(c.last_seen)}


def _device_snmp_dict(row: NetworkDeviceSnmp | None) -> dict | None:
    if not row:
        return None
    resources = row.resources or {}
    return {"communities": row.communities or [], "system": row.system or {}, "interfaces": row.interfaces or [],
            "ip_addresses": row.ip_addresses or [], "arp": row.arp or [], "neighbors": row.neighbors or [],
            "hardware": row.hardware or [], "vlans": row.vlans or [],
            "vendor_oid_root": resources.get("_vendor_oid_root", ""), "vendor_mib": resources.get("_vendor_mib", []),
            "vendor_mib_truncated": resources.get("_vendor_mib_truncated", False),
            "resources": {key: value for key, value in resources.items() if not key.startswith("_vendor_")},
            "errors": row.errors or [], "collected_at": _dt(row.collected_at)}


@app.post("/api/v1/network/threat-hunt/correlate")
def network_threat_hunt_correlate(request: Request, scope_id: int | None = None, db: Session = Depends(get_db)):
    """Map network-device service versions to Threat Hunt CVEs (synchronous)."""
    if _principal(request).get("role") not in {"admin", "network_operator"}:
        raise HTTPException(403, "Network Threat Hunt correlation requires the Network Operator or Admin role")
    if scope_id is not None and not db.get(NetworkScope, scope_id):
        raise HTTPException(404, "Network scope not found")
    from .services.network_cve import correlate_network_devices
    result = correlate_network_devices(db, scope_id=scope_id)
    db.add(ActivityLog(actor=_principal(request).get("username", "operator"), action="network_threat_hunt_correlated", resource_type="network_scope" if scope_id else "workspace", resource_id=str(scope_id or ""), details=result))
    db.commit()
    return result


@app.get("/api/v1/network/threat-hunt")
def network_threat_hunt(scope_id: int | None = None, db: Session = Depends(get_db)):
    """Per-device Threat Hunt exposure derived from Nmap service versions."""
    dstmt = select(NetworkDevice)
    if scope_id is not None:
        dstmt = dstmt.where(NetworkDevice.scope_id == scope_id)
    devices = db.scalars(dstmt.order_by(NetworkDevice.ip_address)).all()
    out = []
    totals = {"devices": 0, "devices_with_cves": 0, "unique_cves": set(), "kev": 0, "exploit": 0, "critical": 0, "high": 0}
    for d in devices:
        cves = db.scalars(select(NetworkDeviceCve).where(NetworkDeviceCve.device_id == d.id).order_by(desc(NetworkDeviceCve.is_kev), desc(NetworkDeviceCve.cvss_score))).all()
        totals["devices"] += 1
        if cves:
            totals["devices_with_cves"] += 1
        sev: dict[str, int] = {}
        for c in cves:
            sev[c.severity] = sev.get(c.severity, 0) + 1
            totals["unique_cves"].add(c.cve_id)
            if c.is_kev: totals["kev"] += 1
            if c.exploit_available: totals["exploit"] += 1
            if c.severity == "critical": totals["critical"] += 1
            if c.severity == "high": totals["high"] += 1
        out.append({
            "device_id": d.id, "ip_address": d.ip_address, "hostname": d.hostname, "vendor": d.vendor,
            "cve_count": len(cves), "unique_cves": len({c.cve_id for c in cves}), "severity": sev,
            "kev": sum(1 for c in cves if c.is_kev), "exploit": sum(1 for c in cves if c.exploit_available),
            "max_cvss": max((c.cvss_score or 0 for c in cves), default=0),
            "items": [_network_cve_dict(c) for c in cves[:200]],
        })
    return {
        "summary": {"devices": totals["devices"], "devices_with_cves": totals["devices_with_cves"],
                    "unique_cves": len(totals["unique_cves"]), "kev": totals["kev"], "exploit_available": totals["exploit"],
                    "critical": totals["critical"], "high": totals["high"]},
        "devices": out,
    }


@app.post("/api/v1/network/snmp-audits", status_code=202)
def create_snmp_audit(payload: SnmpAuditCreate, request: Request, db: Session = Depends(get_db)):
    if _principal(request).get("role") not in {"admin", "network_operator"}:
        raise HTTPException(403, "SNMP audit requires the Network Operator or Admin role")
    if not payload.authorized:
        raise HTTPException(403, "Explicit authorization confirmation is required")
    scope = _user_network_scope(db, payload.scope_id, request)
    if not scope or scope.status != "authorized":
        raise HTTPException(404, "Authorized network scope not found")
    target_text = payload.target.strip() or scope.cidr or ",".join(x.get("ip", "") for x in (scope.targets or []) if x.get("ip"))
    tokens = [x.strip() for x in target_text.split(",") if x.strip()]
    if not tokens:
        raise HTTPException(422, "No IP/CIDR targets are configured in this scope")
    approved = ipaddress.ip_network(scope.cidr, strict=False) if scope.cidr else None
    allowed_ips = {x.get("ip") for x in (scope.targets or [])}
    total = 0
    normalized = []
    try:
        for token in tokens:
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
                if not approved or net.version != approved.version or not net.subnet_of(approved):
                    raise HTTPException(403, f"Target {token} is outside the authorized scope")
                total += net.num_addresses; normalized.append(str(net))
            else:
                ip = ipaddress.ip_address(token)
                if not ((approved and ip in approved) or str(ip) in allowed_ips):
                    raise HTTPException(403, f"Target {ip} is outside the authorized scope")
                total += 1; normalized.append(str(ip))
    except ValueError as exc:
        raise HTTPException(422, "Targets must be valid IP addresses or CIDR ranges") from exc
    if total > 256:
        raise HTTPException(422, "Each SNMP audit is limited to 256 addresses")
    from .services.snmp_audit import parse_communities
    communities = parse_communities(payload.communities, include_defaults=True)
    row = SnmpAudit(scope_id=scope.id, target=",".join(normalized), candidates=communities, candidate_count=len(communities),
                    collect_details=payload.collect_details, authorization_reference=scope.authorization_reference,
                    requested_by=_principal(request).get("username", "operator"), status="queued")
    db.add(row); db.commit(); db.refresh(row)
    try:
        async_result = execute_snmp_audit.apply_async(args=[row.id])
        row.celery_task_id = async_result.id or ""; db.commit()
    except Exception as exc:
        row.status = "queue_error"; row.error_message = str(exc)[:1000]; row.finished_at = datetime.now(timezone.utc); db.commit()
        raise HTTPException(503, "Network worker queue is unavailable; SNMP audit was not queued")
    db.add(ActivityLog(actor=row.requested_by, action="snmp_audit_queued", resource_type="snmp_audit", resource_id=str(row.id), details={"targets": len(normalized), "communities": len(communities), "collect_details": payload.collect_details}))
    db.commit()
    return {"id": row.id, "status": row.status, "candidate_count": len(communities), "celery_task_id": row.celery_task_id}


@app.get("/api/v1/network/snmp-audits")
def list_snmp_audits(request: Request, db: Session = Depends(get_db)):
    username = _principal(request).get("username", "local-operator")
    rows = db.scalars(select(SnmpAudit).join(NetworkScope, NetworkScope.id == SnmpAudit.scope_id).where((NetworkScope.user_owner == username) | (NetworkScope.visibility == "public")).order_by(desc(SnmpAudit.created_at)).limit(100)).all()
    return [{"id": r.id, "scope_id": r.scope_id, "target": r.target, "candidate_count": r.candidate_count, "collect_details": r.collect_details,
             "status": r.status, "progress": r.progress, "summary": r.summary or {}, "logs": r.logs or [], "error_message": r.error_message,
             "requested_by": r.requested_by, "created_at": _dt(r.created_at), "started_at": _dt(r.started_at), "finished_at": _dt(r.finished_at)} for r in rows]


@app.get("/api/v1/network/snmp-audits/{audit_id}")
def get_snmp_audit(audit_id: int, request: Request, db: Session = Depends(get_db)):
    r = db.get(SnmpAudit, audit_id)
    if not r:
        raise HTTPException(404, "SNMP audit not found")
    _user_network_scope(db, r.scope_id, request)
    return {"id": r.id, "scope_id": r.scope_id, "target": r.target, "candidate_count": r.candidate_count, "collect_details": r.collect_details,
            "status": r.status, "progress": r.progress, "summary": r.summary or {}, "logs": r.logs or [], "error_message": r.error_message,
            "requested_by": r.requested_by, "created_at": _dt(r.created_at), "started_at": _dt(r.started_at), "finished_at": _dt(r.finished_at)}


@app.get("/api/v1/network/devices/{device_id}")
def get_network_device(device_id: int, request: Request, db: Session = Depends(get_db)):
    device = _user_network_device(db, device_id, request)
    scope = db.get(NetworkScope, device.scope_id)
    services = db.scalars(select(NetworkService).where(NetworkService.device_id == device.id).order_by(NetworkService.port)).all()
    snmp_row = db.scalar(select(NetworkDeviceSnmp).where(NetworkDeviceSnmp.device_id == device.id))
    description = next((x.get("description", "") for x in ((scope.targets if scope else []) or []) if x.get("ip") == device.ip_address), "")
    return {"id": device.id, "scope_id": device.scope_id, "ip_address": device.ip_address, "hostname": device.hostname,
            "vendor": device.vendor, "os_name": device.os_name, "status": device.status, "description": description,
            "last_seen": _dt(device.last_seen),
            "services": [{"port": x.port, "protocol": x.protocol, "service_name": x.service_name, "product": x.product, "version": x.version, "state": x.state, "observed_at": _dt(x.observed_at)} for x in services],
            "snmp": _device_snmp_dict(snmp_row),
            "cves": [_network_cve_dict(c) for c in db.scalars(select(NetworkDeviceCve).where(NetworkDeviceCve.device_id == device.id).order_by(desc(NetworkDeviceCve.is_kev), desc(NetworkDeviceCve.cvss_score))).all()]}


@app.get("/api/v1/network/inventory")
def network_inventory(request: Request, db: Session = Depends(get_db)):
    username = _principal(request).get("username", "local-operator")
    rows = db.scalars(select(NetworkDevice).join(NetworkScope, NetworkScope.id == NetworkDevice.scope_id).where((NetworkScope.user_owner == username) | (NetworkScope.visibility == "public")).order_by(NetworkDevice.ip_address)).all()
    result = []
    for device in rows:
        svcs = db.scalars(select(NetworkService).where(NetworkService.device_id == device.id).order_by(NetworkService.port)).all()
        snmp_row = db.scalar(select(NetworkDeviceSnmp).where(NetworkDeviceSnmp.device_id == device.id))
        result.append({"id": device.id, "scope_id": device.scope_id, "ip_address": device.ip_address, "hostname": device.hostname, "vendor": device.vendor, "os_name": device.os_name, "status": device.status, "last_seen": _dt(device.last_seen), "services": [{"port": x.port, "protocol": x.protocol, "service_name": x.service_name, "product": x.product, "version": x.version, "state": x.state} for x in svcs], "snmp": _device_snmp_dict(snmp_row)})
    return result


@app.get("/api/v1/network/traffic-captures")
def list_traffic_captures(request: Request, db: Session = Depends(get_db)):
    username = _principal(request).get("username", "local-operator")
    rows = db.scalars(select(TrafficCapture).join(NetworkScope, NetworkScope.id == TrafficCapture.scope_id).where((NetworkScope.user_owner == username) | (NetworkScope.visibility == "public")).order_by(desc(TrafficCapture.created_at)).limit(100)).all()
    return [{"id": r.id, "scope_id": r.scope_id, "target": r.target, "interface": r.interface, "duration_seconds": r.duration_seconds, "packet_limit": r.packet_limit, "status": r.status, "packet_count": r.packet_count, "capture_size": r.capture_size, "artifact_name": r.artifact_name, "error_message": r.error_message, "requested_by": r.requested_by, "created_at": _dt(r.created_at), "finished_at": _dt(r.finished_at)} for r in rows]


@app.get("/api/v1/network/traffic-captures/{capture_id}/download")
def download_traffic_capture(capture_id: int, request: Request, db: Session = Depends(get_db)):
    principal = _principal(request)
    if principal.get("role") not in {"admin", "network_operator"}:
        raise HTTPException(403, "Only Network Operators and Administrators can download packet captures")
    row = db.get(TrafficCapture, capture_id)
    if not row:
        raise HTTPException(404, "Completed packet capture not found")
    _user_network_scope(db, row.scope_id, request)
    if row.status != "completed":
        raise HTTPException(404, "Completed packet capture not found")
    path = Path(settings.artifact_dir) / "network-captures" / f"capture-{capture_id}.pcap"
    if not path.is_file():
        raise HTTPException(404, "PCAP artifact is no longer available")
    return FileResponse(path, media_type="application/vnd.tcpdump.pcap", filename=f"adr-network-capture-{capture_id}.pcap")


@app.post("/api/v1/network/traffic-captures", status_code=202)
def create_traffic_capture(payload: TrafficCaptureCreate, request: Request, db: Session = Depends(get_db)):
    scope = _user_network_scope(db, payload.scope_id, request)
    if not scope or scope.status != "authorized":
        raise HTTPException(404, "Authorized network scope not found")
    if not payload.authorized:
        raise HTTPException(403, "Explicit authorization confirmation is required")
    target_text = (payload.target or scope.cidr or "").strip()
    try:
        if "/" in target_text:
            target = ipaddress.ip_network(target_text, strict=False)
            approved = ipaddress.ip_network(scope.cidr, strict=False) if scope.cidr else None
            if not approved or target.version != approved.version or not target.subnet_of(approved):
                raise HTTPException(403, "Capture CIDR is outside the authorized network scope")
        else:
            target_ip = ipaddress.ip_address(target_text)
            approved = ipaddress.ip_network(scope.cidr, strict=False) if scope.cidr else None
            allowed_ips = {x["ip"] for x in (scope.targets or [])}
            if not ((approved and target_ip in approved) or str(target_ip) in allowed_ips):
                raise HTTPException(403, "Capture IP is outside the authorized network scope")
            target = ipaddress.ip_network(f"{target_ip}/{target_ip.max_prefixlen}", strict=False)
    except ValueError as exc:
        raise HTTPException(422, "Capture target must be an authorized IP address or CIDR") from exc
    if target.num_addresses > 256:
        raise HTTPException(422, "Traffic capture is limited to 256 IP addresses per job")
    row = TrafficCapture(scope_id=scope.id, target=str(target), duration_seconds=payload.duration_seconds, packet_limit=0, requested_by=_principal(request).get("username", "operator"), status="queued")
    db.add(row); db.commit(); db.refresh(row)
    try:
        execute_traffic_capture.delay(row.id)
    except Exception:
        row.status = "queue_error"; row.error_message = "Traffic capture worker queue is unavailable"; db.commit()
        raise HTTPException(503, "Traffic capture worker queue is unavailable")
    db.add(ActivityLog(actor=row.requested_by, action="network_traffic_capture_queued", resource_type="traffic_capture", resource_id=str(row.id), details={"target": row.target, "duration_seconds": row.duration_seconds, "packet_limit": row.packet_limit, "snaplen": 0}))
    db.commit()
    return {"id": row.id, "status": row.status, "target": row.target, "duration_seconds": row.duration_seconds, "packet_limit": row.packet_limit}



@app.post("/api/v1/network/credential-assessments", status_code=202)
def create_credential_assessment(payload: CredentialAssessmentCreate, request: Request, db: Session = Depends(get_db)):
    scope = _user_network_scope(db, payload.scope_id, request)
    from .modules.credential_assessment.security_policy import validate_assessment
    try:
        config = validate_assessment(payload.model_dump(), scope)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if payload.authorization_reference.strip() != scope.authorization_reference.strip():
        raise HTTPException(403, "Authorization reference does not match the approved network scope record")
    row = CredentialAssessment(scope_id=scope.id, target=config["target"], protocol=config["protocol"], port=config["port"], timeout_seconds=config["timeout_seconds"], delay_seconds=config["delay_seconds"], max_attempts=config["max_attempts"], requested_by=_principal(request).get("username", "operator"), status="queued")
    db.add(row); db.commit(); db.refresh(row)
    secret_dir = Path(settings.artifact_dir) / "credential-assessment"
    secret_dir.mkdir(parents=True, exist_ok=True)
    secret_path = secret_dir / f"assessment-{row.id}.pairs"
    fd = os.open(secret_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            for username, password in config["pairs"]:
                handle.write(f"{username}:{password}\n")
        try:
            execute_credential_assessment.delay(row.id)
        except Exception as exc:
            secret_path.unlink(missing_ok=True)
            row.status = "queue_error"; row.error_message = str(exc)[:1000]; db.commit()
            raise HTTPException(503, "Credential assessment worker queue is unavailable")
    except Exception:
        secret_path.unlink(missing_ok=True)
        raise
    db.add(ActivityLog(actor=row.requested_by, action="credential_assessment_queued", resource_type="credential_assessment", resource_id=str(row.id), details={"target": row.target, "protocol": row.protocol, "approved_pairs": len(config["pairs"]), "passwords_persisted": False}))
    db.commit()
    return {"id": row.id, "status": row.status, "approved_pairs": len(config["pairs"]), "passwords_persisted": False}


@app.get("/api/v1/network/credential-assessments")
def list_credential_assessments(request: Request, db: Session = Depends(get_db)):
    username = _principal(request).get("username", "local-operator")
    rows = db.scalars(select(CredentialAssessment).join(NetworkScope, NetworkScope.id == CredentialAssessment.scope_id).where((NetworkScope.user_owner == username) | (NetworkScope.visibility == "public")).order_by(desc(CredentialAssessment.created_at)).limit(100)).all()
    return [{"id": r.id, "scope_id": r.scope_id, "target": r.target, "protocol": r.protocol, "port": r.port, "status": r.status, "progress": r.progress, "accounts_tested": r.accounts_tested, "successful": r.successful, "failed": r.failed, "risk_level": r.risk_level, "results": r.results, "error_message": r.error_message, "created_at": _dt(r.created_at), "started_at": _dt(r.started_at), "finished_at": _dt(r.finished_at)} for r in rows]


@app.get("/health")
def health():
    return {"status": "ok", "service": settings.app_name, "time": datetime.now(timezone.utc).isoformat()}


@app.get("/api/v1/dashboard/summary")
def dashboard_summary(request: Request, db: Session = Depends(get_db)):
    username = _principal(request).get("username", "local-operator")
    owned_groups = select(AssetGroup.id).where(AssetGroup.user_owner == username)
    total_assets = db.scalar(select(func.count(func.distinct(Asset.id))).join(AssetGroupMembership).where(AssetGroupMembership.group_id.in_(owned_groups))) or 0
    groups = db.scalar(select(func.count(AssetGroup.id)).where(AssetGroup.user_owner == username)) or 0
    owned_asset_ids = select(AssetGroupMembership.asset_id).where(AssetGroupMembership.group_id.in_(owned_groups))
    open_vulns = db.scalar(select(func.count(Finding.id)).where(Finding.asset_id.in_(owned_asset_ids), Finding.status.notin_(["resolved", "false_positive", "accepted_risk"]))) or 0
    incidents = db.scalar(select(func.count(Incident.id)).where(Incident.status.notin_(["closed"]))) or 0
    now = datetime.now(timezone.utc)
    week_start = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
    scans_week = db.scalar(select(func.count(ScanJob.id)).where(ScanJob.requested_by == username, ScanJob.created_at >= week_start)) or 0
    severity_counts = {}
    for sev in ["critical", "high", "medium", "low", "informational"]:
        severity_counts[sev] = db.scalar(select(func.count(Finding.id)).where(Finding.asset_id.in_(owned_asset_ids), Finding.severity == sev, Finding.status.notin_(["resolved", "false_positive", "accepted_risk"]))) or 0
    categories = db.execute(select(Finding.category, func.count(Finding.id)).where(Finding.asset_id.in_(owned_asset_ids), Finding.status.notin_(["resolved", "false_positive", "accepted_risk"])).group_by(Finding.category)).all()
    latest_findings = db.scalars(select(Finding).where(Finding.asset_id.in_(owned_asset_ids)).order_by(desc(Finding.last_seen)).limit(8)).all()
    priority_findings = db.scalars(
        select(Finding)
        .where(
            Finding.asset_id.in_(owned_asset_ids),
            Finding.status.notin_(["resolved", "false_positive", "accepted_risk"]),
            Finding.severity.in_(["critical", "high"]),
        )
        .order_by(case((Finding.severity == "critical", 0), else_=1), desc(Finding.last_seen), desc(Finding.id))
        .limit(8)
    ).all()
    latest_jobs = db.scalars(select(ScanJob).where(ScanJob.requested_by == username).order_by(desc(ScanJob.created_at)).limit(5)).all()
    live_assets = db.scalar(select(func.count(func.distinct(Asset.id))).join(AssetGroupMembership).where(AssetGroupMembership.group_id.in_(owned_groups), Asset.asset_type != "root_domain", Asset.status == "http_live", Asset.http_status >= 200, Asset.http_status < 400)) or 0
    running_jobs = db.scalars(select(ScanJob).where(ScanJob.requested_by == username, ScanJob.status.in_(["queued", "running"])).order_by(desc(ScanJob.created_at)).limit(10)).all()
    def stage_for(job_id):
        log = db.scalar(select(ScanLog).where(ScanLog.job_id == job_id, ScanLog.level != "DEBUG").order_by(desc(ScanLog.id)).limit(1))
        message = log.message if log else "Queued for worker"
        match = re.search(r"\[([^]]+)\]", message)
        return match.group(1) if match else ("workflow" if "Full Scan" in message else "queued")
    latest_sync = db.scalars(select(IntelSource).order_by(IntelSource.name)).all()
    return {
        "total_assets": total_assets, "live_assets": live_assets, "asset_groups": groups, "open_vulnerabilities": open_vulns,
        "running_jobs": [{"id": j.id, "job_type": j.job_type, "target": j.target, "status": j.status, "current_stage": stage_for(j.id), "started_at": _dt(j.started_at)} for j in running_jobs],
        "open_incidents": incidents, "scans_this_week": scans_week,
        "severity": severity_counts, "categories": [{"name": c, "count": n} for c, n in categories],
        "recent_findings": [_finding_dict(db, f) for f in latest_findings],
        "priority_findings": [_finding_dict(db, f) for f in priority_findings],
        "recent_jobs": [{"id": j.id, "job_type": j.job_type, "status": j.status, "target": j.target, "current_stage": stage_for(j.id), "created_at": _dt(j.created_at)} for j in latest_jobs],
        "intel_sources": [{"key": s.key, "name": s.name, "status": s.status, "last_success_at": _dt(s.last_success_at)} for s in latest_sync],
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/v1/asset-groups")
def list_asset_groups(request: Request, db: Session = Depends(get_db)):
    groups = db.scalars(select(AssetGroup).where(AssetGroup.user_owner == _principal(request).get("username", "local-operator")).order_by(AssetGroup.name)).all()
    return [_group_dict(db, g) for g in groups]


@app.get("/api/v1/asset-groups/{group_id}")
def get_asset_group(group_id: int, request: Request, db: Session = Depends(get_db)):
    group = _user_group(db, group_id, request)
    return _group_dict(db, group)


class AssetGroupUpdate(BaseModel):
    criticality: Literal["critical", "high", "medium", "low"]


@app.patch("/api/v1/asset-groups/{group_id}")
def update_asset_group(group_id: int, payload: AssetGroupUpdate, request: Request, db: Session = Depends(get_db)):
    group = _user_group(db, group_id, request)
    group.criticality = payload.criticality
    db.commit()
    db.refresh(group)
    return _group_dict(db, group)


@app.delete("/api/v1/asset-groups/{group_id}")
def delete_asset_group(group_id: int, request: Request, db: Session = Depends(get_db)):
    """Permanently delete an Asset Group and its group-owned scan data. Admin only."""
    principal = _principal(request)
    if principal.get("role") != "admin":
        raise HTTPException(403, "Only Administrators can delete an Asset Group")
    group = _user_group(db, group_id, request)

    jobs = db.scalars(select(ScanJob).where(ScanJob.group_id == group_id)).all()
    active = [job.id for job in jobs if job.status in {"queued", "running"}]
    if active:
        raise HTTPException(409, f"Asset Group has active scan jobs ({', '.join(map(str, active))}). Stop or wait for them before deleting the group.")

    # Remove group-owned execution history and its raw outputs.
    from .models import ScanArtifact
    job_ids = [job.id for job in jobs]
    if job_ids:
        db.query(ScanLog).filter(ScanLog.job_id.in_(job_ids)).delete(synchronize_session=False)
        db.query(ScanArtifact).filter(ScanArtifact.job_id.in_(job_ids)).delete(synchronize_session=False)
        db.query(ScanJob).filter(ScanJob.id.in_(job_ids)).delete(synchronize_session=False)

    # Assets may be shared by multiple groups. Delete only assets that become
    # orphaned after this group's memberships are removed.
    asset_ids = [m.asset_id for m in db.scalars(select(AssetGroupMembership).where(AssetGroupMembership.group_id == group_id)).all()]
    orphan_ids = []
    for asset_id in asset_ids:
        other_membership = db.scalar(select(AssetGroupMembership.id).where(
            AssetGroupMembership.asset_id == asset_id,
            AssetGroupMembership.group_id != group_id
        ).limit(1))
        if other_membership is None:
            orphan_ids.append(asset_id)
    if orphan_ids:
        db.query(Finding).filter(Finding.asset_id.in_(orphan_ids)).delete(synchronize_session=False)
        db.query(Asset).filter(Asset.id.in_(orphan_ids)).delete(synchronize_session=False)

    group_name = group.name
    db.add(ActivityLog(actor=principal.get("username", "admin"), action="asset_group_deleted",
        resource_type="asset_group", resource_id=str(group_id),
        details={"name": group_name, "scan_jobs_deleted": len(job_ids), "orphan_assets_deleted": len(orphan_ids)}))
    db.delete(group)
    db.commit()
    return {"deleted": True, "group_id": group_id, "name": group_name,
            "scan_jobs_deleted": len(job_ids), "orphan_assets_deleted": len(orphan_ids)}


@app.get("/api/v1/asset-groups/{group_id}/scans")
def group_scan_history(group_id: int, request: Request, db: Session = Depends(get_db)):
    _user_group(db, group_id, request)
    rows = db.scalars(select(ScanJob).where(ScanJob.group_id == group_id).order_by(desc(ScanJob.created_at)).limit(200)).all()
    return [{
        "id": j.id, "job_type": j.job_type, "tool_name": j.tool_name, "target": j.target,
        "status": j.status, "created_at": _dt(j.created_at), "started_at": _dt(j.started_at),
        "finished_at": _dt(j.finished_at), "error_message": j.error_message,
        "result_summary": j.result_summary,
    } for j in rows]


def _enqueue_scan_job(db: Session, job: ScanJob):
    """Dispatch a Celery scan and persist its task id for later revocation."""
    result = execute_scan_job.delay(job.id)
    params = dict(job.parameters or {})
    params["_celery_task_id"] = result.id
    job.parameters = params
    db.commit()
    return result


@app.post("/api/v1/scans/{job_id}/cancel")
def cancel_scan_job(job_id: int, request: Request, db: Session = Depends(get_db)):
    principal = _principal(request)
    if principal.get("role") != "admin":
        raise HTTPException(403, "Only Administrators can cancel scan jobs")
    job = _user_scan(db, job_id, request)
    if job.status not in {"queued", "running"}:
        raise HTTPException(409, f"Job is already {job.status}; only queued or running jobs can be cancelled")

    previous_status = job.status
    params = dict(job.parameters or {})
    celery_task_id = params.get("_celery_task_id")
    job.status = "cancelled"
    job.error_message = "Cancellation requested by administrator."
    job.finished_at = datetime.now(timezone.utc)
    db.add(ActivityLog(
        actor=principal.get("username", "admin"), action="scan_job_cancelled",
        resource_type="scan_job", resource_id=str(job.id),
        details={"target": job.target, "group_id": job.group_id, "previous_status": previous_status, "celery_task_id": celery_task_id},
    ))
    db.commit()

    # Revoke queued work. Running work cooperatively observes the database flag
    # and terminates its CLI process group, avoiding orphaned child processes.
    if celery_task_id:
        try:
            from .celery_app import celery_app
            celery_app.control.revoke(celery_task_id, terminate=False)
        except Exception as exc:
            # Cooperative cancellation in the scanner still observes the DB state.
            job = db.get(ScanJob, job_id)
            if job:
                job.error_message = f"Cancellation recorded; Celery revoke warning: {str(exc)[:500]}"
                db.commit()
    db.add(ScanLog(job_id=job.id, level="WARNING", message=f"Cancellation requested by administrator ({principal.get('username', 'admin')})."))
    db.commit()
    return {"cancelled": True, "job_id": job.id, "previous_status": previous_status, "status": "cancelled", "celery_revoke_requested": bool(celery_task_id)}


@app.post("/api/v1/asset-groups/{group_id}/scan-targets", status_code=202)
def create_direct_subdomain_scan(group_id: int, payload: DirectSubdomainScanCreate, request: Request, db: Session = Depends(get_db)):
    group = _user_group(db, group_id, request)
    if not payload.authorized:
        raise HTTPException(403, "Explicit authorization confirmation is required")
    roots = get_authorized_roots(db, group.id)
    if not roots:
        raise HTTPException(403, "No authorized root domain exists for this Asset Group")
    targets = []
    target_roots = []
    for raw in payload.targets:
        try:
            target = normalize_domain(raw.strip())
        except ValueError as exc:
            raise HTTPException(422, f"Invalid hostname: {raw}") from exc
        matching_roots = [root for root in roots if hostname_in_root(target, root)]
        if not matching_roots:
            raise HTTPException(403, f"Target {target} is outside the authorized root-domain scope")
        if target not in targets:
            targets.append(target)
            target_roots.append(max(matching_roots, key=len))
    job_target = target_roots[0] if target_roots and len(set(target_roots)) == 1 else targets[0]
    job = ScanJob(job_type="full_scan", tool_name="direct-subdomain-workflow", group_id=group.id, target=job_target, parameters={"direct_targets": targets, "direct_only": True, "authorization_confirmed": True, "authorization_reference": payload.authorization_reference}, requested_by=_principal(request).get("username", "operator"), status="queued")
    db.add(job); db.flush()
    db.add(ActivityLog(actor=job.requested_by, action="direct_subdomain_scan_created", resource_type="scan_job", resource_id=str(job.id), details={"group_id": group.id, "targets": targets}))
    db.commit(); db.refresh(job)
    try:
        _enqueue_scan_job(db, job)
    except Exception as exc:
        job.status = "queue_error"; job.error_message = f"Queue unavailable: {exc}"; db.commit()
        raise HTTPException(503, "Scan worker queue is unavailable")
    return {"id": job.id, "status": job.status, "group_id": group.id, "target": job_target, "targets": targets, "target_count": len(targets)}


@app.delete("/api/v1/scan-jobs/{job_id}")
def delete_scan_history(job_id: int, request: Request, db: Session = Depends(get_db)):
    principal = _principal(request)
    if principal.get("role") != "admin":
        raise HTTPException(403, "Only Administrators can delete scan history")
    job = _user_scan(db, job_id, request)
    if job.status in {"queued", "running"}:
        raise HTTPException(409, "Stop or wait for the active scan before deleting its history")
    from .models import ScanArtifact
    db.query(ScanLog).filter(ScanLog.job_id == job.id).delete(synchronize_session=False)
    db.query(ScanArtifact).filter(ScanArtifact.job_id == job.id).delete(synchronize_session=False)
    db.query(AssetSnapshot).filter(AssetSnapshot.scan_job_id == job.id).update({AssetSnapshot.scan_job_id: None})
    db.add(ActivityLog(actor=principal.get("username", "admin"), action="scan_history_deleted", resource_type="scan_job", resource_id=str(job.id), details={"target": job.target, "group_id": job.group_id, "status": job.status}))
    db.delete(job); db.commit()
    return {"deleted": True, "job_id": job_id}


@app.get("/api/v1/asset-groups/{group_id}/snapshots")
def list_asset_snapshots(group_id: int, request: Request, db: Session = Depends(get_db)):
    _user_group(db, group_id, request)
    rows = db.scalars(select(AssetSnapshot).where(AssetSnapshot.group_id == group_id).order_by(desc(AssetSnapshot.captured_at)).limit(100)).all()
    return [{"id": r.id, "scan_job_id": r.scan_job_id, "root_domain": r.root_domain, "captured_at": _dt(r.captured_at), "inventory": r.inventory, "changes": r.changes} for r in rows]


@app.get("/api/v1/asset-groups/{group_id}/assets")
def group_assets(group_id: int, request: Request, q: str = "", status: str = "", db: Session = Depends(get_db)):
    _user_group(db, group_id, request)
    stmt = select(Asset).join(AssetGroupMembership).where(AssetGroupMembership.group_id == group_id)
    if q: stmt = stmt.where(Asset.value.ilike(f"%{q}%"))
    if status: stmt = stmt.where(Asset.status == status)
    rows = db.scalars(stmt.order_by(Asset.value)).all()
    return [_asset_dict(db, a) for a in rows]


_rdap_cache: dict[str, tuple[datetime, dict]] = {}


def _rdap_domain_summary(domain: str) -> dict:
    now = datetime.now(timezone.utc)
    cached = _rdap_cache.get(domain)
    if cached and cached[0] > now:
        return cached[1]
    result = {"domain": domain, "expiration_date": None, "registrar": None, "status": "unavailable"}
    try:
        response = httpx.get(f"https://rdap.org/domain/{domain}", timeout=3.5, follow_redirects=True,
                             headers={"Accept": "application/rdap+json, application/json"})
        if response.is_success:
            data = response.json()
            expiration = next((event.get("eventDate") for event in data.get("events", [])
                               if str(event.get("eventAction", "")).lower() in {"expiration", "expiry"}), None)
            registrar = None
            for entity in data.get("entities", []):
                if "registrar" not in entity.get("roles", []):
                    continue
                vcard = entity.get("vcardArray", [])
                if len(vcard) > 1:
                    registrar = next((entry[3] for entry in vcard[1] if len(entry) > 3 and entry[0] == "fn"), None)
                if registrar:
                    break
            result = {"domain": domain, "expiration_date": expiration, "registrar": registrar,
                      "status": "available" if expiration else "no_expiration_event"}
    except Exception:
        pass
    _rdap_cache[domain] = (now + timedelta(hours=12), result)
    return result


def _sslscan_summary(output: str, hostname: str = "") -> dict:
    blocks = re.split(r"(?=Testing SSL server )", output, flags=re.I)
    if hostname and len(blocks) > 1:
        output = next((block for block in blocks if hostname.lower() in block.lower()), "")
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    protocols = sorted({m.group(0) for line in lines for m in re.finditer(r"\b(?:TLSv1(?:\.[0-3])?|SSLv[23])\b", line, re.I)},
                       key=lambda value: ("TLSv1" not in value, value))
    def value(pattern: str) -> str | None:
        match = next((re.search(pattern, line, re.I) for line in lines if re.search(pattern, line, re.I)), None)
        return (match.group(1).strip(" :\t") if match else None)
    subject = value(r"(?:Subject|Common Name)\s*:\s*(.+)")
    issuer = value(r"Issuer\s*:\s*(.+)")
    signed_marker = bool(re.search(r"self[\s-]*signed", output, re.I))
    self_signed = True if signed_marker else (subject.strip().lower() == issuer.strip().lower() if subject and issuer else None)
    return {"protocols": protocols,
            "certificate_subject": subject,
            "certificate_issuer": issuer,
            "certificate_self_signed": self_signed,
            "certificate_valid_from": value(r"(?:Not valid before|Valid from)\s*:\s*(.+)"),
            "certificate_valid_until": value(r"(?:Not valid after|Valid until|Expires)\s*:\s*(.+)"),
            "certificate_signature": value(r"(?:Signature Algorithm|Signature)\s*:\s*(.+)"),
            "certificate_key": value(r"(?:Public Key Algorithm|RSA Key Strength|Public Key)\s*:\s*(.+)")}


def _tls_details_from_cert(cert: TlsCertificate) -> dict | None:
    """Shape a TlsCertificate (from the TLS inventory probe) like an SSLScan summary."""
    if not cert or cert.status == "error":
        return None
    return {
        "protocols": [cert.tls_version] if cert.tls_version else [],
        "certificate_subject": cert.subject_cn or None,
        "certificate_issuer": cert.issuer or None,
        "certificate_valid_from": _dt(cert.not_before),
        "certificate_valid_until": _dt(cert.not_after),
        "certificate_signature": None,
        "certificate_key": None,
        "certificate_self_signed": bool(cert.self_signed),
        "source": f"TLS probe · {_dt(cert.collected_at)}",
    }


def _probe_certs_by_host(db: Session, hosts: list[str]) -> dict[str, TlsCertificate]:
    """Latest non-error TLS probe row per host (lowercased), preferring port 443."""
    wanted = {h.lower() for h in hosts if h}
    if not wanted:
        return {}
    rows = db.scalars(select(TlsCertificate).where(func.lower(TlsCertificate.host).in_(wanted))
                      .order_by(TlsCertificate.collected_at.asc())).all()
    out: dict[str, TlsCertificate] = {}
    for r in rows:
        if r.status == "error":
            continue
        key = (r.host or "").lower()
        prev = out.get(key)
        # Prefer 443; otherwise the most recent wins (rows are ascending by time).
        if prev is None or r.port == 443 or prev.port != 443:
            out[key] = r
    return out


def _asset_tls_summary(db: Session, asset: Asset) -> dict:
    empty = {"protocols": [], "certificate_subject": None, "certificate_issuer": None,
             "certificate_valid_from": None, "certificate_valid_until": None,
             "certificate_signature": None, "certificate_key": None,
             "certificate_self_signed": None, "source": None}
    group_ids = db.scalars(select(AssetGroupMembership.group_id).where(AssetGroupMembership.asset_id == asset.id)).all()
    if group_ids:
        artifacts = db.scalars(select(ScanArtifact).join(ScanJob, ScanJob.id == ScanArtifact.job_id)
                               .where(ScanJob.group_id.in_(group_ids), ScanArtifact.tool_name.ilike("%sslscan%"))
                               .order_by(desc(ScanArtifact.created_at)).limit(50)).all()
        host_marker = re.compile(rf"(?<![\w.-]){re.escape(asset.value)}(?![\w.-])", re.I)
        for artifact in artifacts:
            try:
                output = gzip.decompress(artifact.content_gzip).decode("utf-8", errors="replace")
            except Exception:
                continue
            artifact_target = (artifact.target or "").lower()
            target_matches = artifact_target == asset.value.lower() or artifact_target.startswith(asset.value.lower() + ":")
            if not target_matches and not host_marker.search(output):
                continue
            details = _sslscan_summary(output, asset.value if host_marker.search(output) else "")
            if any(value for key, value in details.items() if key not in {"certificate_self_signed", "source"}) or details.get("certificate_self_signed") is not None:
                details["source"] = f"SSLScan · {artifact.created_at.isoformat()}"
                return details
    # Fall back to the TLS inventory probe (tls_certificates) when no SSLScan evidence exists.
    probe = _probe_certs_by_host(db, [asset.value]).get(asset.value.lower())
    return _tls_details_from_cert(probe) or empty


def _asset_cdn_fingerprints(db: Session, asset: Asset, technologies: list[Technology]) -> list[str]:
    tokens = {"cloudflare": "Cloudflare", "cloudfront": "CloudFront", "akamai": "Akamai",
              "fastly": "Fastly", "imperva": "Imperva", "incapsula": "Imperva",
              "azure front door": "Azure Front Door", "stackpath": "StackPath", "bunny": "Bunny CDN",
              "sucuri": "Sucuri", "keycdn": "KeyCDN", "gcore": "Gcore", "vercel": "Vercel", "netlify": "Netlify"}
    detected: set[str] = set()
    for tech in technologies:
        name = f"{tech.vendor} {tech.product}".lower()
        detected.update(vendor for token, vendor in tokens.items() if token in name)
    urls = db.scalars(select(DiscoveredURL).where(DiscoveredURL.asset_id == asset.id).order_by(desc(DiscoveredURL.last_seen)).limit(50)).all()
    for row in urls:
        evidence = row.evidence if isinstance(row.evidence, dict) else {}
        headers = evidence.get("headers", {})
        if not isinstance(headers, dict):
            continue
        normalized = {str(key).lower(): str(value).lower() for key, value in headers.items()}
        raw = " ".join(normalized.keys()) + " " + " ".join(normalized.values())
        if any(key.startswith("cf-") for key in normalized) or "cloudflare" in raw: detected.add("Cloudflare")
        if any(key.startswith("x-amz-cf-") for key in normalized) or "cloudfront" in raw: detected.add("CloudFront")
        if "akamai" in raw or "x-akamai" in raw: detected.add("Akamai")
        if any(key in normalized for key in ("x-iinfo", "set-cookie")) and any(word in raw for word in ("incap_ses", "visid_incap", "imperva", "x-iinfo")): detected.add("Imperva")
        if "x-azure-ref" in normalized or "azure front door" in raw: detected.add("Azure Front Door")
        if ("x-served-by" in normalized and "cache-" in normalized["x-served-by"]) or "fastly" in raw: detected.add("Fastly")
        if "bunny" in raw: detected.add("Bunny CDN")
    return sorted(detected)


@app.get("/api/v1/asset-groups/{group_id}/report")
def asset_group_report(group_id: int, request: Request, db: Session = Depends(get_db)):
    """ADR-style executive and technical report generated from persisted scan evidence."""
    group = _user_group(db, group_id, request)
    all_assets = db.scalars(select(Asset).join(AssetGroupMembership).where(AssetGroupMembership.group_id == group_id).order_by(Asset.value)).all()
    roots = [scope.value.lower().rstrip(".") for scope in db.scalars(select(ScopeEntry).where(ScopeEntry.group_id == group_id, ScopeEntry.status == "authorized")).all()]
    assets = [asset for asset in all_assets if any(asset.value.lower().rstrip(".") == root or asset.value.lower().rstrip(".").endswith("." + root) for root in roots)] if roots else all_assets
    asset_ids = [a.id for a in assets]
    findings = db.scalars(select(Finding).where(Finding.asset_id.in_(asset_ids)).order_by(desc(Finding.last_seen))).all() if asset_ids else []
    active_findings = [f for f in findings if f.status not in ("resolved", "false_positive", "accepted_risk")]
    severity = {key: sum(1 for f in active_findings if f.severity.lower() == key) for key in ("critical", "high", "medium", "low")}
    services = db.scalars(select(Service).where(Service.asset_id.in_(asset_ids)).order_by(Service.port)).all() if asset_ids else []
    technologies = [t for t in db.scalars(select(Technology).where(Technology.asset_id.in_(asset_ids))).all() if _is_displayable_technology(t.vendor, t.product, t.version)] if asset_ids else []
    urls = db.scalars(select(DiscoveredURL).where(DiscoveredURL.asset_id.in_(asset_ids))).all() if asset_ids else []
    ports = {}
    for svc in services:
        key = f":{svc.port}"
        ports[key] = ports.get(key, 0) + 1
    tls_ports = {443, 465, 636, 853, 8443, 9443}
    tls_hosts: set[int] = set()
    tls_port_hosts = {svc.asset_id for svc in services if svc.port in tls_ports}
    tls_evidence: dict[int, str] = {}
    for url in urls:
        parsed = urlsplit(url.url)
        if parsed.scheme.lower() == "https" and url.status_code is not None:
            tls_hosts.add(url.asset_id)
            tls_evidence.setdefault(url.asset_id, f"HTTPS response recorded: {parsed.hostname or url.url}")
    for svc in services:
        service_fingerprint = f"{svc.service_name or ''} {svc.product or ''} {svc.version or ''}".lower()
        if any(token in service_fingerprint for token in ("https", "ssl", "tls")):
            tls_hosts.add(svc.asset_id)
            tls_evidence.setdefault(svc.asset_id, f"Service fingerprint: {svc.service_name or svc.product}")
    for tech in technologies:
        fingerprint = f"{tech.vendor} {tech.product} {tech.version}".lower()
        if "ssl" in fingerprint or "tls" in fingerprint:
            tls_hosts.add(tech.asset_id)
            tls_evidence.setdefault(tech.asset_id, f"Technology fingerprint: {tech.vendor} {tech.product}".strip())
    cdn_tokens = ("cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "imperva", "azure front door", "stackpath", "bunny", "sucuri", "keycdn", "gcore", "vercel", "netlify")
    cdn_by_asset: dict[int, set[str]] = {}
    for tech in technologies:
        fingerprint = f"{tech.vendor} {tech.product}".lower()
        match = next((token.title() for token in cdn_tokens if token in fingerprint), None)
        if match:
            cdn_by_asset.setdefault(tech.asset_id, set()).add(match)
    for url in urls:
        evidence = url.evidence if isinstance(url.evidence, dict) else {}
        headers = evidence.get("headers", {})
        headers = {str(k).lower(): str(v).lower() for k, v in headers.items()} if isinstance(headers, dict) else {}
        raw = " ".join(headers.values()) + " " + " ".join(headers.keys())
        fingerprints = []
        if any(k.startswith("cf-") for k in headers) or "cloudflare" in raw: fingerprints.append("Cloudflare")
        if any(k.startswith("x-amz-cf-") for k in headers) or "cloudfront" in raw: fingerprints.append("CloudFront")
        if any(token in raw for token in ("akamai", "x-akamai", "akamai-grn")): fingerprints.append("Akamai")
        if any(token in raw for token in ("x-iinfo", "incap_ses", "visid_incap", "imperva")): fingerprints.append("Imperva")
        if "x-azure-ref" in headers or "azure front door" in raw: fingerprints.append("Azure Front Door")
        if "x-served-by" in headers and "cache-" in headers["x-served-by"] or "fastly" in raw: fingerprints.append("Fastly")
        if "bunny" in raw: fingerprints.append("Bunny CDN")
        for vendor in fingerprints: cdn_by_asset.setdefault(url.asset_id, set()).add(vendor)
    cdn_hosts = set(cdn_by_asset)
    tls_details_by_asset: dict[int, dict] = {}
    group_jobs = db.scalars(select(ScanJob.id).where(ScanJob.group_id == group_id)).all()
    if group_jobs:
        artifacts = db.scalars(select(ScanArtifact).where(ScanArtifact.job_id.in_(group_jobs), ScanArtifact.tool_name.ilike("%sslscan%"))
                               .order_by(desc(ScanArtifact.created_at))).all()
        for artifact in artifacts:
            try:
                output = gzip.decompress(artifact.content_gzip).decode("utf-8", errors="replace")
            except Exception:
                continue
            target = artifact.target.lower()
            for asset in assets:
                if asset.id not in tls_details_by_asset and (asset.value.lower() in output.lower() or asset.value.lower() in target):
                    parsed_tls = _sslscan_summary(output, asset.value)
                    if any(parsed_tls.values()):
                        tls_details_by_asset[asset.id] = parsed_tls
    # Fall back to the TLS inventory probe (tls_certificates) for hosts without SSLScan evidence.
    probe_certs = _probe_certs_by_host(db, [a.value for a in assets])
    for asset in assets:
        cert = probe_certs.get(asset.value.lower())
        if not cert:
            continue
        tls_hosts.add(asset.id)
        tls_evidence.setdefault(asset.id, f"TLS certificate collected · {cert.status}")
        if asset.id not in tls_details_by_asset:
            details = _tls_details_from_cert(cert)
            if details:
                tls_details_by_asset[asset.id] = details
    tech_names: dict[str, str] = {}
    for t in technologies:
        key = _technology_key(t.product) if t.product else ""
        if not key:
            continue
        label = f"{_canonical_technology_name(t.product)} {t.version or ''}".strip()
        if len(label) > len(tech_names.get(key, "")):
            tech_names[key] = label
    tech_unique = sorted(tech_names.values(), key=str.lower)
    hosts = []
    for asset in assets:
        host_findings = [f for f in active_findings if f.asset_id == asset.id]
        highest = next((sev for sev in ("critical", "high", "medium", "low") if any(f.severity.lower() == sev for f in host_findings)), "—")
        host_services = [x for x in services if x.asset_id == asset.id]
        host_tech = [x for x in technologies if x.asset_id == asset.id]
        host_tech_dedup = _dedupe_technologies([{"vendor": x.vendor, "product": x.product, "version": x.version, "category": _technology_category(x), "confidence": x.confidence, "source": (x.evidence or {}).get("source", "unknown")} for x in host_tech], {x.service_name for x in host_services})
        matched_root = next((root for root in roots if asset.value.lower().rstrip(".") == root or asset.value.lower().rstrip(".").endswith("." + root)), "—")
        hosts.append({"id": asset.id, "hostname": asset.value, "root_domain": matched_root, "title": asset.title, "http_status": asset.http_status,
            "status": asset.status, "alive": asset.status == "http_live" and asset.http_status is not None and 200 <= asset.http_status < 400,
            "ports": sorted({x.port for x in host_services}), "port_labels": [f"{x.port}/{x.protocol}" for x in host_services],
            "technologies": host_tech_dedup,
            "technology_stack": ", ".join(f"{x['product']} {x.get('version') or ''}".strip() for x in host_tech_dedup),
            "tls": asset.id in tls_hosts,
            "tls_status": "verified" if asset.id in tls_hosts else "port_open_unverified" if asset.id in tls_port_hosts else "not_observed",
            "tls_evidence": tls_evidence.get(asset.id, "TLS-associated port open; handshake not verified" if asset.id in tls_port_hosts else None),
            "tls_details": tls_details_by_asset.get(asset.id, {"protocols": [], "certificate_subject": None, "certificate_issuer": None, "certificate_valid_from": None, "certificate_valid_until": None, "certificate_signature": None, "certificate_key": None, "certificate_self_signed": None, "source": None}),
            "cdn_fingerprints": sorted(cdn_by_asset.get(asset.id, set())),
            "missing_http_security_headers": [h.header_name for h in db.scalars(select(HttpSecurityHeader).where(HttpSecurityHeader.asset_id == asset.id, HttpSecurityHeader.present.is_(False))).all()],
            "vulnerability_count": len(host_findings), "grade": highest})
    alive_count = sum(1 for x in hosts if x["alive"] and next((a.asset_type != "root_domain" for a in assets if a.id == x["id"]), True))
    incidents = db.scalar(select(func.count(Incident.id)).where(Incident.status.notin_(["closed"]))) or 0
    return {"group": _group_dict(db, group), "summary": {
        "assets": len(assets), "alive_subdomains": alive_count, "live_2xx_3xx": alive_count,
        "tls_hosts": len(tls_hosts), "tls_ports_unverified": len(tls_port_hosts - tls_hosts), "cdn_hosts": len(cdn_hosts), "vulnerable_assets": len({f.asset_id for f in active_findings if f.asset_id}),
        "findings": len(active_findings), "dns_records": sum(1 for a in assets if a.dns_status == "resolved"),
        "incidents": incidents, "unique_technologies": len(tech_unique), "urls": len(urls), "directories": sum(1 for u in urls if u.source in ("dirsearch", "ffuf") and not is_nested_below_file_path(u.url)),
        "severity": severity, "ports": dict(sorted(ports.items(), key=lambda item: int(item[0][1:]))),
        "technologies": tech_unique, "technology_categories": TECHNOLOGY_CATEGORIES}, "domains": [_rdap_domain_summary(root) for root in roots], "hosts": hosts}


@app.get("/api/v1/asset-groups/{group_id}/urls")
def group_urls(group_id: int, request: Request, q: str = "", source: str = "", extension: str = "", db: Session = Depends(get_db)):
    _user_group(db, group_id, request)
    stmt = select(DiscoveredURL, Asset).join(Asset, DiscoveredURL.asset_id == Asset.id).join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id).where(AssetGroupMembership.group_id == group_id)
    if q:
        stmt = stmt.where(DiscoveredURL.url.ilike(f"%{q}%"))
    if source:
        stmt = stmt.where(DiscoveredURL.source == source)
    rows = db.execute(stmt.order_by(desc(DiscoveredURL.last_seen))).all()
    # Content discovery tools can report every guessed path as a hit when the
    # server serves the same catch-all page for unknown URLs. Compare recorded
    # response lengths with each origin's crawled root response and hide exact
    # matches from the Directories view.
    root_stmt = select(DiscoveredURL).join(Asset, DiscoveredURL.asset_id == Asset.id).join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id).where(
        AssetGroupMembership.group_id == group_id,
        DiscoveredURL.source.in_(["httpx", "curl"]),
    )
    if source in ("dirsearch", "ffuf"):
        root_rows = db.scalars(root_stmt).all()
    else:
        root_rows = []

    def recorded_content_length(row: DiscoveredURL) -> int | None:
        evidence = row.evidence if isinstance(row.evidence, dict) else {}
        response = evidence.get("response") if isinstance(evidence.get("response"), dict) else {}
        candidates = [response.get("content_length")]
        headers = evidence.get("headers") if isinstance(evidence.get("headers"), dict) else {}
        candidates.append(next((v for k, v in headers.items() if str(k).lower() == "content-length"), None))
        for tool_name in ("httpx", "curl", "dirsearch", "ffuf"):
            item = evidence.get(tool_name) if isinstance(evidence.get(tool_name), dict) else {}
            raw = item.get("raw") if isinstance(item.get("raw"), dict) else item
            candidates.extend([raw.get("content_length"), raw.get("content-length"), raw.get("length")])
            raw_headers = raw.get("header") if isinstance(raw.get("header"), dict) else raw.get("headers") if isinstance(raw.get("headers"), dict) else {}
            candidates.append(next((v for k, v in raw_headers.items() if str(k).lower() == "content-length"), None))
        for value in candidates:
            try:
                if value is not None and str(value).strip() != "":
                    return int(value)
            except (TypeError, ValueError):
                continue
        return None

    root_lengths: dict[tuple[str, str], set[int]] = {}
    if root_rows:
        for root_row in root_rows:
            parts = urlsplit(root_row.url)
            if parts.path not in ("", "/"):
                continue
            length = recorded_content_length(root_row)
            if length is not None:
                root_lengths.setdefault((parts.scheme.lower(), parts.netloc.lower()), set()).add(length)
    accepted_discovery_codes = {200, 301, 403}
    js_extensions = {"js", "mjs", "cjs", "map"}

    def extension_of(row: DiscoveredURL) -> str:
        path = urlsplit(row.url).path
        filename = path.rsplit("/", 1)[-1].rsplit(".", 1)
        return filename[-1].lower() if len(filename) == 2 else ""

    def is_javascript_file(row: DiscoveredURL) -> bool:
        return extension_of(row) in js_extensions

    def is_json_file(row: DiscoveredURL) -> bool:
        return extension_of(row) == "json"

    if extension.lower() == "js":
        rows = [(row, asset) for row, asset in rows if is_javascript_file(row)]
    elif extension.lower() == "json":
        rows = [(row, asset) for row, asset in rows if is_json_file(row)]
    else:
        rows = [
            (row, asset) for row, asset in rows
            if row.source not in ("katana", "dirsearch", "ffuf")
            or row.status_code in accepted_discovery_codes
            or (row.source == "katana" and (is_javascript_file(row) or is_json_file(row)))
        ]
        rows = [
            (row, asset) for row, asset in rows
            if row.source not in ("dirsearch", "ffuf")
            or (not is_nested_below_file_path(row.url)
                and recorded_content_length(row) not in root_lengths.get((urlsplit(row.url).scheme.lower(), urlsplit(row.url).netloc.lower()), set()))
        ]
    return [{"id": row.id, "url": row.url, "asset": asset.value, "source": row.source, "method": row.method, "status_code": row.status_code, "content_type": row.content_type, "first_seen": _dt(row.first_seen), "last_seen": _dt(row.last_seen)} for row, asset in rows]


class UrlDownloadRequest(BaseModel):
    url_ids: list[int] = Field(min_length=1, max_length=200)


@app.post("/api/v1/asset-groups/{group_id}/urls/download")
def group_urls_download(group_id: int, payload: UrlDownloadRequest, request: Request, db: Session = Depends(get_db)):
    """Fetch crawled resources server-side, only from the group's authorized scope.

    One file returns the raw resource; several return a ZIP that includes a
    manifest of duplicates, skipped and failed URLs.
    """
    _user_group(db, group_id, request)
    try:
        filename, media_type, body, manifest = download_group_urls(db, group_id, payload.url_ids)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    principal = getattr(request.state, "principal", {}) or {}
    db.add(ActivityLog(actor=principal.get("username", "operator"), action="urls_downloaded", resource_type="asset_group", resource_id=str(group_id), details={"requested": len(payload.url_ids), "downloaded": manifest["downloaded"], "failed": len(manifest["failed"]), "skipped": len(manifest["skipped"])}))
    db.commit()
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-ASM-Downloaded": str(manifest["downloaded"]),
        "X-ASM-Failed": str(len(manifest["failed"])),
        "X-ASM-Skipped": str(len(manifest["skipped"])),
        "Access-Control-Expose-Headers": "Content-Disposition, X-ASM-Downloaded, X-ASM-Failed, X-ASM-Skipped",
    }
    return Response(content=body, media_type=media_type, headers=headers)


@app.get("/api/v1/asset-groups/{group_id}/findings")
def group_findings(group_id: int, request: Request, severity: str = "", status: str = "", db: Session = Depends(get_db)):
    _user_group(db, group_id, request)
    stmt = (
        select(Finding)
        .join(Asset, Finding.asset_id == Asset.id)
        .join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
        .where(AssetGroupMembership.group_id == group_id)
    )
    if severity:
        stmt = stmt.where(Finding.severity == severity.lower())
    if status:
        stmt = stmt.where(Finding.status == status)
    rows = db.scalars(stmt.order_by(desc(Finding.last_seen)).limit(1000)).all()
    return [_finding_dict(db, row) for row in rows]


@app.get("/api/v1/asset-groups/{group_id}/findings-summary")
def group_findings_summary(group_id: int, request: Request, db: Session = Depends(get_db)):
    group = _user_group(db, group_id, request)
    base = (select(Finding).join(Asset, Finding.asset_id == Asset.id)
            .join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
            .where(AssetGroupMembership.group_id == group_id,
                   Finding.status.notin_(["resolved", "false_positive", "accepted_risk"])))
    counts = db.execute(select(Finding.severity, func.count(Finding.id)).join(Asset, Finding.asset_id == Asset.id)
                        .join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
                        .where(AssetGroupMembership.group_id == group_id,
                               Finding.status.notin_(["resolved", "false_positive", "accepted_risk"]))
                        .group_by(Finding.severity)).all()
    affected_assets = db.scalar(select(func.count(func.distinct(Finding.asset_id))).select_from(Finding)
                                .join(Asset, Finding.asset_id == Asset.id)
                                .join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
                                .where(AssetGroupMembership.group_id == group_id,
                                       Finding.status.notin_(["resolved", "false_positive", "accepted_risk"]))) or 0
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    total_assets = db.scalar(select(func.count(func.distinct(AssetGroupMembership.asset_id))).where(AssetGroupMembership.group_id == group_id)) or 0
    severity = {name: int(count) for name, count in counts}
    return {"active_findings": int(total), "affected_assets": int(affected_assets),
            "severity": severity, "clean_assets": max(0, int(total_assets) - int(affected_assets)),
            "total_assets": int(total_assets), "critical_high": severity.get("critical", 0) + severity.get("high", 0)}


@app.post("/api/v1/assets/{asset_id}/technologies", status_code=201)
def add_asset_technology(asset_id: int, payload: TechnologyCreate, db: Session = Depends(get_db)):
    asset = db.get(Asset, asset_id)
    if not asset: raise HTTPException(404, "Asset not found")
    existing = db.scalar(select(Technology).where(Technology.asset_id == asset.id, Technology.vendor == payload.vendor, Technology.product == payload.product, Technology.version == payload.version))
    if existing:
        existing.confidence = payload.confidence
        existing.evidence = {"source": "manual", "note": payload.evidence_note}
        row = existing
    else:
        row = Technology(asset_id=asset.id, vendor=payload.vendor, product=payload.product, version=payload.version, confidence=payload.confidence, evidence={"source": "manual", "note": payload.evidence_note})
        db.add(row)
    db.add(ActivityLog(actor="operator", action="asset_technology_added", resource_type="asset", resource_id=str(asset.id), details={"vendor": payload.vendor, "product": payload.product, "version": payload.version}))
    db.commit(); db.refresh(row)
    return {"id": row.id, "asset_id": asset.id, "vendor": row.vendor, "product": row.product, "version": row.version, "confidence": row.confidence, "evidence": row.evidence}


@app.get("/api/v1/assets")
def list_assets(q: str = "", status: str = "", db: Session = Depends(get_db)):
    stmt = select(Asset)
    if q: stmt = stmt.where(Asset.value.ilike(f"%{q}%"))
    if status: stmt = stmt.where(Asset.status == status)
    return [_asset_dict(db, a) for a in db.scalars(stmt.order_by(desc(Asset.last_seen)).limit(500)).all()]


@app.get("/api/v1/assets/{asset_id}")
def get_asset(asset_id: int, db: Session = Depends(get_db)):
    asset = db.get(Asset, asset_id)
    if not asset: raise HTTPException(404, "Asset not found")
    detail = _asset_dict(db, asset)
    detail["tls_details"] = _asset_tls_summary(db, asset)
    detail["cdn_fingerprints"] = _asset_cdn_fingerprints(db, asset, db.scalars(select(Technology).where(Technology.asset_id == asset.id)).all())
    detail["cdn_detected"] = bool(detail["cdn_fingerprints"])
    detail["tls_status"] = "verified" if detail["tls_details"].get("source") or db.scalar(select(DiscoveredURL.id).where(DiscoveredURL.asset_id == asset.id, DiscoveredURL.url.ilike("https://%")).limit(1)) else "not_observed"
    detail["tls_server"] = asset.web_server or next((service.product for service in db.scalars(select(Service).where(Service.asset_id == asset.id, Service.product != "").order_by(Service.port)).all() if service.port in {443, 8443}), "")
    detail["services"] = [{"port": s.port, "protocol": s.protocol, "service_name": s.service_name, "product": s.product, "version": s.version, "observed_at": _dt(s.observed_at)} for s in db.scalars(select(Service).where(Service.asset_id == asset.id).order_by(Service.port)).all()]
    detail["findings"] = [_finding_dict(db, f) for f in db.scalars(select(Finding).where(Finding.asset_id == asset.id).order_by(desc(Finding.last_seen))).all()]
    return detail


@app.get("/api/v1/tools")
def list_tools():
    import shutil
    result = []
    for item in TOOL_CATALOG:
        row = {**item, "installed": bool(shutil.which(item["binary"]))}
        result.append(row)
    return result


@app.get("/api/v1/scans")
def list_scans(request: Request, db: Session = Depends(get_db)):
    username = _principal(request).get("username", "local-operator")
    rows = db.scalars(select(ScanJob).where(ScanJob.requested_by == username).order_by(desc(ScanJob.created_at)).limit(100)).all()
    return [{"id": j.id, "job_type": j.job_type, "tool_name": j.tool_name, "group_id": j.group_id, "target": j.target, "status": j.status, "requested_by": j.requested_by, "parameters": j.parameters, "result_summary": j.result_summary, "error_message": j.error_message, "started_at": _dt(j.started_at), "finished_at": _dt(j.finished_at), "created_at": _dt(j.created_at)} for j in rows]



@app.post("/api/v1/scans", status_code=202)
def create_scan(payload: JobCreate, request: Request, db: Session = Depends(get_db)):
    username = _principal(request).get("username", "local-operator")
    group = None
    target = (payload.target or "").strip()
    parameters = dict(payload.parameters or {})
    authorized_roots: list[str] = []

    if payload.group_id is not None:
        group = _user_group(db, payload.group_id, request)
        roots = get_authorized_roots(db, group.id)
        authorized_roots = roots
        if not roots:
            raise HTTPException(409, "This asset group has no active authorized root domain")
        if payload.job_type == "tool":
            if not payload.tool_name:
                raise HTTPException(422, "tool_name is required for individual tool execution")
            if payload.tool_name not in {x["key"] for x in TOOL_CATALOG}:
                raise HTTPException(422, "Tool is not in the approved registry")
        if payload.job_type in ("tool", "full_scan"):
            from .services.scope import assert_target_authorized
            target = target or roots[0]
            try:
                target, matched_root = assert_target_authorized(db, group.id, target)
                if payload.job_type == "full_scan":
                    authorized_roots = [matched_root]
            except ValueError as exc:
                raise HTTPException(422, str(exc))
    else:
        # Asset Groups are generated from scan history, not manually created.
        # A first Full Scan carries its approved root domain; the worker creates
        # or reuses the corresponding group when the job starts executing.
        if payload.job_type != "full_scan":
            raise HTTPException(422, "Select an existing asset group for this scan type")
        if not payload.authorized:
            raise HTTPException(403, "Confirm that you are authorized to assess this root domain")
        try:
            target = normalize_domain(target)
        except ValueError as exc:
            raise HTTPException(422, str(exc))
        parameters["authorization_confirmed"] = True
        parameters["authorization_reference"] = payload.authorization_reference.strip()
        parameters["root_domain"] = target
        authorized_roots = [target]

    if payload.job_type == "full_scan":
        raw_additional_targets = parameters.get("additional_targets", [])
        if isinstance(raw_additional_targets, str):
            raw_additional_targets = re.split(r"[\n,]+", raw_additional_targets)
        if not isinstance(raw_additional_targets, list) or len(raw_additional_targets) > 100:
            raise HTTPException(422, "Provide at most 100 additional subdomains")
        additional_targets = []
        for raw in raw_additional_targets:
            try:
                hostname = normalize_domain(str(raw))
            except ValueError as exc:
                raise HTTPException(422, f"Invalid subdomain: {raw}") from exc
            if not any(hostname != root and hostname_in_root(hostname, root) for root in authorized_roots):
                raise HTTPException(403, f"Subdomain {hostname} is outside the authorized root-domain scope")
            if hostname not in additional_targets:
                additional_targets.append(hostname)
        parameters["additional_targets"] = additional_targets

        # Reuse an existing automatically generated group where the same
        # authorized root domain has already been scanned.
        existing_scope = db.scalar(select(ScopeEntry).join(AssetGroup, AssetGroup.id == ScopeEntry.group_id).where(
            ScopeEntry.value == target,
            ScopeEntry.status == "authorized",
            AssetGroup.user_owner == username,
        ).order_by(ScopeEntry.id).limit(1))
        if existing_scope:
            group = db.get(AssetGroup, existing_scope.group_id)

    job = ScanJob(
        job_type=payload.job_type,
        tool_name=payload.tool_name or "workflow",
        group_id=group.id if group else None,
        target=target,
        parameters=parameters,
        requested_by=username,
        status="queued",
    )
    db.add(job)
    db.flush()
    db.add(ActivityLog(
        actor=username, action="scan_job_created", resource_type="scan_job",
        resource_id=str(job.id), details={
            "job_type": job.job_type, "group_id": group.id if group else None,
            "target": target, "tool": job.tool_name,
        },
    ))
    db.commit()
    db.refresh(job)
    try:
        _enqueue_scan_job(db, job)
    except Exception as exc:
        job.status = "queue_error"
        job.error_message = f"Queue unavailable: {exc}"
        db.commit()
        raise HTTPException(503, "Job queue is unavailable. Start the worker and broker services.")
    return {"id": job.id, "status": job.status, "job_type": job.job_type, "group_id": job.group_id}

@app.get("/api/v1/scans/{job_id}")
def get_scan(job_id: int, request: Request, after_log_id: int = 0, db: Session = Depends(get_db)):
    job = _user_scan(db, job_id, request)
    log_stmt = select(ScanLog).where(ScanLog.job_id == job.id)
    if after_log_id > 0:
        log_stmt = log_stmt.where(ScanLog.id > after_log_id)
    logs = db.scalars(log_stmt.order_by(ScanLog.id)).all()
    latest = db.scalar(select(ScanLog).where(ScanLog.job_id == job.id, ScanLog.level != "DEBUG").order_by(desc(ScanLog.id)).limit(1))
    stage_match = re.search(r"\[([^]]+)\]", latest.message) if latest else None
    current_stage = stage_match.group(1) if stage_match else ("workflow" if job.status == "running" else job.status)
    return {"id": job.id, "job_type": job.job_type, "tool_name": job.tool_name, "target": job.target, "status": job.status, "current_stage": current_stage, "parameters": job.parameters, "result_summary": job.result_summary, "error_message": job.error_message, "started_at": _dt(job.started_at), "finished_at": _dt(job.finished_at), "created_at": _dt(job.created_at), "logs": [{"id": l.id, "timestamp": _dt(l.timestamp), "level": l.level, "message": l.message} for l in logs]}


@app.get("/api/v1/scans/{job_id}/events")
async def scan_events(job_id: int, request: Request):
    async def event_generator():
        last_id = 0
        while True:
            if await request.is_disconnected():
                break
            db = SessionLocal()
            try:
                username = _principal(request).get("username", "local-operator")
                job = db.scalar(select(ScanJob).where(ScanJob.id == job_id, ScanJob.requested_by == username))
                if not job:
                    yield "event: error\ndata: {\"message\":\"job not found\"}\n\n"
                    break
                logs = db.scalars(select(ScanLog).where(ScanLog.job_id == job_id, ScanLog.id > last_id).order_by(ScanLog.id)).all()
                for log in logs:
                    last_id = log.id
                    payload = {"id": log.id, "timestamp": _dt(log.timestamp), "level": log.level, "message": log.message}
                    import json
                    yield f"id: {log.id}\nevent: log\ndata: {json.dumps(payload)}\n\n"
                yield f"event: status\ndata: {{\"status\":\"{job.status}\"}}\n\n"
                if job.status in ("completed", "failed", "cancelled", "queue_error"):
                    break
            finally:
                db.close()
            import asyncio
            await asyncio.sleep(1)
    return StreamingResponse(event_generator(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/v1/scans/{job_id}/artifacts")
def list_scan_artifacts(job_id: int, request: Request, db: Session = Depends(get_db)):
    _user_scan(db, job_id, request)
    rows = db.scalars(select(ScanArtifact).where(ScanArtifact.job_id == job_id).order_by(ScanArtifact.id)).all()
    return [{"id": row.id, "job_id": row.job_id, "tool_name": row.tool_name, "target": row.target,
             "sha256": row.sha256, "content_type": row.content_type,
             "original_size": row.original_size, "compressed_size": row.compressed_size,
             "created_at": _dt(row.created_at)} for row in rows]


@app.get("/api/v1/scans/{job_id}/artifacts/{artifact_id}")
def get_scan_artifact(job_id: int, artifact_id: int, request: Request, db: Session = Depends(get_db)):
    _user_scan(db, job_id, request)
    row = db.scalar(select(ScanArtifact).where(ScanArtifact.id == artifact_id, ScanArtifact.job_id == job_id))
    if not row:
        raise HTTPException(404, "Scan artifact not found")
    try:
        raw = gzip.decompress(row.content_gzip)
    except (OSError, EOFError):
        raise HTTPException(500, "Stored artifact could not be decompressed")
    return Response(content=raw, media_type=row.content_type, headers={
        "Content-Disposition": f'attachment; filename="scan-{job_id}-{row.tool_name}-{row.id}.txt"',
        "X-Content-SHA256": row.sha256,
    })


def _expire_risk_acceptances(db: Session) -> int:
    """Reopen findings whose time-bounded risk acceptance has lapsed."""
    now = datetime.now(timezone.utc)
    expired = db.scalars(select(Finding).where(Finding.status == "accepted_risk", Finding.risk_valid_until.is_not(None), Finding.risk_valid_until < now)).all()
    for f in expired:
        f.status = "reopened"
        db.add(ActivityLog(actor="system", action="risk_acceptance_expired", resource_type="finding", resource_id=str(f.id), details={"was_accepted_by": f.risk_accepted_by, "expired_at": _dt(f.risk_valid_until)}))
    if expired:
        db.commit()
    return len(expired)


@app.get("/api/v1/findings")
def list_findings(q: str = "", severity: str = "", status: str = "", db: Session = Depends(get_db)):
    _expire_risk_acceptances(db)
    stmt = select(Finding)
    if q: stmt = stmt.where(Finding.title.ilike(f"%{q}%"))
    if severity: stmt = stmt.where(Finding.severity == severity)
    if status: stmt = stmt.where(Finding.status == status)
    rows = db.scalars(stmt.order_by(desc(Finding.last_seen)).limit(1000)).all()
    return [_finding_dict(db, f) for f in rows]


@app.get("/api/v1/findings/{finding_id}")
def get_finding(finding_id: int, db: Session = Depends(get_db)):
    row = db.get(Finding, finding_id)
    if not row:
        raise HTTPException(404, "Finding not found")
    return _finding_dict(db, row)


@app.patch("/api/v1/findings/{finding_id}")
def update_finding(finding_id: int, payload: FindingUpdate, request: Request, db: Session = Depends(get_db)):
    row = db.get(Finding, finding_id)
    if not row: raise HTTPException(404, "Finding not found")
    actor = _principal(request).get("username", "operator")
    details = {"status": payload.status}
    if payload.status == "accepted_risk":
        if not (payload.risk_reason or "").strip():
            raise HTTPException(422, "A justification is required to accept this risk")
        valid_until = None
        if payload.risk_valid_until:
            try:
                raw = payload.risk_valid_until.strip()
                valid_until = datetime.fromisoformat(raw if "T" in raw else raw + "T23:59:59+00:00")
                if valid_until.tzinfo is None:
                    valid_until = valid_until.replace(tzinfo=timezone.utc)
            except ValueError:
                raise HTTPException(422, "risk_valid_until must be an ISO date (YYYY-MM-DD)")
            if valid_until <= datetime.now(timezone.utc):
                raise HTTPException(422, "The acceptance expiry must be in the future")
        row.risk_reason = payload.risk_reason.strip()
        row.risk_accepted_by = actor
        row.risk_accepted_at = datetime.now(timezone.utc)
        row.risk_valid_until = valid_until
        details.update({"reason": row.risk_reason, "valid_until": _dt(valid_until), "accepted_by": actor})
    else:
        # Leaving accepted_risk clears the acceptance metadata.
        if row.status == "accepted_risk":
            row.risk_reason = ""; row.risk_accepted_by = ""; row.risk_accepted_at = None; row.risk_valid_until = None
    if payload.status == "resolved" and row.resolved_at is None:
        row.resolved_at = datetime.now(timezone.utc)
    elif payload.status not in ("resolved",):
        row.resolved_at = None
    row.status = payload.status
    db.add(ActivityLog(actor=actor, action="finding_status_changed", resource_type="finding", resource_id=str(row.id), details=details))
    db.commit()
    return _finding_dict(db, row)


@app.get("/api/v1/vulnerabilities")
def vulnerabilities_from_scans(
    q: str = "",
    severity: str = "",
    status: str = "",
    kev: bool | None = None,
    db: Session = Depends(get_db),
):
    """Return CVEs actually detected by a scanner, not the global CVE catalog."""
    return list_detected_vulnerabilities(db, q=q, severity=severity, status=status, kev=kev)


@app.post("/api/v1/vulnerabilities/rebuild")
def rebuild_vulnerabilities(request: Request, group_id: int | None = None, db: Session = Depends(get_db)):
    """Re-derive CVEs from Asset Group Services + Technologies (synchronous)."""
    if group_id is not None:
        _user_group(db, group_id, request)
    else:
        raise HTTPException(422, "group_id is required to rebuild vulnerabilities for your Asset Group")
    result = correlate_inventory(db, group_id=group_id)
    db.add(ActivityLog(actor=_principal(request).get("username", "operator"), action="vulnerabilities_rebuilt", resource_type="asset_group" if group_id else "workspace", resource_id=str(group_id or ""), details={k: v for k, v in result.items() if k != "products"}))
    db.commit()
    return result


class NotificationChannelIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    channel_type: Literal["webhook", "slack", "email"] = "webhook"
    target: str = Field(default="", max_length=2000)
    events: list[str] = Field(default_factory=list)
    config: dict = Field(default_factory=dict)
    enabled: bool = True


def _channel_dict(c: NotificationChannel) -> dict:
    cfg = dict(c.config or {})
    if cfg.get("smtp_password"):
        cfg["smtp_password"] = "***set***"  # never expose stored secret
    return {
        "id": c.id, "name": c.name, "channel_type": c.channel_type, "target": c.target,
        "events": c.events or [], "config": cfg, "enabled": c.enabled,
        "last_used_at": _dt(c.last_used_at), "last_status": c.last_status,
    }


@app.get("/api/v1/notifications/events")
def notification_events():
    from .services.notifications import EVENT_LABELS
    return [{"key": k, "label": v} for k, v in EVENT_LABELS.items() if k != "test"]


@app.get("/api/v1/notifications/channels")
def list_notification_channels(request: Request, db: Session = Depends(get_db)):
    if _principal(request).get("role") != "admin":
        raise HTTPException(403, "Notification settings require the Admin role")
    rows = db.scalars(select(NotificationChannel).order_by(NotificationChannel.id)).all()
    return [_channel_dict(c) for c in rows]


@app.post("/api/v1/notifications/channels", status_code=201)
def create_notification_channel(payload: NotificationChannelIn, request: Request, db: Session = Depends(get_db)):
    if _principal(request).get("role") != "admin":
        raise HTTPException(403, "Notification settings require the Admin role")
    c = NotificationChannel(
        name=payload.name, channel_type=payload.channel_type, target=payload.target.strip(),
        events=payload.events, config=payload.config, enabled=payload.enabled,
    )
    db.add(c)
    db.add(ActivityLog(actor=_principal(request).get("username", "admin"), action="notification_channel_created", resource_type="notification_channel", resource_id="", details={"name": c.name, "type": c.channel_type}))
    db.commit()
    return _channel_dict(c)


@app.put("/api/v1/notifications/channels/{channel_id}")
def update_notification_channel(channel_id: int, payload: NotificationChannelIn, request: Request, db: Session = Depends(get_db)):
    if _principal(request).get("role") != "admin":
        raise HTTPException(403, "Notification settings require the Admin role")
    c = db.get(NotificationChannel, channel_id)
    if not c:
        raise HTTPException(404, "Channel not found")
    new_cfg = dict(payload.config or {})
    # Preserve the stored SMTP password when the client sends the masked/empty value.
    if new_cfg.get("smtp_password") in (None, "", "***set***"):
        if (c.config or {}).get("smtp_password"):
            new_cfg["smtp_password"] = c.config["smtp_password"]
        else:
            new_cfg.pop("smtp_password", None)
    c.name = payload.name
    c.channel_type = payload.channel_type
    c.target = payload.target.strip()
    c.events = payload.events
    c.config = new_cfg
    c.enabled = payload.enabled
    db.commit()
    return _channel_dict(c)


@app.delete("/api/v1/notifications/channels/{channel_id}", status_code=204)
def delete_notification_channel(channel_id: int, request: Request, db: Session = Depends(get_db)):
    if _principal(request).get("role") != "admin":
        raise HTTPException(403, "Notification settings require the Admin role")
    c = db.get(NotificationChannel, channel_id)
    if c:
        db.delete(c)
        db.commit()
    return Response(status_code=204)


@app.post("/api/v1/notifications/channels/{channel_id}/test")
def test_notification_channel(channel_id: int, request: Request, db: Session = Depends(get_db)):
    if _principal(request).get("role") != "admin":
        raise HTTPException(403, "Notification settings require the Admin role")
    c = db.get(NotificationChannel, channel_id)
    if not c:
        raise HTTPException(404, "Channel not found")
    from .services.notifications import send_test
    ok, detail = send_test(db, c)
    return {"ok": ok, "detail": detail}


@app.get("/api/v1/notifications/logs")
def list_notification_logs(request: Request, limit: int = 100, db: Session = Depends(get_db)):
    if _principal(request).get("role") != "admin":
        raise HTTPException(403, "Notification settings require the Admin role")
    rows = db.scalars(select(NotificationLog).order_by(desc(NotificationLog.created_at)).limit(min(limit, 500))).all()
    return [
        {"id": r.id, "channel_name": r.channel_name, "event_type": r.event_type,
         "title": r.title, "status": r.status, "detail": r.detail, "created_at": _dt(r.created_at)}
        for r in rows
    ]


@app.post("/api/v1/cve-replay")
def cve_replay_run(request: Request, db: Session = Depends(get_db)):
    """Re-correlate existing inventory with the catalogue to surface newly-published CVEs."""
    if _principal(request).get("role") not in {"admin", "analyst", "network_operator"}:
        raise HTTPException(403, "CVE replay requires the Analyst, Network Operator or Admin role")
    from .services.cve_replay import replay_cve_matches
    result = replay_cve_matches(db)
    run = CveReplayRun(
        triggered_by=_principal(request).get("username", "operator"),
        summary=result["summary"],
        new_cves=result["new_cves"][:500],
    )
    db.add(run)
    db.add(ActivityLog(actor=run.triggered_by, action="cve_replay", resource_type="workspace", resource_id="", details=result["summary"]))
    db.commit()
    _dispatch_replay_alerts(db, result)
    return result


def _dispatch_replay_alerts(db: Session, result: dict) -> None:
    """Fire KEV / critical-CVE notifications for a replay result (best-effort)."""
    try:
        from .services.notifications import dispatch_event
        summary = result.get("summary", {})
        new = result.get("new_cves", [])
        kev_items = [x for x in new if x.get("is_kev")]
        if kev_items:
            dispatch_event(db, "new_kev", f"{len(kev_items)} new CISA KEV CVE(s) on your inventory",
                           f"Replay found {summary.get('new_unique_cves', 0)} new CVEs; {len(kev_items)} are CISA KEV.", kev_items)
        crit_items = [x for x in new if x.get("severity") == "critical" and not x.get("is_kev")]
        if crit_items:
            dispatch_event(db, "new_critical_cve", f"{len(crit_items)} new critical CVE(s) on your inventory",
                           f"Replay found {len(crit_items)} new critical-severity CVEs on known assets.", crit_items)
    except Exception:
        pass


@app.get("/api/v1/cve-replay")
def cve_replay_latest(db: Session = Depends(get_db)):
    """Latest replay result (so the UI shows new CVEs without re-running)."""
    run = db.scalar(select(CveReplayRun).order_by(desc(CveReplayRun.ran_at)).limit(1))
    if not run:
        return {"summary": None, "new_cves": [], "last_runs": []}
    recent = db.scalars(select(CveReplayRun).order_by(desc(CveReplayRun.ran_at)).limit(10)).all()
    return {
        "summary": run.summary,
        "new_cves": run.new_cves or [],
        "last_runs": [
            {"id": r.id, "ran_at": _dt(r.ran_at), "triggered_by": r.triggered_by,
             "new_matches": (r.summary or {}).get("new_matches", 0),
             "new_unique_cves": (r.summary or {}).get("new_unique_cves", 0),
             "new_kev": (r.summary or {}).get("new_kev", 0)}
            for r in recent
        ],
    }


@app.get("/api/v1/prioritization")
def prioritization(limit: int = 200, db: Session = Depends(get_db)):
    """Unified 'Fix these first' ranking of affected assets by computed risk score."""
    from .services.risk_scoring import compute_prioritization
    return compute_prioritization(db, limit=limit)


@app.get("/api/v1/coverage")
def coverage_dashboard(db: Session = Depends(get_db)):
    """Scan/assessment coverage across web asset groups and network scopes."""
    from .services.coverage import compute_coverage
    return compute_coverage(db)


@app.get("/api/v1/sla")
def sla_dashboard(db: Session = Depends(get_db)):
    """Remediation SLA posture across open findings."""
    _expire_risk_acceptances(db)
    open_findings = db.scalars(select(Finding).where(Finding.status.not_in(tuple(_CLOSED_STATUSES)))).all()
    by_sev: dict[str, dict] = {}
    overdue = due_soon = within = 0
    overdue_items = []
    for f in open_findings:
        sla = _finding_sla(f)
        sev = f.severity
        d = by_sev.setdefault(sev, {"total": 0, "overdue": 0})
        d["total"] += 1
        if sla["overdue"]:
            overdue += 1
            d["overdue"] += 1
            overdue_items.append({"id": f.id, "title": f.title, "severity": sev, "assignee": f.assignee,
                                  "age_days": sla["age_days"], "due_at": sla["due_at"], "ticket_url": f.ticket_url})
        elif sla["days_remaining"] is not None and sla["days_remaining"] <= 3:
            due_soon += 1
        elif sla["sla_days"]:
            within += 1
    resolved = db.scalars(select(Finding).where(Finding.status == "resolved", Finding.resolved_at.is_not(None))).all()
    ttr = [((_aware_dt(f.resolved_at) - _aware_dt(f.first_seen)).days) for f in resolved if f.resolved_at and f.first_seen]
    mttr = round(sum(ttr) / len(ttr), 1) if ttr else None
    overdue_items.sort(key=lambda x: x["age_days"], reverse=True)
    return {
        "sla_days": SLA_DAYS,
        "summary": {"open": len(open_findings), "overdue": overdue, "due_soon": due_soon,
                    "within_sla": within, "mttr_days": mttr, "resolved_count": len(resolved)},
        "by_severity": by_sev,
        "overdue_items": overdue_items[:100],
    }


class AssignIn(BaseModel):
    assignee: str = Field(default="", max_length=80)


@app.patch("/api/v1/findings/{finding_id}/assign")
def assign_finding(finding_id: int, payload: AssignIn, request: Request, db: Session = Depends(get_db)):
    row = db.get(Finding, finding_id)
    if not row:
        raise HTTPException(404, "Finding not found")
    row.assignee = payload.assignee.strip()
    db.add(ActivityLog(actor=_principal(request).get("username", "operator"), action="finding_assigned", resource_type="finding", resource_id=str(row.id), details={"assignee": row.assignee}))
    db.commit()
    return _finding_dict(db, row)


class TicketIntegrationIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    provider: Literal["webhook", "github", "jira"] = "webhook"
    config: dict = Field(default_factory=dict)
    enabled: bool = True


def _integration_dict(i: TicketIntegration) -> dict:
    cfg = dict(i.config or {})
    if cfg.get("token"):
        cfg["token"] = "***set***"
    return {"id": i.id, "name": i.name, "provider": i.provider, "config": cfg,
            "enabled": i.enabled, "last_status": i.last_status}


@app.get("/api/v1/ticketing/integrations")
def list_ticket_integrations(request: Request, db: Session = Depends(get_db)):
    if _principal(request).get("role") != "admin":
        raise HTTPException(403, "Ticketing settings require the Admin role")
    return [_integration_dict(i) for i in db.scalars(select(TicketIntegration).order_by(TicketIntegration.id)).all()]


@app.get("/api/v1/ticketing/targets")
def list_ticket_targets(request: Request, db: Session = Depends(get_db)):
    """Enabled integrations (no secrets) for the ticket-filing roles to choose from."""
    if _principal(request).get("role") not in {"admin", "analyst", "network_operator"}:
        raise HTTPException(403, "Filing tickets requires the Analyst, Network Operator or Admin role")
    rows = db.scalars(select(TicketIntegration).where(TicketIntegration.enabled.is_(True)).order_by(TicketIntegration.id)).all()
    return [{"id": i.id, "name": i.name, "provider": i.provider} for i in rows]


@app.post("/api/v1/ticketing/integrations", status_code=201)
def create_ticket_integration(payload: TicketIntegrationIn, request: Request, db: Session = Depends(get_db)):
    if _principal(request).get("role") != "admin":
        raise HTTPException(403, "Ticketing settings require the Admin role")
    i = TicketIntegration(name=payload.name, provider=payload.provider, config=payload.config, enabled=payload.enabled)
    db.add(i)
    db.commit()
    return _integration_dict(i)


@app.put("/api/v1/ticketing/integrations/{integration_id}")
def update_ticket_integration(integration_id: int, payload: TicketIntegrationIn, request: Request, db: Session = Depends(get_db)):
    if _principal(request).get("role") != "admin":
        raise HTTPException(403, "Ticketing settings require the Admin role")
    i = db.get(TicketIntegration, integration_id)
    if not i:
        raise HTTPException(404, "Integration not found")
    cfg = dict(payload.config or {})
    if cfg.get("token") in (None, "", "***set***") and (i.config or {}).get("token"):
        cfg["token"] = i.config["token"]
    i.name, i.provider, i.config, i.enabled = payload.name, payload.provider, cfg, payload.enabled
    db.commit()
    return _integration_dict(i)


@app.delete("/api/v1/ticketing/integrations/{integration_id}", status_code=204)
def delete_ticket_integration(integration_id: int, request: Request, db: Session = Depends(get_db)):
    if _principal(request).get("role") != "admin":
        raise HTTPException(403, "Ticketing settings require the Admin role")
    i = db.get(TicketIntegration, integration_id)
    if i:
        db.delete(i)
        db.commit()
    return Response(status_code=204)


WORKITEM_STATUSES = ("todo", "in_progress", "in_review", "done")
WORKITEM_TYPES = ("task", "bug", "vuln", "incident")


def _workitem_dict(w: WorkItem) -> dict:
    return {
        "id": w.id, "key": w.key, "title": w.title, "item_type": w.item_type,
        "status": w.status, "priority": w.priority, "assignee": w.assignee,
        "reporter": w.reporter, "description": w.description, "finding_id": w.finding_id,
        "external_url": w.external_url, "external_ref": w.external_ref,
        "due_date": _dt(w.due_date),
        "created_at": _dt(w.created_at), "updated_at": _dt(w.updated_at), "resolved_at": _dt(w.resolved_at),
    }


def _parse_due(val: str | None):
    if not val:
        return None
    try:
        return datetime.fromisoformat(val.replace("Z", "+00:00"))
    except ValueError:
        return None


class WorkItemIn(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    item_type: Literal["task", "bug", "vuln", "incident"] = "task"
    status: Literal["todo", "in_progress", "in_review", "done"] = "todo"
    priority: Literal["low", "medium", "high", "critical"] = "medium"
    assignee: str = Field(default="", max_length=80)
    description: str = ""
    due_date: str | None = None
    finding_id: int | None = None


class WorkItemPatch(BaseModel):
    title: str | None = Field(default=None, max_length=300)
    item_type: Literal["task", "bug", "vuln", "incident"] | None = None
    status: Literal["todo", "in_progress", "in_review", "done"] | None = None
    priority: Literal["low", "medium", "high", "critical"] | None = None
    assignee: str | None = Field(default=None, max_length=80)
    description: str | None = None
    due_date: str | None = None


def _workitem_writer(request: Request):
    if _principal(request).get("role") not in {"admin", "analyst", "network_operator"}:
        raise HTTPException(403, "Managing work items requires the Analyst, Network Operator or Admin role")


@app.get("/api/v1/workitems")
def list_workitems(request: Request, status: str | None = None, item_type: str | None = None,
                   assignee: str | None = None, q: str | None = None, db: Session = Depends(get_db)):
    stmt = select(WorkItem)
    if status:
        stmt = stmt.where(WorkItem.status == status)
    if item_type:
        stmt = stmt.where(WorkItem.item_type == item_type)
    if assignee:
        stmt = stmt.where(WorkItem.assignee == assignee)
    rows = db.scalars(stmt.order_by(WorkItem.id.desc())).all()
    if q:
        ql = q.lower()
        rows = [w for w in rows if ql in (w.title or "").lower() or ql in (w.key or "").lower()]
    items = [_workitem_dict(w) for w in rows]
    summary = {s: 0 for s in WORKITEM_STATUSES}
    for w in rows:
        if w.status in summary:
            summary[w.status] += 1
    return {"items": items, "summary": summary, "total": len(items)}


@app.post("/api/v1/workitems", status_code=201)
def create_workitem(payload: WorkItemIn, request: Request, db: Session = Depends(get_db)):
    _workitem_writer(request)
    who = _principal(request).get("username", "operator")
    w = WorkItem(title=payload.title.strip(), item_type=payload.item_type, status=payload.status,
                 priority=payload.priority, assignee=payload.assignee.strip(), reporter=who,
                 description=payload.description, finding_id=payload.finding_id,
                 due_date=_parse_due(payload.due_date))
    if payload.status == "done":
        w.resolved_at = datetime.now(timezone.utc)
    db.add(w)
    db.flush()
    w.key = f"ASM-{w.id}"
    db.add(ActivityLog(actor=who, action="workitem_created", resource_type="work_item", resource_id=str(w.id), details={"title": w.title}))
    db.commit()
    return _workitem_dict(w)


@app.patch("/api/v1/workitems/{item_id}")
def update_workitem(item_id: int, payload: WorkItemPatch, request: Request, db: Session = Depends(get_db)):
    _workitem_writer(request)
    w = db.get(WorkItem, item_id)
    if not w:
        raise HTTPException(404, "Work item not found")
    data = payload.model_dump(exclude_unset=True)
    if "title" in data and data["title"]:
        w.title = data["title"].strip()
    for f in ("item_type", "priority", "description"):
        if f in data and data[f] is not None:
            setattr(w, f, data[f])
    if "assignee" in data and data["assignee"] is not None:
        w.assignee = data["assignee"].strip()
    if "due_date" in data:
        w.due_date = _parse_due(data["due_date"])
    if "status" in data and data["status"]:
        w.status = data["status"]
        w.resolved_at = datetime.now(timezone.utc) if data["status"] == "done" else None
    db.add(ActivityLog(actor=_principal(request).get("username", "operator"), action="workitem_updated", resource_type="work_item", resource_id=str(w.id), details=data))
    db.commit()
    return _workitem_dict(w)


@app.delete("/api/v1/workitems/{item_id}", status_code=204)
def delete_workitem(item_id: int, request: Request, db: Session = Depends(get_db)):
    _workitem_writer(request)
    w = db.get(WorkItem, item_id)
    if w:
        db.delete(w)
        db.commit()
    return Response(status_code=204)


class CrawlIn(BaseModel):
    group_id: int
    target: str = ""
    depth: int = 3
    duration_seconds: int = 60


@app.post("/api/v1/crawl")
def crawl_target(payload: CrawlIn, request: Request, db: Session = Depends(get_db)):
    """On-demand Katana crawl within an authorized asset group; stores discovered URLs."""
    if _principal(request).get("role") not in {"admin", "analyst", "network_operator"}:
        raise HTTPException(403, "Crawling requires the Analyst, Network Operator or Admin role")
    group = _user_group(db, payload.group_id, request)
    roots = get_authorized_roots(db, group.id)
    if not roots:
        raise HTTPException(422, "This group has no authorized roots to crawl")
    target = (payload.target or "").strip()
    if target:
        host = urlsplit(target if "://" in target else f"https://{target}").hostname or ""
        if not any(hostname_in_root(host.lower().rstrip("."), r) for r in roots):
            raise HTTPException(403, f"Target {host} is outside this group's authorized roots")
        target_url = target if "://" in target else f"https://{target}"
    else:
        target_url = f"https://{roots[0]}"

    from .services.crawl import run_katana_crawl, katana_available
    if not katana_available():
        raise HTTPException(503, "Katana crawler is not available on this server")
    try:
        urls = run_katana_crawl(target_url, depth=payload.depth, duration_seconds=payload.duration_seconds)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, f"Crawl failed: {exc}")

    from .services.scanner import _store_url
    stored = 0
    in_scope = []
    for u in urls:
        host = (urlsplit(u).hostname or "").lower().rstrip(".")
        if not any(hostname_in_root(host, r) for r in roots):
            continue
        in_scope.append(u)
        try:
            if _store_url(db, group.id, u, source="katana-crawl"):
                stored += 1
        except Exception:  # noqa: BLE001
            pass
    db.commit()
    db.add(ActivityLog(actor=_principal(request).get("username", "operator"), action="crawl_run", resource_type="asset_group", resource_id=str(group.id), details={"target": target_url, "found": len(urls), "stored": stored}))
    db.commit()
    return {
        "target": target_url, "total": len(urls), "in_scope": len(in_scope),
        "stored": stored, "urls": in_scope[:1000],
    }


_SEV_TO_PRIORITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "informational": "low"}

# ---- VAPT reporting (ReportLab PDF) ------------------------------------------
_VAPT_SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "informational": "info", "info": "info", "unknown": "info"}


def _vapt_dir() -> str:
    d = os.path.join(settings.artifact_dir, "vapt")
    os.makedirs(d, exist_ok=True)
    return d


@app.get("/api/v1/vapt/templates")
def vapt_templates():
    import json as _json
    path = os.path.join(os.path.dirname(__file__), "services", "vapt_templates.json")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return {"templates": _json.load(fh).get("templates", [])}
    except Exception:
        return {"templates": []}


@app.get("/api/v1/vapt/prefill")
def vapt_prefill(request: Request, group_id: int | None = None, finding_ids: str | None = None, db: Session = Depends(get_db)):
    """Build draft VAPT findings from platform findings (a group or an explicit id list)."""
    stmt = select(Finding)
    if finding_ids:
        ids = [int(x) for x in finding_ids.split(",") if x.strip().isdigit()]
        stmt = stmt.where(Finding.id.in_(ids))
    elif group_id:
        stmt = (select(Finding).join(Asset, Finding.asset_id == Asset.id)
                .join(AssetGroupMembership, AssetGroupMembership.asset_id == Asset.id)
                .where(AssetGroupMembership.group_id == group_id,
                       Finding.status.notin_(["resolved", "false_positive"])))
    else:
        return {"findings": []}
    out = []
    for f in db.scalars(stmt).all():
        d = _finding_dict(db, f)
        out.append({
            "finding_id": f.id,
            "title": f.title,
            "severity": _VAPT_SEV.get(f.severity, "info"),
            "cvss": "",
            "asset": d.get("affected") or d.get("host") or "",
            "cwe": "",
            "status": "Open" if f.status not in ("resolved", "false_positive") else f.status.replace("_", " ").title(),
            "description": f.description or "",
            "impact": "",
            "steps": "",
            "recommendation": "",
            "references": "",
            "poc_images": [],
        })
    return {"findings": out}


class VaptFindingIn(BaseModel):
    finding_id: int | None = None
    title: str = ""
    severity: str = "medium"
    cvss: str = ""
    asset: str = ""
    cwe: str = ""
    status: str = "Open"
    description: str = ""
    impact: str = ""
    steps: str = ""
    recommendation: str = ""
    references: str = ""
    poc_images: list[str] = Field(default_factory=list)  # data URLs or base64


class VaptGenerateIn(BaseModel):
    title: str = ""
    meta: dict = Field(default_factory=dict)
    scope: dict = Field(default_factory=dict)
    exec_summary: str = ""
    findings: list[VaptFindingIn] = Field(default_factory=list)
    conclusion: str = ""
    tools_used: str = ""
    disclaimer: str = ""
    group_id: int | None = None
    group_name: str = ""


_VAPT_PRIORITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "low"}


class VaptWorkItemsIn(BaseModel):
    group_id: int | None = None
    findings: list[VaptFindingIn] = Field(default_factory=list)


@app.post("/api/v1/vapt/workitems")
def vapt_create_workitems(payload: VaptWorkItemsIn, request: Request, db: Session = Depends(get_db)):
    """Create internal work items from VAPT findings (linked to platform findings when known)."""
    who = _principal(request).get("username", "operator")
    if _principal(request).get("role") not in {"admin", "analyst", "network_operator"}:
        raise HTTPException(403, "Creating work items requires the Analyst, Network Operator or Admin role")
    created = []
    for f in payload.findings:
        if not (f.title or f.description):
            continue
        linked = db.get(Finding, f.finding_id) if f.finding_id else None
        if linked and linked.work_item_id and db.get(WorkItem, linked.work_item_id):
            continue  # already has a work item
        desc = f.description or ""
        if f.recommendation:
            desc += f"\n\n## Recommendation\n{f.recommendation}"
        w = WorkItem(
            title=(f.title or "VAPT finding")[:300], item_type="vuln", status="todo",
            priority=_VAPT_PRIORITY.get((f.severity or "medium").lower(), "medium"),
            assignee="", reporter=who, description=desc[:4000],
            finding_id=f.finding_id,
        )
        db.add(w)
        db.flush()
        w.key = f"ASM-{w.id}"
        if linked:
            linked.work_item_id = w.id
        created.append(w.key)
    if created:
        db.add(ActivityLog(actor=who, action="vapt_workitems_created", resource_type="vapt_report", resource_id=str(payload.group_id or ""), details={"count": len(created)}))
    db.commit()
    return {"created": len(created), "keys": created}


def _decode_poc(data_url: str, dest_dir: str, name: str) -> str | None:
    import base64 as _b64
    try:
        payload = data_url.split(",", 1)[1] if data_url.startswith("data:") else data_url
        raw = _b64.b64decode(payload)
        if len(raw) > 8 * 1024 * 1024:
            return None
        ext = ".png"
        if data_url.startswith("data:image/jpeg") or data_url.startswith("data:image/jpg"):
            ext = ".jpg"
        elif data_url.startswith("data:image/webp"):
            ext = ".webp"
        path = os.path.join(dest_dir, name + ext)
        with open(path, "wb") as fh:
            fh.write(raw)
        return path
    except Exception:
        return None


@app.post("/api/v1/vapt/generate")
def vapt_generate(payload: VaptGenerateIn, request: Request, db: Session = Depends(get_db)):
    if _principal(request).get("role") not in {"admin", "analyst", "network_operator"}:
        raise HTTPException(403, "Generating reports requires the Analyst, Network Operator or Admin role")
    import uuid as _uuid
    import shutil as _shutil
    from .services.vapt_report import generate_pdf

    session_id = _uuid.uuid4().hex[:10]
    tmp_dir = os.path.join(_vapt_dir(), f"_tmp_{session_id}")
    os.makedirs(tmp_dir, exist_ok=True)
    sev_sum: dict[str, int] = {}
    findings = []
    for i, f in enumerate(payload.findings):
        if not (f.title or f.description):
            continue
        sev = (f.severity or "info").lower()
        sev_sum[sev] = sev_sum.get(sev, 0) + 1
        poc_paths = []
        for j, img in enumerate((f.poc_images or [])[:10]):
            p = _decode_poc(img, tmp_dir, f"f{i}_poc{j}")
            if p:
                poc_paths.append(p)
        findings.append({
            "title": f.title, "severity": sev, "cvss": f.cvss, "asset": f.asset,
            "cwe": f.cwe, "status": f.status, "description": f.description,
            "impact": f.impact, "steps": f.steps, "recommendation": f.recommendation,
            "references": f.references, "poc_images": poc_paths,
        })

    meta = dict(payload.meta or {})
    meta.setdefault("report_date", datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    meta.setdefault("version", "1.0")
    if isinstance(meta.get("methodology"), str):
        meta["methodology"] = [m.strip() for m in meta["methodology"].split(",") if m.strip()]
    data = {
        "meta": meta, "exec_summary": payload.exec_summary, "scope": payload.scope or {},
        "findings": findings, "conclusion": payload.conclusion,
        "tools_used": payload.tools_used, "disclaimer": payload.disclaimer,
    }
    client = meta.get("client", "") or "ADR"
    safe = "".join(c if c.isalnum() else "_" for c in client)
    filename = f"{safe}_VAPT_Report_{session_id}.pdf"
    out_path = os.path.join(_vapt_dir(), filename)
    try:
        generate_pdf(data, out_path)
    except Exception as exc:  # noqa: BLE001
        _shutil.rmtree(tmp_dir, ignore_errors=True)
        raise HTTPException(500, f"Report generation failed: {exc}")
    _shutil.rmtree(tmp_dir, ignore_errors=True)

    rec = VaptReport(
        title=payload.title or f"{client} VAPT Report",
        client=client, project=meta.get("project", ""),
        classification=meta.get("classification", "Confidential"),
        finding_count=len(findings), severity_summary=sev_sum,
        filename=filename, file_path=out_path,
        group_id=payload.group_id, group_name=payload.group_name,
        created_by=_principal(request).get("username", "operator"),
    )
    db.add(rec)
    db.add(ActivityLog(actor=rec.created_by, action="vapt_report_generated", resource_type="vapt_report", resource_id=filename, details={"findings": len(findings), "client": client}))
    db.commit()
    return {"id": rec.id, "filename": filename, "finding_count": len(findings), "severity_summary": sev_sum}


@app.get("/api/v1/vapt/reports")
def vapt_reports(request: Request, db: Session = Depends(get_db)):
    rows = db.scalars(select(VaptReport).order_by(VaptReport.id.desc()).limit(200)).all()
    return [{
        "id": r.id, "title": r.title, "client": r.client, "project": r.project,
        "classification": r.classification, "finding_count": r.finding_count,
        "severity_summary": r.severity_summary or {}, "filename": r.filename,
        "group_id": r.group_id, "group_name": r.group_name,
        "created_by": r.created_by, "created_at": _dt(r.created_at),
    } for r in rows]


@app.get("/api/v1/vapt/reports/{report_id}/download")
def vapt_download(report_id: int, request: Request, db: Session = Depends(get_db)):
    r = db.get(VaptReport, report_id)
    if not r or not r.file_path or not os.path.exists(r.file_path):
        raise HTTPException(404, "Report file not found")
    return FileResponse(r.file_path, media_type="application/pdf", filename=r.filename)


@app.post("/api/v1/findings/{finding_id}/ticket")
def push_finding_ticket(finding_id: int, request: Request, integration_id: int | None = None,
                        mirror: bool = True, db: Session = Depends(get_db)):
    """File a ticket for a finding: always create (or reuse) an internal work item,
    and optionally mirror it to a configured external tracker (Jira/GitHub/webhook)."""
    who = _principal(request).get("username", "operator")
    if _principal(request).get("role") not in {"admin", "analyst", "network_operator"}:
        raise HTTPException(403, "Creating tickets requires the Analyst, Network Operator or Admin role")
    row = db.get(Finding, finding_id)
    if not row:
        raise HTTPException(404, "Finding not found")

    # 1) Internal work item — create once per finding, reuse if it still exists.
    work = db.get(WorkItem, row.work_item_id) if row.work_item_id else None
    if not work:
        work = WorkItem(
            title=row.title[:300],
            item_type="vuln" if (row.category or "").lower() in ("cve", "vulnerability") else "bug",
            status="todo",
            priority=_SEV_TO_PRIORITY.get(row.severity, "medium"),
            assignee=row.assignee or "",
            reporter=who,
            description=(row.description or "")[:4000],
            finding_id=row.id,
        )
        db.add(work)
        db.flush()
        work.key = f"ASM-{work.id}"
        row.work_item_id = work.id
        db.add(ActivityLog(actor=who, action="workitem_created", resource_type="work_item", resource_id=str(work.id), details={"from_finding": row.id, "key": work.key}))

    # 2) Optional external mirror.
    ext_detail = "internal only"
    integration = db.get(TicketIntegration, integration_id) if integration_id else (
        db.scalar(select(TicketIntegration).where(TicketIntegration.enabled.is_(True)).order_by(TicketIntegration.id))
        if mirror else None
    )
    if integration:
        from .services.ticketing import create_ticket
        result = create_ticket(integration, _finding_dict(db, row))
        integration.last_status = ("ok: " if result["ok"] else "error: ") + str(result.get("detail", ""))[:200]
        ext_detail = integration.provider + ": " + str(result.get("detail", ""))
        if result["ok"]:
            row.ticket_url = work.external_url = result.get("url", "")
            row.ticket_ref = work.external_ref = result.get("ref", "")
            db.add(ActivityLog(actor=who, action="finding_ticketed", resource_type="finding", resource_id=str(row.id), details={"provider": integration.provider, "ref": row.ticket_ref, "url": row.ticket_url, "work_item": work.key}))

    db.commit()
    out = _finding_dict(db, row)
    out["ticket_detail"] = ext_detail
    return out


def _aware_dt(dt):
    """Coerce a possibly naive datetime to UTC-aware for safe comparison."""
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _tls_dict(c: TlsCertificate) -> dict:
    now = datetime.now(timezone.utc)
    days = None
    if c.not_after:
        days = (_aware_dt(c.not_after) - now).days
    return {
        "id": c.id, "host": c.host, "port": c.port, "subject_cn": c.subject_cn,
        "issuer": c.issuer, "san": c.san or [], "not_after": _dt(c.not_after),
        "days_to_expiry": days, "self_signed": c.self_signed, "hostname_match": c.hostname_match,
        "tls_version": c.tls_version, "status": c.status, "error": (c.error or "")[:200],
        "collected_at": _dt(c.collected_at),
    }


@app.post("/api/v1/tls/collect")
def tls_collect(request: Request, group_id: int | None = None, db: Session = Depends(get_db)):
    if _principal(request).get("role") not in {"admin", "analyst", "network_operator"}:
        raise HTTPException(403, "TLS collection requires the Analyst, Network Operator or Admin role")
    from .services.tls_dns import collect_tls
    asset_ids = None
    if group_id is not None:
        asset_ids = db.scalars(select(AssetGroupMembership.asset_id).where(AssetGroupMembership.group_id == group_id)).all()
    result = collect_tls(db, asset_ids=asset_ids)
    db.add(ActivityLog(actor=_principal(request).get("username", "operator"), action="tls_collected", resource_type="asset_group" if group_id else "workspace", resource_id=str(group_id or ""), details=result))
    db.commit()
    return result


@app.get("/api/v1/tls")
def tls_inventory(db: Session = Depends(get_db)):
    rows = db.scalars(select(TlsCertificate).order_by(TlsCertificate.host)).all()
    order = {"expired": 0, "expiring": 1, "error": 2, "valid": 3}
    rows = sorted(rows, key=lambda r: order.get(r.status, 9))
    summary = {
        "total": len(rows),
        "expired": sum(1 for r in rows if r.status == "expired"),
        "expiring": sum(1 for r in rows if r.status == "expiring"),
        "self_signed": sum(1 for r in rows if r.self_signed),
        "mismatch": sum(1 for r in rows if not r.hostname_match and r.status not in ("error",)),
        "errors": sum(1 for r in rows if r.status == "error"),
    }
    return {"summary": summary, "certificates": [_tls_dict(r) for r in rows]}


@app.post("/api/v1/dns/collect")
def dns_collect(request: Request, db: Session = Depends(get_db)):
    if _principal(request).get("role") not in {"admin", "analyst", "network_operator"}:
        raise HTTPException(403, "DNS collection requires the Analyst, Network Operator or Admin role")
    from .services.tls_dns import collect_dns
    result = collect_dns(db)
    db.add(ActivityLog(actor=_principal(request).get("username", "operator"), action="dns_collected", resource_type="workspace", resource_id="", details=result))
    db.commit()
    return result


@app.get("/api/v1/dns")
def dns_inventory(db: Session = Depends(get_db)):
    rows = db.scalars(select(DnsRecord).order_by(DnsRecord.host)).all()
    hosts: dict[str, dict] = {}
    for r in rows:
        h = hosts.setdefault(r.host, {"host": r.host, "resolved": False, "records": [], "collected_at": _dt(r.collected_at)})
        if r.resolved and r.value:
            h["resolved"] = True
            h["records"].append({"type": r.record_type, "value": r.value})
    out = list(hosts.values())
    return {
        "summary": {"hosts": len(out), "resolved": sum(1 for h in out if h["resolved"]),
                    "dangling": sum(1 for h in out if not h["resolved"])},
        "hosts": out,
    }


@app.post("/api/v1/dns/discover")
def dns_discover(domain: str, request: Request, db: Session = Depends(get_db)):
    """Certificate-transparency subdomain discovery via crt.sh (external lookup)."""
    if _principal(request).get("role") not in {"admin", "analyst", "network_operator"}:
        raise HTTPException(403, "Discovery requires the Analyst, Network Operator or Admin role")
    from .services.tls_dns import discover_crtsh
    result = discover_crtsh(domain)
    known = set(db.scalars(select(Asset.value)).all())
    result["new"] = [s for s in result["subdomains"] if s not in known]
    db.add(ActivityLog(actor=_principal(request).get("username", "operator"), action="ct_discovery", resource_type="domain", resource_id=domain, details={"found": len(result["subdomains"]), "new": len(result["new"])}))
    db.commit()
    return result


@app.get("/api/v1/network/drift")
def network_drift(scope_id: int | None = None, limit: int = 40, db: Session = Depends(get_db)):
    """Timeline of service/device drift between consecutive network snapshots."""
    stmt = select(NetworkSnapshot)
    if scope_id is not None:
        stmt = stmt.where(NetworkSnapshot.scope_id == scope_id)
    snaps = db.scalars(stmt.order_by(NetworkSnapshot.scope_id, NetworkSnapshot.created_at)).all()
    by_scope: dict[int, list] = {}
    for s in snaps:
        by_scope.setdefault(s.scope_id, []).append(s)
    events = []
    for sid, lst in by_scope.items():
        for prev, cur in zip(lst, lst[1:]):
            b = _snapshot_devices(prev)
            t = _snapshot_devices(cur)
            new_dev = sorted(set(t) - set(b))
            gone_dev = sorted(set(b) - set(t))
            svc_added = svc_removed = 0
            svc_detail = []
            for ip in set(b) & set(t):
                bs = {f"{x.get('port')}/{x.get('protocol')}" for x in (b[ip].get("services") or [])}
                ts = {f"{x.get('port')}/{x.get('protocol')}" for x in (t[ip].get("services") or [])}
                add = sorted(ts - bs)
                rem = sorted(bs - ts)
                svc_added += len(add)
                svc_removed += len(rem)
                for p in add:
                    svc_detail.append({"ip_address": ip, "change": "opened", "service": p})
                for p in rem:
                    svc_detail.append({"ip_address": ip, "change": "closed", "service": p})
            if new_dev or gone_dev or svc_added or svc_removed:
                events.append({
                    "scope_id": sid, "at": _dt(cur.created_at),
                    "base_snapshot": prev.id, "snapshot": cur.id,
                    "new_devices": new_dev, "removed_devices": gone_dev,
                    "services_opened": svc_added, "services_closed": svc_removed,
                    "service_changes": svc_detail[:60],
                })
    events.sort(key=lambda e: e["at"] or "", reverse=True)
    summary = {
        "events": len(events),
        "services_opened": sum(e["services_opened"] for e in events),
        "services_closed": sum(e["services_closed"] for e in events),
        "devices_added": sum(len(e["new_devices"]) for e in events),
    }
    return {"summary": summary, "events": events[:limit]}


@app.get("/api/v1/scan-health")
def scan_health(db: Session = Depends(get_db)):
    """Operational health of scan jobs, schedules and intelligence feeds."""
    now = datetime.now(timezone.utc)
    w7, w30 = now - timedelta(days=7), now - timedelta(days=30)

    def _counts(since):
        rows = db.execute(
            select(ScanJob.status, func.count(ScanJob.id))
            .where(ScanJob.created_at >= since)
            .group_by(ScanJob.status)
        ).all()
        d = {s: c for s, c in rows}
        total = sum(d.values())
        done = d.get("completed", 0) + d.get("succeeded", 0)
        failed = d.get("failed", 0) + d.get("error", 0) + d.get("cancelled", 0)
        return {"total": total, "by_status": d, "completed": done, "failed": failed,
                "success_rate": round(100 * done / total) if total else None}

    running = db.scalars(select(ScanJob).where(ScanJob.status == "running").order_by(desc(ScanJob.started_at))).all()
    stuck = [j for j in running if j.started_at and _aware_dt(j.started_at) < now - timedelta(hours=3)]
    recent_failures = db.scalars(
        select(ScanJob).where(ScanJob.status.in_(("failed", "error"))).order_by(desc(ScanJob.created_at)).limit(10)
    ).all()

    schedules = db.scalars(select(ScanSchedule)).all()
    overdue = [s for s in schedules if s.enabled and s.next_run_at and _aware_dt(s.next_run_at) < now - timedelta(minutes=30)]

    sources = db.scalars(select(IntelSource)).all()
    source_rows = []
    stale_sources = 0
    for s in sources:
        last = _aware_dt(s.last_success_at) if s.last_success_at else None
        is_stale = s.enabled and (not last or last < now - timedelta(days=2))
        if is_stale:
            stale_sources += 1
        source_rows.append({
            "key": s.key, "name": s.name, "enabled": s.enabled, "status": s.status,
            "last_success_at": _dt(s.last_success_at), "stale": is_stale,
            "records_added": s.records_added, "error_message": (s.error_message or "")[:200],
        })

    last_replay = db.scalar(select(CveReplayRun).order_by(desc(CveReplayRun.ran_at)).limit(1))
    return {
        "generated_at": now.isoformat(),
        "jobs_7d": _counts(w7), "jobs_30d": _counts(w30),
        "running": [{"id": j.id, "job_type": j.job_type, "tool_name": j.tool_name, "target": j.target, "started_at": _dt(j.started_at)} for j in running],
        "stuck": [{"id": j.id, "job_type": j.job_type, "target": j.target, "started_at": _dt(j.started_at)} for j in stuck],
        "recent_failures": [{"id": j.id, "job_type": j.job_type, "target": j.target, "error_message": (j.error_message or "")[:300], "created_at": _dt(j.created_at)} for j in recent_failures],
        "schedules": {"total": len(schedules), "enabled": sum(1 for s in schedules if s.enabled), "overdue": len(overdue),
                      "overdue_list": [{"id": s.id, "name": s.name, "next_run_at": _dt(s.next_run_at)} for s in overdue]},
        "sources": {"total": len(sources), "stale": stale_sources, "list": source_rows},
        "last_replay_at": _dt(last_replay.ran_at) if last_replay else None,
    }


@app.get("/api/v1/registry")
def object_registry(q: str = "", kind: str = "", limit: int = 500, db: Session = Depends(get_db)):
    """Deduplicated catalogue of hosts, services and technologies across the surface."""
    ql = q.lower().strip()

    hosts = []
    for a in db.scalars(select(Asset)).all():
        name = a.value
        if ql and ql not in name.lower() and ql not in (a.ip_address or "").lower():
            continue
        hosts.append({"kind": "web", "name": name, "ip_address": a.ip_address or "",
                      "asset_type": a.asset_type, "last_seen": _dt(a.last_seen)})
    for d in db.scalars(select(NetworkDevice)).all():
        name = d.hostname or d.ip_address
        if ql and ql not in name.lower() and ql not in (d.ip_address or "").lower():
            continue
        hosts.append({"kind": "network", "name": name, "ip_address": d.ip_address,
                      "asset_type": "network_device", "last_seen": _dt(d.last_seen)})

    svc: dict[tuple, dict] = {}
    def _add_svc(product, version, kind, host):
        if not product:
            return
        key = (product.lower(), (version or "").lower())
        row = svc.get(key)
        if not row:
            row = svc[key] = {"product": product, "version": version or "", "count": 0, "hosts": [], "kinds": set()}
        row["count"] += 1
        row["kinds"].add(kind)
        if len(row["hosts"]) < 12 and host not in row["hosts"]:
            row["hosts"].append(host)
    for s in db.scalars(select(Service)).all():
        a = db.get(Asset, s.asset_id)
        _add_svc(s.product, s.version, "web", a.value if a else "")
    for s in db.scalars(select(NetworkService)).all():
        d = db.get(NetworkDevice, s.device_id)
        _add_svc(s.product, s.version, "network", (d.ip_address if d else ""))

    tech: dict[tuple, dict] = {}
    for t in db.scalars(select(Technology)).all():
        if not t.product:
            continue
        key = (t.product.lower(), (t.version or "").lower())
        row = tech.get(key)
        if not row:
            row = tech[key] = {"product": t.product, "version": t.version or "", "vendor": t.vendor or "", "count": 0}
        row["count"] += 1

    services = [{**v, "kinds": sorted(v["kinds"])} for v in svc.values()]
    if ql:
        services = [s for s in services if ql in s["product"].lower() or ql in s["version"].lower()]
        techs = [t for t in tech.values() if ql in t["product"].lower() or ql in t["version"].lower()]
    else:
        techs = list(tech.values())
    services.sort(key=lambda x: x["count"], reverse=True)
    techs.sort(key=lambda x: x["count"], reverse=True)
    hosts.sort(key=lambda x: x["name"])
    return {
        "summary": {"hosts": len(hosts), "services": len(services), "technologies": len(techs)},
        "hosts": hosts[:limit], "services": services[:limit], "technologies": techs[:limit],
    }


def _snapshot_devices(snap: NetworkSnapshot) -> dict:
    return {d.get("ip_address"): d for d in (snap.inventory or []) if d.get("ip_address")}


@app.get("/api/v1/network/snapshots/compare")
def compare_network_snapshots(base_id: int, target_id: int, db: Session = Depends(get_db)):
    """Diff two point-in-time network snapshots (devices and open services)."""
    base = db.get(NetworkSnapshot, base_id)
    target = db.get(NetworkSnapshot, target_id)
    if not base or not target:
        raise HTTPException(404, "Snapshot not found")
    b_dev, t_dev = _snapshot_devices(base), _snapshot_devices(target)
    b_ips, t_ips = set(b_dev), set(t_dev)

    def _svc_key(s):
        return f"{s.get('port')}/{s.get('protocol')}"

    new_devices = [t_dev[ip] for ip in sorted(t_ips - b_ips)]
    removed_devices = [b_dev[ip] for ip in sorted(b_ips - t_ips)]
    changed = []
    for ip in sorted(b_ips & t_ips):
        bs = {_svc_key(s): s for s in (b_dev[ip].get("services") or [])}
        ts = {_svc_key(s): s for s in (t_dev[ip].get("services") or [])}
        added = [ts[k] for k in sorted(set(ts) - set(bs))]
        removed = [bs[k] for k in sorted(set(bs) - set(ts))]
        version_changes = []
        for k in sorted(set(bs) & set(ts)):
            if (bs[k].get("product"), bs[k].get("version")) != (ts[k].get("product"), ts[k].get("version")):
                version_changes.append({"service": k, "before": f"{bs[k].get('product','')} {bs[k].get('version','')}".strip(), "after": f"{ts[k].get('product','')} {ts[k].get('version','')}".strip()})
        if added or removed or version_changes:
            changed.append({
                "ip_address": ip, "hostname": t_dev[ip].get("hostname") or b_dev[ip].get("hostname") or "",
                "new_services": added, "removed_services": removed, "version_changes": version_changes,
            })
    return {
        "base": {"id": base.id, "assessment_id": base.assessment_id, "created_at": _dt(base.created_at), "device_count": len(b_dev)},
        "target": {"id": target.id, "assessment_id": target.assessment_id, "created_at": _dt(target.created_at), "device_count": len(t_dev)},
        "summary": {
            "new_devices": len(new_devices), "removed_devices": len(removed_devices),
            "changed_devices": len(changed),
            "new_services": sum(len(c["new_services"]) for c in changed),
            "removed_services": sum(len(c["removed_services"]) for c in changed),
        },
        "new_devices": new_devices, "removed_devices": removed_devices, "changed_devices": changed,
    }


@app.get("/api/v1/threat-hunt/cves")
def threat_hunt_cve_catalog(
    q: str = "",
    severity: str = "",
    kev: bool | None = None,
    db: Session = Depends(get_db),
):
    """Return the external CVE/advisory catalogue used by Threat Hunt."""
    return list_threat_intelligence_cves(db, q=q, severity=severity, kev=kev)


@app.get("/api/v1/threat-hunt/summary")
def threat_hunt_summary(db: Session = Depends(get_db)):
    # Counts are database totals, not the number of rows returned on the current page.
    cve_count = db.scalar(select(func.count(Vulnerability.id)).where(Vulnerability.canonical_id.like("CVE-%"))) or 0
    advisory_count = db.scalar(select(func.count(Vulnerability.id)).where(~Vulnerability.canonical_id.like("CVE-%"))) or 0
    kev_count = db.scalar(select(func.count(Vulnerability.id)).where(Vulnerability.is_kev.is_(True))) or 0
    # Do not count KEV membership as public PoC availability. The importer repairs
    # legacy flags, while the summary independently requires at least one reference.
    public_exploit_cves = sum(
        1 for refs in db.scalars(select(Vulnerability.exploit_references).where(Vulnerability.exploit_available.is_(True))).all()
        if isinstance(refs, list) and len(refs) > 0
    )
    high_epss_count = db.scalar(select(func.count(Vulnerability.id)).where(Vulnerability.epss_score >= 0.5)) or 0
    exploit_total = db.scalar(select(func.count(ExploitRecord.id)).where(ExploitRecord.record_kind == "exploit")) or 0
    shellcode_total = db.scalar(select(func.count(ExploitRecord.id)).where(ExploitRecord.record_kind == "shellcode")) or 0
    verified_total = db.scalar(select(func.count(ExploitRecord.id)).where(ExploitRecord.verified.is_(True))) or 0
    sources = db.scalars(select(IntelSource)).all()
    ioc_count = db.scalar(select(func.count(ThreatIntelRecord.id)).where(ThreatIntelRecord.record_type == "ioc")) or 0
    attack_count = db.scalar(select(func.count(ThreatIntelRecord.id)).where(ThreatIntelRecord.record_type.like("attack_%"))) or 0
    feodo_count = db.scalar(select(func.count(ThreatIntelRecord.id)).where(ThreatIntelRecord.source_key == "feodo_tracker")) or 0
    threatfox_count = db.scalar(select(func.count(ThreatIntelRecord.id)).where(ThreatIntelRecord.source_key == "threatfox")) or 0
    urlhaus_count = db.scalar(select(func.count(ThreatIntelRecord.id)).where(ThreatIntelRecord.source_key == "urlhaus")) or 0
    return {
        "cve_records": cve_count,
        "ioc_records": ioc_count, "attack_records": attack_count,
        "feodo_records": feodo_count, "threatfox_records": threatfox_count, "urlhaus_records": urlhaus_count,
        "advisory_records": advisory_count,
        "kev_records": kev_count,
        "cves_with_public_exploit_references": public_exploit_cves,
        "high_epss_records": high_epss_count,
        "exploit_records": exploit_total,
        "shellcode_records": shellcode_total,
        "verified_exploit_records": verified_total,
        "sources": [{"key": source.key, "name": source.name, "status": source.status,
                     "last_success_at": _dt(source.last_success_at),
                     "records_added": source.records_added, "records_updated": source.records_updated,
                     "metadata": source.metadata_json or {}, "error_message": source.error_message}
                    for source in sources],
    }


@app.get("/api/v1/threat-hunt/catalog")
def threat_hunt_catalog(
    q: str = "", severity: str = "", kev: bool | None = None,
    record_type: str = "cve",
    page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db),
):
    stmt = select(Vulnerability)
    if record_type == "cve":
        stmt = stmt.where(Vulnerability.canonical_id.like("CVE-%"))
    elif record_type == "advisory":
        stmt = stmt.where(~Vulnerability.canonical_id.like("CVE-%"))
    elif record_type != "all":
        raise HTTPException(422, "record_type must be cve, advisory, or all")
    if q:
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(
            Vulnerability.canonical_id.ilike(pattern)
            | Vulnerability.title.ilike(pattern)
            | Vulnerability.description.ilike(pattern)
            | Vulnerability.cpe_matches.cast(String).ilike(pattern)
            | Vulnerability.intel_details.cast(String).ilike(pattern)
        )
    if severity:
        stmt = stmt.where(Vulnerability.cvss_severity == severity.lower())
    if kev is not None:
        stmt = stmt.where(Vulnerability.is_kev.is_(kev))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(desc(Vulnerability.is_kev), desc(Vulnerability.cvss_score), desc(Vulnerability.updated_at)).offset((page - 1) * page_size).limit(page_size)).all()
    items = [{
        "id": row.id, "canonical_id": row.canonical_id, "title": row.title,
        "description": row.description[:500], "cvss_score": row.cvss_score,
        "severity": row.cvss_severity, "is_kev": row.is_kev,
        "epss_score": row.epss_score, "epss_percentile": row.epss_percentile,
        "exploit_available": row.exploit_available, "exploit_count": len(row.exploit_references or []),
        "sources": row.source_names or [], "updated_at": _dt(row.updated_at),
    } for row in rows]
    return {"items": items, "total": total, "page": page, "page_size": page_size, "pages": (total + page_size - 1) // page_size}


@app.get("/api/v1/threat-hunt/search-all")
def threat_hunt_search_all(q: str = Query(..., min_length=2, max_length=200), db: Session = Depends(get_db)):
    """One-box search across all locally stored threat and asset intelligence."""
    pattern = f"%{q.strip()}%"
    if not q.strip():
        raise HTTPException(422, "Enter at least two characters")

    cves = db.scalars(select(Vulnerability).where(
        Vulnerability.canonical_id.ilike(pattern) | Vulnerability.title.ilike(pattern) |
        Vulnerability.description.ilike(pattern) | Vulnerability.cpe_matches.cast(String).ilike(pattern) |
        Vulnerability.intel_details.cast(String).ilike(pattern)
    ).order_by(desc(Vulnerability.is_kev), desc(Vulnerability.cvss_score)).limit(10)).all()

    exploits = db.scalars(select(ExploitRecord).where(
        ExploitRecord.edb_id.ilike(pattern) | ExploitRecord.title.ilike(pattern) |
        ExploitRecord.author.ilike(pattern) | ExploitRecord.platform.ilike(pattern) |
        ExploitRecord.exploit_type.ilike(pattern) | ExploitRecord.cves.cast(String).ilike(pattern) |
        ExploitRecord.tags.cast(String).ilike(pattern) | ExploitRecord.aliases.cast(String).ilike(pattern)
    ).order_by(desc(ExploitRecord.date_published)).limit(10)).all()

    threat_records = db.scalars(select(ThreatIntelRecord).where(
        ThreatIntelRecord.external_id.ilike(pattern) | ThreatIntelRecord.name.ilike(pattern) |
        ThreatIntelRecord.description.ilike(pattern) | ThreatIntelRecord.indicator_value.ilike(pattern) |
        ThreatIntelRecord.tags.cast(String).ilike(pattern) | ThreatIntelRecord.metadata_json.cast(String).ilike(pattern)
    ).order_by(desc(ThreatIntelRecord.last_seen), desc(ThreatIntelRecord.synced_at)).limit(10)).all()

    assets = db.scalars(select(Asset).where(
        Asset.value.ilike(pattern) | Asset.ip_address.ilike(pattern) | Asset.title.ilike(pattern)
    ).order_by(desc(Asset.last_seen)).limit(10)).all()

    technologies = db.scalars(select(Technology).where(
        Technology.vendor.ilike(pattern) | Technology.product.ilike(pattern) | Technology.version.ilike(pattern)
    ).order_by(desc(Technology.observed_at)).limit(10)).all()

    findings = db.scalars(select(Finding).where(
        Finding.title.ilike(pattern) | Finding.description.ilike(pattern) |
        Finding.category.ilike(pattern) | Finding.source.ilike(pattern)
    ).order_by(desc(Finding.last_seen)).limit(10)).all()

    groups = {
        "cves_advisories": [{"id": r.id, "identifier": r.canonical_id, "title": r.title, "severity": r.cvss_severity, "kev": r.is_kev, "cvss": r.cvss_score, "type": "CVE / Advisory"} for r in cves],
        "exploits_shellcode": [{"id": r.id, "identifier": r.edb_id, "title": r.title, "kind": r.record_kind, "platform": r.platform, "verified": r.verified, "type": "Exploit-DB / Shellcode"} for r in exploits],
        "ioc_attack": [{"id": r.id, "identifier": r.external_id, "title": r.name or r.indicator_value, "record_type": r.record_type, "indicator": r.indicator_value, "source": r.source_key, "type": "IOC / ATT&CK"} for r in threat_records],
        "assets": [{"id": r.id, "identifier": r.value, "title": r.title, "status": r.status, "http_status": r.http_status, "type": "Asset"} for r in assets],
        "technologies": [{"id": r.id, "identifier": r.product, "title": f"{r.product} {r.version}".strip(), "vendor": r.vendor, "asset_id": r.asset_id, "type": "Technology"} for r in technologies],
        "findings": [{"id": r.id, "identifier": r.category, "title": r.title, "severity": r.severity, "status": r.status, "type": "Finding"} for r in findings],
    }
    tech_lookup = None
    parsed = parse_product_version_query(q)
    if parsed:
        try:
            tech_lookup = lookup_technology_cves(db, parsed[0], parsed[1], limit=25)
            groups["technology_cves"] = [{"id": r["id"], "identifier": r["canonical_id"], "title": r["title"], "severity": r["severity"], "kev": r["is_kev"], "cvss": r["cvss_score"], "matched_cpe": r["matched_cpe"], "type": f"{parsed[0]} {parsed[1]} → CVE"} for r in tech_lookup["items"]]
        except ValueError:
            tech_lookup = None
    counts = {key: len(value) for key, value in groups.items()}
    summary = None
    if tech_lookup:
        summary = {k: tech_lookup[k] for k in ("product", "version", "mode", "cpe_pairs", "total", "severity", "kev", "exploit_available", "max_cvss")}
    return {"query": q.strip(), "counts": counts, "total": sum(counts.values()), "groups": groups, "technology_lookup": summary}


@app.get("/api/v1/threat-hunt/technology-cves")
def threat_hunt_technology_cves(
    product: str = Query(..., min_length=1, max_length=160),
    version: str = Query("", max_length=60),
    vendor: str = Query("", max_length=120),
    mode: Literal["auto", "exact", "branch"] = "auto",
    limit: int = Query(500, ge=1, le=2000),
    db: Session = Depends(get_db),
):
    """Which CVEs in the local catalogue affect a product/version (e.g. php 5.3, nginx 1.17)."""
    try:
        return lookup_technology_cves(db, product, version, vendor=vendor, mode=mode, limit=limit)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@app.get("/api/v1/threat-hunt/cves/{canonical_id}")
def threat_hunt_cve_detail(canonical_id: str, db: Session = Depends(get_db)):
    row = db.scalar(select(Vulnerability).where(Vulnerability.canonical_id == canonical_id.upper()))
    if not row:
        raise HTTPException(404, "CVE record not found")
    matches = db.scalars(select(AssetIntelMatch).where(AssetIntelMatch.vulnerability_id == row.id).order_by(desc(AssetIntelMatch.last_seen)).limit(100)).all()
    matched_assets = []
    for match in matches:
        asset = db.get(Asset, match.asset_id)
        matched_assets.append({"asset_id": match.asset_id, "asset": asset.value if asset else "—", "confidence": match.confidence, "priority": match.priority, "status": match.status, "reason": match.match_reason, "evidence": match.evidence})
    return {
        "id": row.id, "canonical_id": row.canonical_id, "title": row.title,
        "description": row.description, "cvss_score": row.cvss_score,
        "cvss_severity": row.cvss_severity, "cvss_vector": row.cvss_vector,
        "cwe": row.cwe, "cpe_matches": row.cpe_matches or [], "references": row.references or [],
        "published_at": _dt(row.published_at), "modified_at": _dt(row.modified_at),
        "is_kev": row.is_kev, "kev_date_added": row.kev_date_added,
        "epss_score": row.epss_score, "epss_percentile": row.epss_percentile,
        "exploit_available": row.exploit_available, "exploit_references": row.exploit_references or [],
        "sources": row.source_names or [], "intel_details": row.intel_details or {},
        "matched_assets": matched_assets, "updated_at": _dt(row.updated_at),
    }


@app.get("/api/v1/threat-hunt/exploits")
def threat_hunt_exploits(
    q: str = "", kind: str = "exploit", platform: str = "", exploit_type: str = "",
    verified: bool | None = None, has_app: bool | None = None,
    page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db),
):
    stmt = select(ExploitRecord)
    if kind in ("exploit", "shellcode"):
        stmt = stmt.where(ExploitRecord.record_kind == kind)
    if q:
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(
            ExploitRecord.edb_id.ilike(pattern) | ExploitRecord.title.ilike(pattern) |
            ExploitRecord.author.ilike(pattern) | ExploitRecord.platform.ilike(pattern) |
            ExploitRecord.exploit_type.ilike(pattern) | ExploitRecord.port.ilike(pattern) |
            ExploitRecord.codes.ilike(pattern) | ExploitRecord.file_path.ilike(pattern) |
            ExploitRecord.application_url.ilike(pattern) | ExploitRecord.source_url.ilike(pattern) |
            ExploitRecord.tags.cast(String).ilike(pattern) | ExploitRecord.aliases.cast(String).ilike(pattern) |
            ExploitRecord.source_record.cast(String).ilike(pattern)
        )
    if platform:
        stmt = stmt.where(ExploitRecord.platform.ilike(f"%{platform}%"))
    if exploit_type:
        stmt = stmt.where(ExploitRecord.exploit_type.ilike(f"%{exploit_type}%"))
    if verified is not None:
        stmt = stmt.where(ExploitRecord.verified.is_(verified))
    if has_app is True:
        stmt = stmt.where(ExploitRecord.application_url != "")
    elif has_app is False:
        stmt = stmt.where(ExploitRecord.application_url == "")
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(desc(ExploitRecord.date_published), desc(ExploitRecord.edb_id)).offset((page - 1) * page_size).limit(page_size)).all()
    return {"items": [{
        "id": row.id, "edb_id": row.edb_id, "record_kind": row.record_kind,
        "title": row.title, "date_published": row.date_published, "author": row.author,
        "type": row.exploit_type, "platform": row.platform, "port": row.port,
        "verified": row.verified, "has_app": bool(row.application_url),
        "has_download": bool(row.file_path),
        "download_url": f"https://www.exploit-db.com/download/{row.edb_id}",
        "cves": row.cves or [], "tags": row.tags or [], "aliases": row.aliases or [],
        "source_url": row.source_url or f"https://www.exploit-db.com/{'exploits' if row.record_kind == 'exploit' else 'shellcodes'}/{row.edb_id}",
        "updated_at": _dt(row.synced_at),
    } for row in rows], "total": total, "page": page, "page_size": page_size, "pages": (total + page_size - 1) // page_size}


@app.get("/api/v1/threat-hunt/exploits/{edb_id}")
def threat_hunt_exploit_detail(edb_id: str, db: Session = Depends(get_db)):
    row = db.scalar(select(ExploitRecord).where(ExploitRecord.edb_id == edb_id))
    if not row:
        raise HTTPException(404, "Exploit-DB record not found")
    return {
        "id": row.id, "edb_id": row.edb_id, "record_kind": row.record_kind,
        "title": row.title, "file_path": row.file_path, "date_published": row.date_published,
        "author": row.author, "type": row.exploit_type, "platform": row.platform,
        "port": row.port, "date_added": row.date_added, "date_updated": row.date_updated,
        "verified": row.verified, "codes": row.codes, "cves": row.cves or [],
        "tags": row.tags or [], "aliases": row.aliases or [],
        "screenshot_url": row.screenshot_url, "application_url": row.application_url,
        "source_url": row.source_url or f"https://www.exploit-db.com/{'exploits' if row.record_kind == 'exploit' else 'shellcodes'}/{row.edb_id}",
        "download_url": f"https://www.exploit-db.com/download/{row.edb_id}",
        "has_app": bool(row.application_url), "has_download": bool(row.file_path),
        "source_record": row.source_record or {}, "synced_at": _dt(row.synced_at),
    }


@app.get("/api/v1/threat-hunt/matches")
def threat_matches(db: Session = Depends(get_db)):
    rows = db.scalars(select(AssetIntelMatch).order_by(desc(AssetIntelMatch.priority), desc(AssetIntelMatch.last_seen)).limit(1000)).all()
    result = []
    for match in rows:
        asset = db.get(Asset, match.asset_id)
        vuln = db.get(Vulnerability, match.vulnerability_id)
        result.append({"id": match.id, "asset": asset.value if asset else "—", "asset_id": match.asset_id, "cve": vuln.canonical_id if vuln else "—", "title": vuln.title if vuln else "", "severity": vuln.cvss_severity if vuln else "unknown", "cvss": vuln.cvss_score if vuln else None, "kev": vuln.is_kev if vuln else False, "epss": vuln.epss_score if vuln else None, "exploit_available": vuln.exploit_available if vuln else False, "confidence": match.confidence, "priority": match.priority, "status": match.status, "reason": match.match_reason, "evidence": match.evidence})
    return result


@app.patch("/api/v1/threat-hunt/matches/bulk-status")
def update_threat_match_status(payload: ThreatMatchBulkUpdate, request: Request, db: Session = Depends(get_db)):
    if payload.status == "accepted_risk" and len(payload.note.strip()) < 5:
        raise HTTPException(422, "A short risk-acceptance rationale is required")
    ids = sorted(set(payload.match_ids))
    rows = db.scalars(select(AssetIntelMatch).where(AssetIntelMatch.id.in_(ids))).all()
    if len(rows) != len(ids):
        raise HTTPException(404, "One or more technology matches were not found")
    principal = getattr(request.state, "principal", {}) or {}
    for row in rows:
        evidence = dict(row.evidence or {})
        history = list(evidence.get("risk_acknowledgements") or [])
        if payload.status == "accepted_risk":
            history.append({"note": payload.note.strip(), "actor": principal.get("username", "operator"), "at": datetime.now(timezone.utc).isoformat()})
        evidence["risk_acknowledgements"] = history[-20:]
        row.evidence = evidence
        row.status = payload.status
    db.commit()
    return {"updated": len(rows), "status": payload.status}


@app.get("/api/v1/threat-hunt/records")
def threat_hunt_records(
    record_type: str = "ioc", source_key: str = "", q: str = "",
    page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db),
):
    stmt = select(ThreatIntelRecord)
    if record_type == "ioc":
        stmt = stmt.where(ThreatIntelRecord.record_type == "ioc")
    elif record_type == "attack":
        stmt = stmt.where(ThreatIntelRecord.record_type.like("attack_%"))
    elif record_type == "all":
        pass
    else:
        raise HTTPException(422, "record_type must be ioc, attack or all")
    if source_key:
        stmt = stmt.where(ThreatIntelRecord.source_key == source_key)
    if q.strip():
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(
            ThreatIntelRecord.external_id.ilike(pattern)
            | ThreatIntelRecord.name.ilike(pattern)
            | ThreatIntelRecord.description.ilike(pattern)
            | ThreatIntelRecord.indicator_value.ilike(pattern)
            | ThreatIntelRecord.tags.cast(String).ilike(pattern)
            | ThreatIntelRecord.metadata_json.cast(String).ilike(pattern)
        )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(desc(ThreatIntelRecord.last_seen), desc(ThreatIntelRecord.synced_at))
                      .offset((page - 1) * page_size).limit(page_size)).all()
    return {"items": [{
        "id": row.id, "source_key": row.source_key, "external_id": row.external_id,
        "record_type": row.record_type, "name": row.name, "description": row.description[:1000],
        "indicator_type": row.indicator_type, "indicator_value": row.indicator_value,
        "severity": row.severity, "confidence": row.confidence,
        "first_seen": _dt(row.first_seen), "last_seen": _dt(row.last_seen),
        "tags": row.tags or [], "references": row.references or [],
        "metadata": row.metadata_json or {}, "source_url": row.source_url,
        "synced_at": _dt(row.synced_at),
    } for row in rows], "total": total, "page": page, "page_size": page_size,
       "pages": (total + page_size - 1) // page_size}


@app.get("/api/v1/threat-hunt/records/{record_id}")
def threat_hunt_record_detail(record_id: int, db: Session = Depends(get_db)):
    row = db.get(ThreatIntelRecord, record_id)
    if not row:
        raise HTTPException(404, "Threat intelligence record not found")
    return {
        "id": row.id, "source_key": row.source_key, "external_id": row.external_id,
        "record_type": row.record_type, "name": row.name, "description": row.description,
        "indicator_type": row.indicator_type, "indicator_value": row.indicator_value,
        "severity": row.severity, "confidence": row.confidence,
        "first_seen": _dt(row.first_seen), "last_seen": _dt(row.last_seen),
        "tags": row.tags or [], "references": row.references or [],
        "metadata": row.metadata_json or {}, "source_url": row.source_url,
        "synced_at": _dt(row.synced_at),
    }


@app.get("/api/v1/intel/sources")
def list_intel_sources(db: Session = Depends(get_db)):
    ensure_sources(db)
    rows = db.scalars(select(IntelSource).order_by(IntelSource.name)).all()
    return [{"id": s.id, "key": s.key, "name": s.name, "source_type": s.source_type, "enabled": s.enabled, "status": s.status, "last_attempt_at": _dt(s.last_attempt_at), "last_success_at": _dt(s.last_success_at), "records_added": s.records_added, "records_updated": s.records_updated, "error_message": s.error_message, "metadata": s.metadata_json} for s in rows]


@app.post("/api/v1/intel/sync", status_code=202)
def start_intel_sync(source_key: str = "all", db: Session = Depends(get_db)):
    ensure_sources(db)
    try:
        if source_key == "all":
            task = sync_all_sources.delay()
        else:
            if not db.scalar(select(IntelSource).where(IntelSource.key == source_key)):
                raise HTTPException(404, "Intelligence source not found")
            task = sync_source.delay(source_key)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, "Job queue is unavailable")
    return {"task_id": task.id, "status": "queued", "source": source_key}


@app.get("/api/v1/intel/sync-history")
def intel_sync_history(db: Session = Depends(get_db)):
    rows = db.scalars(select(IntelSyncJob).order_by(desc(IntelSyncJob.id)).limit(100)).all()
    return [{"id": r.id, "source_key": r.source_key, "status": r.status, "records_added": r.records_added, "records_updated": r.records_updated, "error_message": r.error_message, "started_at": _dt(r.started_at), "finished_at": _dt(r.finished_at)} for r in rows]


@app.post("/api/v1/intel/correlate", status_code=202)
def start_correlation():
    try:
        task = run_correlation.delay()
    except Exception:
        raise HTTPException(503, "Job queue is unavailable")
    return {"task_id": task.id, "status": "queued"}


@app.get("/api/v1/schedules")
def list_schedules(request: Request, db: Session = Depends(get_db)):
    username = _principal(request).get("username", "local-operator")
    rows = db.scalars(select(ScanSchedule).join(AssetGroup, AssetGroup.id == ScanSchedule.group_id).where(AssetGroup.user_owner == username).order_by(ScanSchedule.name)).all()
    result = []
    for row in rows:
        group = db.get(AssetGroup, row.group_id)
        job = db.get(ScanJob, row.last_job_id) if row.last_job_id else None
        latest_log = db.scalar(select(ScanLog).where(ScanLog.job_id == row.last_job_id).order_by(ScanLog.id.desc()).limit(1)) if job else None
        result.append({"id": row.id, "name": row.name, "group_id": row.group_id, "group_name": group.name if group else "—", "job_type": row.job_type, "cron_expression": row.cron_expression, "timezone_name": row.timezone_name, "enabled": row.enabled, "next_run_at": _dt(row.next_run_at), "last_run_at": _dt(row.last_run_at), "last_job_id": row.last_job_id, "last_job_status": job.status if job else None, "last_job_progress": 100 if job and job.status == "completed" else (0 if job and job.status in ("queued", "queue_error") else None), "last_job_stage": latest_log.message[:120] if latest_log else ("Menunggu worker" if job and job.status == "queued" else None)})
    return result


@app.post("/api/v1/schedules", status_code=201)
def create_schedule(payload: ScheduleCreate, request: Request, db: Session = Depends(get_db)):
    group = _user_group(db, payload.group_id, request)
    if not get_authorized_roots(db, group.id): raise HTTPException(409, "Schedule requires an active authorized root domain")
    try:
        tz = ZoneInfo(payload.timezone_name)
        if not croniter.is_valid(payload.cron_expression): raise ValueError("Invalid cron expression")
        local_now = datetime.now(tz)
        next_run = croniter(payload.cron_expression, local_now).get_next(datetime).astimezone(timezone.utc)
    except (ValueError, ZoneInfoNotFoundError) as exc:
        raise HTTPException(422, str(exc))
    row = ScanSchedule(name=payload.name, group_id=group.id, job_type=payload.job_type, cron_expression=payload.cron_expression, timezone_name=payload.timezone_name, enabled=payload.enabled, next_run_at=next_run)
    db.add(row); db.flush()
    db.add(ActivityLog(actor="operator", action="scan_schedule_created", resource_type="scan_schedule", resource_id=str(row.id), details={"group_id": group.id, "job_type": payload.job_type, "cron": payload.cron_expression}))
    db.commit(); db.refresh(row)
    return {"id": row.id, "name": row.name, "group_id": row.group_id, "group_name": group.name, "job_type": row.job_type, "cron_expression": row.cron_expression, "timezone_name": row.timezone_name, "enabled": row.enabled, "next_run_at": _dt(row.next_run_at)}


@app.patch("/api/v1/schedules/{schedule_id}")
def update_schedule(schedule_id: int, payload: ScheduleUpdate, request: Request, db: Session = Depends(get_db)):
    row = db.get(ScanSchedule, schedule_id)
    if not row: raise HTTPException(404, "Schedule not found")
    _user_group(db, row.group_id, request)
    if payload.name is not None: row.name = payload.name
    if payload.enabled is not None: row.enabled = payload.enabled
    if payload.cron_expression is not None: row.cron_expression = payload.cron_expression
    if payload.timezone_name is not None: row.timezone_name = payload.timezone_name
    try:
        if not croniter.is_valid(row.cron_expression): raise ValueError("Invalid cron expression")
        tz = ZoneInfo(row.timezone_name)
        row.next_run_at = croniter(row.cron_expression, datetime.now(tz)).get_next(datetime).astimezone(timezone.utc)
    except (ValueError, ZoneInfoNotFoundError) as exc:
        raise HTTPException(422, str(exc))
    db.add(ActivityLog(actor="operator", action="scan_schedule_updated", resource_type="scan_schedule", resource_id=str(row.id), details={"enabled": row.enabled, "cron": row.cron_expression}))
    db.commit()
    return {"id": row.id, "enabled": row.enabled, "next_run_at": _dt(row.next_run_at)}


@app.delete("/api/v1/schedules/{schedule_id}", status_code=204)
def delete_schedule(schedule_id: int, request: Request, db: Session = Depends(get_db)):
    row = db.get(ScanSchedule, schedule_id)
    if not row: raise HTTPException(404, "Schedule not found")
    _user_group(db, row.group_id, request)
    db.add(ActivityLog(actor="operator", action="scan_schedule_deleted", resource_type="scan_schedule", resource_id=str(row.id), details={"name": row.name}))
    db.delete(row); db.commit()
    return None


@app.get("/api/v1/incidents")
def list_incidents(status: str = "", db: Session = Depends(get_db)):
    stmt = select(Incident)
    if status: stmt = stmt.where(Incident.status == status)
    rows = db.scalars(stmt.order_by(desc(Incident.created_at))).all()
    return [{"id": i.id, "title": i.title, "severity": i.severity, "status": i.status, "source": i.source, "description": i.description, "owner": i.owner, "created_at": _dt(i.created_at), "updated_at": _dt(i.updated_at)} for i in rows]


@app.post("/api/v1/incidents", status_code=201)
def create_incident(payload: IncidentCreate, db: Session = Depends(get_db)):
    row = Incident(title=payload.title, severity=payload.severity, description=payload.description, source=payload.source, owner=payload.owner, status="new")
    db.add(row); db.flush()
    db.add(ActivityLog(actor="operator", action="incident_created", resource_type="incident", resource_id=str(row.id), details={"title": row.title}))
    db.commit(); db.refresh(row)
    return {"id": row.id, "title": row.title, "severity": row.severity, "status": row.status, "source": row.source, "description": row.description, "owner": row.owner, "created_at": _dt(row.created_at)}


@app.patch("/api/v1/incidents/{incident_id}")
def update_incident(incident_id: int, payload: IncidentUpdate, db: Session = Depends(get_db)):
    row = db.get(Incident, incident_id)
    if not row: raise HTTPException(404, "Incident not found")
    row.status = payload.status
    if payload.owner is not None: row.owner = payload.owner
    row.updated_at = datetime.now(timezone.utc)
    db.commit()
    return {"id": row.id, "title": row.title, "severity": row.severity, "status": row.status, "owner": row.owner}


@app.get("/api/v1/activity")
def list_activity(db: Session = Depends(get_db)):
    rows = db.scalars(select(ActivityLog).order_by(desc(ActivityLog.created_at)).limit(200)).all()
    return [{"id": r.id, "actor": r.actor, "action": r.action, "resource_type": r.resource_type, "resource_id": r.resource_id, "details": r.details, "created_at": _dt(r.created_at)} for r in rows]


@app.get("/api/v1/reports")
def list_reports():
    # Report generation/export is an implementation extension; this endpoint keeps the UI explicit.
    return []
