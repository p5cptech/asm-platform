from __future__ import annotations
from datetime import datetime, timezone
from sqlalchemy import select
from ...config import settings
from ...database import SessionLocal
from ...models import CredentialAssessment, NetworkScope, Finding, ActivityLog
from .hydra_engine import run_hydra_assessment


def execute_assessment(assessment_id: int) -> dict:
    db = SessionLocal()
    try:
        row = db.get(CredentialAssessment, assessment_id)
        if not row:
            return {"status": "missing", "assessment_id": assessment_id}
        scope = db.get(NetworkScope, row.scope_id)
        if not scope or scope.status != "authorized":
            row.status = "failed"
            row.error_message = "Authorization scope is no longer active"
            row.finished_at = datetime.now(timezone.utc)
            db.commit()
            return {"status": "failed", "assessment_id": assessment_id}
        row.status = "running"
        row.progress = 5
        row.started_at = datetime.now(timezone.utc)
        db.commit()
        try:
            from pathlib import Path
            credential_file = Path(settings.artifact_dir) / "credential-assessment" / f"assessment-{assessment_id}.pairs"
            pairs = []
            with credential_file.open("r", encoding="utf-8") as handle:
                for line in handle:
                    username, password = line.rstrip("\n").split(":", 1)
                    pairs.append((username, password))
            row.progress = 20
            db.commit()
            result = run_hydra_assessment(
                row.target, row.protocol, row.port, pairs,
                row.timeout_seconds, row.delay_seconds, settings.artifact_dir,
            )
            row.accounts_tested = result["accounts_tested"]
            row.successful = result["successful"]
            row.failed = result["failed"]
            row.results = result["results"]
            row.progress = 100
            row.status = "completed" if result["returncode"] in (0, 1) else "failed"
            row.risk_level = "high" if row.successful else "informational"
            row.error_message = "" if row.status == "completed" else "Hydra returned a non-standard exit code; review worker diagnostics."
            if row.successful:
                fingerprint = f"credential-assessment:{row.target}:{row.protocol}:{row.port}:{assessment_id}"
                db.add(Finding(
                    asset_id=None, title=f"Weak or approved test credential accepted by {row.protocol.upper()} on {row.target}:{row.port}",
                    category="credential_security", severity="high", source="thc-hydra", status="needs_validation",
                    confidence="confirmed", description="An explicitly supplied, approved test credential pair authenticated successfully. Password values are not retained.",
                    evidence={"target": row.target, "protocol": row.protocol, "port": row.port, "successful_accounts": [x["username"] for x in row.results if x["status"] == "successful"], "assessment_id": row.id},
                    fingerprint=fingerprint,
                ))
            db.add(ActivityLog(actor=row.requested_by, action="credential_assessment_completed", resource_type="credential_assessment", resource_id=str(row.id), details={"target": row.target, "protocol": row.protocol, "accounts_tested": row.accounts_tested, "successful": row.successful}))
        except Exception as exc:
            row.status = "failed"
            row.error_message = str(exc)[:1000]
            row.risk_level = "unknown"
        finally:
            try:
                (Path(settings.artifact_dir) / "credential-assessment" / f"assessment-{assessment_id}.pairs").unlink(missing_ok=True)
            except Exception:
                pass
            row.progress = 100 if row.status in ("completed", "failed") else row.progress
            row.finished_at = datetime.now(timezone.utc)
            db.commit()
        return {"assessment_id": row.id, "status": row.status, "successful": row.successful}
    finally:
        db.close()
