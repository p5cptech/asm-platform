import asyncio
from datetime import datetime, timezone
from celery import chain
from .celery_app import celery_app
from .database import SessionLocal
from .models import ScanJob, IntelSource, ScanSchedule, AssetGroup
from .services.scanner import run_scan_job
from .services.intelligence import ensure_sources, run_source_sync
from .services.correlation import correlate_asset_inventory
from sqlalchemy import select


@celery_app.task(name="app.tasks.execute_scan_job")
def execute_scan_job(job_id: int):
    run_scan_job(job_id)
    return {"job_id": job_id}


@celery_app.task(name="app.tasks.sync_source")
def sync_source(source_key: str):
    db = SessionLocal()
    try:
        result = asyncio.run(run_source_sync(db, source_key))
        return result
    finally:
        db.close()


@celery_app.task(name="app.tasks.sync_source_resilient")
def sync_source_resilient(source_key: str):
    """Run one feed and report its failure without stopping the remaining daily chain."""
    try:
        return sync_source.run(source_key)
    except Exception as exc:
        return {"source": source_key, "status": "failed", "error": str(exc)[:1000]}


@celery_app.task(name="app.tasks.sync_all_sources")
def sync_all_sources():
    db = SessionLocal()
    try:
        ensure_sources(db)
        enabled = set(db.scalars(select(IntelSource.key).where(IntelSource.enabled.is_(True))).all())
        # Run baseline/dependent enrichments in a deterministic sequence. EPSS
        # must follow the NVD baseline so the daily score file can enrich the
        # complete local CVE set rather than only the first imported page.
        preferred_order = ["nvd", "cisa_kev", "exploitdb", "github_advisories", "epss", "mitre_attack", "feodo_tracker", "threatfox", "urlhaus", "osv", "vendor_advisories"]
        keys = [key for key in preferred_order if key in enabled]
        if keys:
            workflow = chain(*(sync_source_resilient.si(key) for key in keys))
            result = workflow.apply_async()
            chain_id = result.id
        else:
            chain_id = None
        return {"queued_sources": keys, "chain_id": chain_id, "queued_at": datetime.now(timezone.utc).isoformat()}
    finally:
        db.close()


@celery_app.task(name="app.tasks.run_correlation")
def run_correlation():
    db = SessionLocal()
    try:
        result = correlate_asset_inventory(db)
        return result
    finally:
        db.close()


@celery_app.task(name="app.tasks.dispatch_due_schedules")
def dispatch_due_schedules():
    from croniter import croniter
    from zoneinfo import ZoneInfo
    from datetime import datetime, timezone
    db = SessionLocal()
    queued = []
    try:
        now = datetime.now(timezone.utc)
        schedules = db.scalars(select(ScanSchedule).where(ScanSchedule.enabled.is_(True), ScanSchedule.next_run_at <= now).order_by(ScanSchedule.next_run_at).limit(50)).all()
        for schedule in schedules:
            group = db.get(AssetGroup, schedule.group_id)
            if not group:
                schedule.enabled = False
                continue
            job = ScanJob(job_type=schedule.job_type, tool_name="scheduled-workflow", group_id=group.id, parameters={**(schedule.parameters or {}), "schedule_id": schedule.id}, requested_by=group.user_owner or "local-operator", status="queued")
            db.add(job)
            db.flush()
            schedule.last_run_at = now
            schedule.last_job_id = job.id
            local_now = now.astimezone(ZoneInfo(schedule.timezone_name))
            next_local = croniter(schedule.cron_expression, local_now).get_next(datetime)
            schedule.next_run_at = next_local.astimezone(timezone.utc)
            queued.append(job.id)
        db.commit()
        for job_id in queued:
            result = execute_scan_job.delay(job_id)
            job = db.get(ScanJob, job_id)
            if job:
                params = dict(job.parameters or {})
                params["_celery_task_id"] = result.id
                job.parameters = params
        db.commit()
        return {"queued_jobs": queued}
    finally:
        db.close()


@celery_app.task(name="app.tasks.execute_network_assessment")
def execute_network_assessment(assessment_id: int):
    from .services.network import run_network_assessment
    return run_network_assessment(assessment_id)


@celery_app.task(name="app.tasks.execute_snmp_audit")
def execute_snmp_audit(audit_id: int):
    from .services.snmp_audit import run_snmp_audit
    return run_snmp_audit(audit_id)


@celery_app.task(name="app.tasks.execute_credential_assessment")
def execute_credential_assessment(assessment_id: int):
    from .modules.credential_assessment.assessment import execute_assessment
    return execute_assessment(assessment_id)


@celery_app.task(name="app.tasks.execute_traffic_capture")
def execute_traffic_capture(capture_id: int):
    from .services.traffic_capture import run_traffic_capture
    return run_traffic_capture(capture_id)
