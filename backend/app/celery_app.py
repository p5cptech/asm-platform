from celery import Celery
from celery.schedules import crontab
from .config import settings

celery_app = Celery(
    "adr_asm",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=["app.tasks"],
)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone=settings.default_timezone,
    enable_utc=True,
    task_track_started=True,
    worker_prefetch_multiplier=1,
    task_acks_late=True,
    task_routes={
        "app.tasks.execute_scan_job": {"queue": "scan-next"},
        "app.tasks.execute_network_assessment": {"queue": "network-stream"},
        "app.tasks.execute_snmp_audit": {"queue": "snmp"},
    },
    broker_connection_retry_on_startup=True,
    beat_schedule={
        "daily-intelligence-refresh": {
            "task": "app.tasks.sync_all_sources",
            "schedule": crontab(hour=settings.intel_sync_hour, minute=settings.intel_sync_minute),
        },
        "nightly-asset-intelligence-correlation": {
            "task": "app.tasks.run_correlation",
            "schedule": crontab(hour=(settings.intel_sync_hour + 1) % 24, minute=0),
        },
        "dispatch-scheduled-scans": {
            "task": "app.tasks.dispatch_due_schedules",
            "schedule": crontab(),
        },
    },
)
