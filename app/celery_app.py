from celery import Celery
from celery.signals import worker_process_init
from kombu import Queue

from app.config import settings

# Core Celery instance connected to Redis DB 0 (broker)
celery_app = Celery(
    "compliance_engine",
    broker=settings.get_celery_broker_url(),
    include=["app.tasks.scan_tasks", "app.tasks.chat_tasks"],
)

celery_app.conf.update(
    # Data format & timezone
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,

    # PostgreSQL holds scan results & reports; do not duplicate them in Redis
    task_ignore_result=True,

    # Reliability & fairness across workers
    worker_prefetch_multiplier=1,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    broker_connection_retry_on_startup=True,
    broker_transport_options={"visibility_timeout": 1800},

    # Separate queues so slow scans never block fast (~1s) VMware scans
    task_default_queue="scans.scheduler",
    task_default_exchange="scans",
    task_default_exchange_type="direct",
    task_default_routing_key="scans.scheduler",
    task_queues=(
        Queue("scans.fast", routing_key="scans.fast"),
        Queue("scans.heavy", routing_key="scans.heavy"),
        Queue("scans.scheduler", routing_key="scans.scheduler"),
    ),
    task_routes={
        "app.tasks.scan_tasks.sync_scan_to_rag": {"queue": "scans.heavy"},
        "app.tasks.chat_tasks.summarize_chat_session": {"queue": "scans.heavy"},
        "app.tasks.scan_tasks.check_due_scans": {"queue": "scans.scheduler"},
        "app.tasks.scan_tasks.cleanup_stale_scans": {"queue": "scans.scheduler"},
    },
    beat_schedule={
        "check-due-compliance-scans": {
            "task": "app.tasks.scan_tasks.check_due_scans",
            "schedule": 60.0,
            "options": {"queue": "scans.scheduler"},
        },
        "cleanup-stale-compliance-scans": {
            "task": "app.tasks.scan_tasks.cleanup_stale_scans",
            "schedule": 300.0,
            "options": {"queue": "scans.scheduler"},
        },
    },
)


@worker_process_init.connect
def _dispose_db_pool_on_fork(**_kwargs) -> None:
    """Dispose inherited SQLAlchemy connections after worker process initialization."""
    from app.db.session import engine

    engine.dispose()
    