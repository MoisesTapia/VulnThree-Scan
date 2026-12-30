"""Persistent queue operations for asynchronous scans."""

import uuid
from contextlib import contextmanager
from datetime import datetime

from flask import current_app
from sqlalchemy import text

from web.extensions import db
from web.models.scan_job import ScanJob


QUEUE_LIMIT = 100
MAX_ATTEMPTS = 2
WORKER_LOCK = 853119278
QUEUE_LOCK = 853119279


class QueueUnavailable(RuntimeError):
    pass


def _require_postgres():
    if db.engine.dialect.name != "postgresql" and not current_app.testing:
        raise QueueUnavailable("Asynchronous scans require PostgreSQL.")


def enqueue_scan(scan):
    _require_postgres()
    if db.engine.dialect.name == "postgresql":
        db.session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": QUEUE_LOCK})
    active = ScanJob.query.filter(ScanJob.status.in_(("pending", "running"))).count()
    if active >= QUEUE_LIMIT:
        raise QueueUnavailable("The scan queue is full; try again later.")
    db.session.add(scan)
    db.session.flush()
    db.session.add(ScanJob(scan_id=scan.id, status="pending", attempts=0, cancel_requested=False))
    db.session.commit()
    return scan


@contextmanager
def worker_lock():
    _require_postgres()
    if db.engine.dialect.name != "postgresql":
        yield True
        return
    connection = db.engine.connect()
    acquired = False
    try:
        acquired = bool(connection.execute(text("SELECT pg_try_advisory_lock(:key)"), {"key": WORKER_LOCK}).scalar())
        yield acquired
    finally:
        if acquired:
            connection.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": WORKER_LOCK})
        connection.close()


def _terminal(job, status, message):
    now = datetime.utcnow()
    job.status = status
    job.lease = None
    job.last_error = message
    job.completed_at = now
    job.scan.status = status
    job.scan.completed_at = now
    if message:
        job.scan.coverage = [{
            "package_name": None, "package_version": None, "source": "execution",
            "status": "failed", "error": message, "recorded_at": now.isoformat() + "Z",
        }]


def recover_interrupted():
    for job in ScanJob.query.filter_by(status="running").with_for_update().all():
        if job.cancel_requested:
            _terminal(job, "cancelled", "Scan cancelled.")
        elif job.attempts >= MAX_ATTEMPTS:
            _terminal(job, "failed", "Worker interrupted; retry limit reached.")
        else:
            job.status = "pending"
            job.lease = None
            job.last_error = "Worker interrupted; retry queued."
            job.scan.status = "pending"
            job.scan.started_at = None
    db.session.commit()


def claim_next():
    job = (ScanJob.query.filter_by(status="pending")
           .order_by(ScanJob.created_at, ScanJob.id).with_for_update(skip_locked=True).first())
    if job is None:
        db.session.rollback()
        return None
    job.status = "running"
    job.lease = uuid.uuid4().hex
    job.attempts += 1
    job.started_at = datetime.utcnow()
    job.scan.status = "running"
    job.scan.started_at = job.started_at
    db.session.commit()
    return job.id, job.lease, job.scan.scan_type, job.scan.packages_input


def request_cancel(scan):
    job = ScanJob.query.filter_by(scan_id=scan.id).with_for_update().first()
    if not job or job.status not in ("pending", "running"):
        return False
    if job.status == "pending":
        _terminal(job, "cancelled", "Scan cancelled.")
    else:
        job.cancel_requested = True
    db.session.commit()
    return True
