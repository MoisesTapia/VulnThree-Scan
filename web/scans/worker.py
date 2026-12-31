"""Process queued scans using a bounded child process."""

import json
import logging
import subprocess
import sys
import tempfile
import time
from datetime import datetime

from web import create_app
from web.extensions import db
from web.models.scan_job import ScanJob
from web.scans import jobs
from web.scans.tasks import _coverage_for_scan, _store_scan_results, _update_severity_counts


JOB_TIMEOUT_SECONDS = 900
POLL_SECONDS = 1


def _stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def _read_state(job_id, lease):
    db.session.remove()
    job = db.session.get(ScanJob, job_id)
    if not job or job.status != "running" or job.lease != lease:
        return "lost"
    return "cancelled" if job.cancel_requested else "running"


def _finish(job_id, lease, results=None, error=None):
    db.session.remove()
    job = ScanJob.query.filter_by(id=job_id).with_for_update().first()
    if not job or job.status != "running" or job.lease != lease:
        db.session.rollback()
        return
    if job.cancel_requested:
        jobs._terminal(job, "cancelled", "Scan cancelled.")
    elif error:
        if job.attempts < jobs.MAX_ATTEMPTS:
            job.status = "pending"
            job.lease = None
            job.last_error = error
            job.scan.status = "pending"
        else:
            jobs._terminal(job, "failed", error)
    else:
        _store_scan_results(job.scan, results)
        job.scan.coverage, job.scan.status = _coverage_for_scan(job.scan, results)
        job.scan.completed_at = datetime.utcnow()
        job.scan.total_packages = len(results)
        _update_severity_counts(job.scan)
        job.status = "completed"
        job.completed_at = job.scan.completed_at
        job.lease = None
        job.last_error = None
    db.session.commit()


def run_claim(claim, timeout=JOB_TIMEOUT_SECONDS):
    job_id, lease, scan_type, packages_input = claim
    with tempfile.TemporaryFile() as input_file, tempfile.TemporaryFile() as output_file:
        input_file.write(json.dumps({"scan_type": scan_type, "packages_input": packages_input}).encode("utf-8"))
        input_file.seek(0)
        process = subprocess.Popen(
            [sys.executable, "-m", "web.scans.compute", str(output_file.fileno())],
            stdin=input_file, pass_fds=(output_file.fileno(),),
        )
        try:
            deadline = time.monotonic() + timeout
            error = None
            while process.poll() is None:
                state = _read_state(job_id, lease)
                if state != "running":
                    _stop(process)
                    if state == "lost":
                        return
                    error = "Scan cancelled."
                    break
                if time.monotonic() >= deadline:
                    _stop(process)
                    error = "Scan exceeded the worker time limit."
                    break
                time.sleep(POLL_SECONDS)
            if not error and process.returncode:
                error = "Scan worker process failed."
            if error:
                _finish(job_id, lease, error=error)
                return
            output_file.seek(0)
            results = json.load(output_file)
            if not isinstance(results, dict):
                raise ValueError("Scan worker returned invalid results.")
            _finish(job_id, lease, results=results)
        finally:
            _stop(process)


def tick():
    with jobs.worker_lock() as acquired:
        if not acquired:
            return
        jobs.recover_interrupted()
        from web.scans.monitoring import schedule_due_watch
        try:
            schedule_due_watch()
        except jobs.QueueUnavailable:
            db.session.rollback()
            logging.warning("Monitoring could not enqueue a check: scan queue is full")
        claim = jobs.claim_next()
        if claim:
            run_claim(claim)


def main():
    app = create_app()
    while True:
        with app.app_context():
            try:
                tick()
            except Exception:
                db.session.rollback()
                logging.exception("Scan worker failed")
            finally:
                db.session.remove()
        time.sleep(5)


if __name__ == "__main__":
    main()
