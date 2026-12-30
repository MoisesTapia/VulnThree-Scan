"""Collect bounded AWS Inspector snapshots without modifying AWS resources."""

import json
import re
from contextlib import contextmanager
from datetime import datetime, timedelta

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError
from flask import current_app
from sqlalchemy import text

from web.extensions import db
from web.models.inspector import InspectorSync
from web.models.aws_account import AWSAccount, AWSResourceGrant


MAX_RECORDS = 10000
SYNC_INTERVAL = timedelta(hours=24)
LOCK_ID = 853119277


def configured_scope():
    account = current_app.config.get("AWS_INSPECTOR_ACCOUNT_ID", "")
    region = current_app.config.get("AWS_REGION", "")
    if not isinstance(account, str) or not re.fullmatch(r"[0-9]{12}", account):
        raise ValueError("Configure AWS_INSPECTOR_ACCOUNT_ID as a 12-digit account ID.")
    if not isinstance(region, str) or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+){2,5}", region):
        raise ValueError("Configure a valid AWS_REGION.")
    return account, region


def _client(service, region):
    return boto3.client(service, region_name=region, config=BotoConfig(
        connect_timeout=5, read_timeout=20, retries={"mode": "standard", "total_max_attempts": 3},
    ))


def _json_value(value):
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"Unsupported AWS response value: {type(value).__name__}")


def _collect(client, operation, field, account_field, account_id, criteria):
    items = []
    received_page = False
    seen_tokens = set()
    params = {"filterCriteria": criteria, "maxResults": 100}
    try:
        while True:
            page = getattr(client, operation)(**params)
            records = page.get(field) if isinstance(page, dict) else None
            if not isinstance(records, list):
                raise ValueError(f"Inspector returned invalid {field} data.")
            if any(not isinstance(item, dict) or item.get(account_field) != account_id for item in records):
                raise ValueError("Inspector returned records outside the configured account or without account identity.")
            received_page = True
            remaining = MAX_RECORDS - len(items)
            items.extend(records[:remaining])
            token = page.get("nextToken")
            if len(records) > remaining or (token and len(items) >= MAX_RECORDS):
                return json.loads(json.dumps(items, default=_json_value)), "Record limit reached."
            if not token:
                return json.loads(json.dumps(items, default=_json_value)), None
            if not isinstance(token, str) or token in seen_tokens:
                raise ValueError("Inspector returned an invalid pagination token.")
            seen_tokens.add(token)
            params["nextToken"] = token
    except (BotoCoreError, ClientError, ValueError, TypeError) as exc:
        current_app.logger.warning("Inspector %s failed: %s", operation, type(exc).__name__)
        if not received_page:
            return None, f"{operation} failed ({type(exc).__name__})."
        try:
            return json.loads(json.dumps(items, default=_json_value)), f"{operation} failed ({type(exc).__name__})."
        except (ValueError, TypeError):
            return [], f"{operation} returned unserializable data."


def collect_snapshot(account_id, region, role_arn=None, external_id=None):
    """Fetch a snapshot using temporary credentials for the configured account."""
    try:
        if not role_arn:
            raise ValueError("An account-specific role is required.")
        initial_sts = _client("sts", region)
        arguments = {"RoleArn": role_arn, "RoleSessionName": "VulnThreeInspector"}
        if external_id:
            arguments["ExternalId"] = external_id
        response = initial_sts.assume_role(**arguments)
        credentials = response["Credentials"]
        session = boto3.Session(
            aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"],
            aws_session_token=credentials["SessionToken"],
        )
        options = {"region_name": region, "config": BotoConfig(
            connect_timeout=5, read_timeout=20, retries={"mode": "standard", "total_max_attempts": 3},
        )}
        sts = session.client("sts", **options)
        identity = sts.get_caller_identity()
        if identity.get("Account") != account_id:
            return None, None, ["The AWS identity does not belong to the configured account."]
        inspector = session.client("inspector2", **options)
    except (BotoCoreError, ClientError, ValueError, KeyError, TypeError) as exc:
        current_app.logger.warning("Inspector identity check failed: %s", type(exc).__name__)
        return None, None, [f"AWS identity check failed ({type(exc).__name__})."]
    match = [{"comparison": "EQUALS", "value": account_id}]
    findings, findings_error = _collect(inspector, "list_findings", "findings", "awsAccountId", account_id, {
        "awsAccountId": match, "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
    })
    coverage, coverage_error = _collect(inspector, "list_coverage", "coveredResources", "accountId", account_id, {
        "accountId": match,
    })
    errors = [error for error in (findings_error, coverage_error) if error]
    return findings, coverage, errors


@contextmanager
def _worker_lock():
    if db.engine.dialect.name != "postgresql":
        if current_app.testing:
            yield True
            return
        raise RuntimeError("Inspector synchronization requires PostgreSQL advisory locks.")
    connection = db.engine.connect()
    acquired = False
    try:
        acquired = bool(connection.execute(text("SELECT pg_try_advisory_lock(:key)"), {"key": LOCK_ID}).scalar())
        yield acquired
    finally:
        if acquired:
            connection.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": LOCK_ID})
        connection.close()


def queue_sync(account, requested_by=None):
    """Queue a manual request; a running worker will pick it up."""
    existing = InspectorSync.query.filter_by(aws_account_id=account.id, status="pending").first()
    if existing:
        return existing
    sync = InspectorSync(aws_account_id=account.id, account_id=account.account_id, region=account.region,
                         status="pending", requested_by=requested_by)
    db.session.add(sync)
    db.session.commit()
    return sync


def worker_tick():
    """Process a queued request or perform a daily scheduled sync."""
    with _worker_lock() as acquired:
        if not acquired:
            return None
        accounts = (AWSAccount.query.filter_by(enabled=True)
                    .filter(AWSAccount.id.in_(db.session.query(AWSResourceGrant.aws_account_id)))
                    .order_by(AWSAccount.id).all())
        for account in accounts:
            now = datetime.utcnow()
            interrupted = InspectorSync.query.filter_by(aws_account_id=account.id, status="running").all()
            for sync in interrupted:
                sync.status = "failed"
                sync.completed_at = now
                sync.errors = ["The previous worker was interrupted."]
            if interrupted:
                db.session.commit()
            sync = (InspectorSync.query.filter_by(aws_account_id=account.id, status="pending")
                    .order_by(InspectorSync.created_at, InspectorSync.id).first())
            if sync is None:
                last_attempt = (db.session.query(db.func.max(InspectorSync.started_at))
                                .filter_by(aws_account_id=account.id).scalar())
                if last_attempt and last_attempt > now - SYNC_INTERVAL:
                    continue
                sync = queue_sync(account)
            sync.status = "running"
            sync.started_at = datetime.utcnow()
            db.session.commit()
            try:
                findings, coverage, errors = collect_snapshot(
                    account.account_id, account.region, account.role_arn, account.external_id,
                )
                sync.findings = findings
                sync.coverage = coverage
                sync.errors = errors
                sync.status = "failed" if findings is None and coverage is None else "partial" if errors else "completed"
                sync.completed_at = datetime.utcnow()
                db.session.commit()
                return sync.id
            except Exception:
                db.session.rollback()
                sync.status = "failed"
                sync.completed_at = datetime.utcnow()
                sync.errors = ["Unexpected synchronization error; see server logs."]
                db.session.commit()
                raise
        return None
