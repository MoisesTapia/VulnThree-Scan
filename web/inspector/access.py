"""Access to account snapshots through explicit project resource grants."""

from flask import abort

from web.models.aws_account import AWSAccount, AWSResourceGrant
from web.inspector.project_scope import project_snapshot


def authorized_account(project_id, account_id):
    grants = AWSResourceGrant.query.filter_by(project_id=project_id, aws_account_id=account_id).all()
    account = AWSAccount.query.filter_by(id=account_id, enabled=True).first()
    if not grants or account is None:
        abort(404)
    return account, grants


def serialize_snapshot(sync, account, grants, include_data=False):
    result = {
        "id": sync.id, "account_id": account.account_id, "region": account.region,
        "status": sync.status, "created_at": sync.created_at.isoformat(),
        "completed_at": sync.completed_at.isoformat() if sync.completed_at else None,
        "errors": sync.errors,
    }
    if include_data:
        findings, coverage = project_snapshot(
            sync.findings, sync.coverage, [(g.resource_type, g.resource_id) for g in grants],
            account.account_id, account.region,
        )
        result.update(
            findings=findings if sync.findings is not None else None,
            coverage=coverage if sync.coverage is not None else None,
            visibility="Only explicitly authorized resources are shown; mixed-resource findings are omitted.",
        )
    return result
