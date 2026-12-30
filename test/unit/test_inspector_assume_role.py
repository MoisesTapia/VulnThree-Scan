from types import SimpleNamespace

import pytest
from flask import Flask

from web.inspector import service


@pytest.fixture
def app():
    return Flask(__name__)


def test_snapshot_assumes_matching_account_role(monkeypatch, app):
    calls = []
    credentials = {"AccessKeyId": "test-key", "SecretAccessKey": "test-secret", "SessionToken": "test-session"}
    initial = SimpleNamespace(assume_role=lambda **kwargs: calls.append(kwargs) or {"Credentials": credentials})
    assumed = SimpleNamespace(get_caller_identity=lambda: {"Account": "123456789012"})
    inspector = object()
    session = SimpleNamespace(client=lambda service_name, **kwargs: assumed if service_name == "sts" else inspector)
    monkeypatch.setattr(service, "_client", lambda *args: initial)
    monkeypatch.setattr(service.boto3, "Session", lambda **kwargs: session)
    monkeypatch.setattr(service, "_collect", lambda *args: ([], None))
    with app.app_context():
        findings, coverage, errors = service.collect_snapshot(
            "123456789012", "us-east-1", "arn:aws:iam::123456789012:role/Inspector", "external-id",
        )
    assert findings == coverage == []
    assert errors == []
    assert calls == [{"RoleArn": "arn:aws:iam::123456789012:role/Inspector",
                      "RoleSessionName": "VulnThreeInspector", "ExternalId": "external-id"}]


def test_snapshot_rejects_mismatched_assumed_identity(monkeypatch, app):
    credentials = {"AccessKeyId": "test-key", "SecretAccessKey": "test-secret", "SessionToken": "test-session"}
    monkeypatch.setattr(service, "_client", lambda *args: SimpleNamespace(
        assume_role=lambda **kwargs: {"Credentials": credentials},
    ))
    session = SimpleNamespace(client=lambda *args, **kwargs: SimpleNamespace(
        get_caller_identity=lambda: {"Account": "999999999999"},
    ))
    monkeypatch.setattr(service.boto3, "Session", lambda **kwargs: session)
    with app.app_context():
        findings, coverage, errors = service.collect_snapshot(
            "123456789012", "us-east-1", "arn:aws:iam::123456789012:role/Inspector",
        )
    assert findings is coverage is None
    assert errors == ["The AWS identity does not belong to the configured account."]
