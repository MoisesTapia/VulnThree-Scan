from types import SimpleNamespace

import pytest
import requests

from core import http_client


def _response(status, headers=None):
    return SimpleNamespace(status_code=status, headers=headers or {}, close=lambda: None)


def test_retry_transient_http_error_and_respect_small_retry_after(monkeypatch):
    responses = iter([_response(429, {"Retry-After": "1"}), _response(200)])
    sleeps = []
    kwargs_seen = []

    def get(url, **kwargs):
        kwargs_seen.append(kwargs)
        return next(responses)

    monkeypatch.setattr(http_client.requests, "get", get)
    monkeypatch.setattr(http_client.time, "sleep", sleeps.append)
    assert http_client.request("get", "https://example.invalid").status_code == 200
    assert sleeps == [1]
    assert kwargs_seen[0]["timeout"] == (5, 20)


def test_long_retry_after_and_permanent_failure_are_not_retried(monkeypatch):
    for response in (_response(429, {"Retry-After": "3600"}), _response(401)):
        calls = []
        monkeypatch.setattr(http_client.requests, "get", lambda *args, **kwargs: calls.append(args) or response)
        assert http_client.request("get", "https://example.invalid") is response
        assert len(calls) == 1


def test_timeout_has_bounded_retries(monkeypatch):
    calls = []

    def fail(*args, **kwargs):
        calls.append(args)
        raise requests.Timeout("timeout")

    monkeypatch.setattr(http_client.requests, "post", fail)
    monkeypatch.setattr(http_client.time, "sleep", lambda _: None)
    with pytest.raises(requests.Timeout):
        http_client.request("post", "https://example.invalid")
    assert len(calls) == 3
