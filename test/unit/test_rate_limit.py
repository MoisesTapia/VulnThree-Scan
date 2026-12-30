import pytest
import requests

from core import rate_limit


def test_provider_slots_are_shared_across_calls(tmp_path, monkeypatch):
    monkeypatch.setattr(rate_limit, "_database_path", lambda: str(tmp_path / "rate.sqlite3"))
    clock = [1000.0]
    monkeypatch.setattr(rate_limit.time, "time", lambda: clock[0])
    sleeps = []
    monkeypatch.setattr(rate_limit.time, "sleep", lambda delay: sleeps.append(delay))
    rate_limit.reserve("nvd")
    rate_limit.reserve("nvd")
    assert sleeps == [pytest.approx(6.1)]
    rate_limit.reserve("snyk")
    assert len(sleeps) == 1


def test_rate_limit_fails_instead_of_waiting_unboundedly(tmp_path, monkeypatch):
    monkeypatch.setattr(rate_limit, "_database_path", lambda: str(tmp_path / "rate.sqlite3"))
    monkeypatch.setattr(rate_limit.time, "time", lambda: 1000.0)
    monkeypatch.setattr(rate_limit.time, "sleep", lambda _: None)
    for _ in range(5):
        rate_limit.reserve("nvd")
    with pytest.raises(requests.RequestException, match="saturated"):
        rate_limit.reserve("nvd")
