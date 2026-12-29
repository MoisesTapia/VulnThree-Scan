from concurrent.futures import ThreadPoolExecutor
from multiprocessing import get_context

import pytest

from core.cache import SimpleCache


def _write_in_process(path, start):
    cache = SimpleCache("test", max_size=100)
    cache._get_cache_file_path = lambda: path
    for index in range(start, start + 10):
        cache.set(str(index), {"vulnerabilities": []})


@pytest.mark.parametrize("persist", [False, True])
def test_cache_expires_and_does_not_store_failed_or_partial_results(tmp_path, monkeypatch, persist):
    clock = [1000.0]
    monkeypatch.setattr("core.cache.time.time", lambda: clock[0])
    cache = SimpleCache("test", persist=persist, ttl_seconds=10)
    monkeypatch.setattr(cache, "_get_cache_file_path", lambda: str(tmp_path / "cache.sqlite3"))
    cache.set("ok", {"vulnerabilities": []})
    cache.set("error", {"error": "offline"})
    cache.set("partial", {"vulnerabilities": [], "coverage_status": "partial"})
    assert cache.get("ok") == {"vulnerabilities": []}
    assert cache.get("error") is None
    assert cache.get("partial") is None
    clock[0] += 10
    assert cache.get("ok") is None


def test_persistent_cache_survives_instances_and_concurrent_writes(tmp_path, monkeypatch):
    path = str(tmp_path / "cache.sqlite3")
    monkeypatch.setattr(SimpleCache, "_get_cache_file_path", lambda self: path)

    def store(index):
        cache = SimpleCache("test", max_size=100)
        cache.set(str(index), {"vulnerabilities": [{"id": str(index)}]})

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(store, range(40)))
    cache = SimpleCache("test", max_size=100)
    assert cache.stats()["size"] == 40
    assert cache.get("10")["vulnerabilities"][0]["id"] == "10"
    cache.clear()
    assert cache.stats()["size"] == 0


def test_persistent_cache_handles_concurrent_processes(tmp_path, monkeypatch):
    path = str(tmp_path / "process-cache.sqlite3")
    processes = [get_context("spawn").Process(target=_write_in_process, args=(path, start))
                 for start in (0, 10, 20)]
    for process in processes:
        process.start()
    for process in processes:
        process.join(timeout=20)
        assert process.exitcode == 0
    cache = SimpleCache("test")
    monkeypatch.setattr(cache, "_get_cache_file_path", lambda: path)
    assert cache.stats()["size"] == 30


@pytest.mark.parametrize("persist", [False, True])
def test_cache_evicts_least_recently_used_without_losing_updated_key(tmp_path, monkeypatch, persist):
    clock = [1000.0]
    monkeypatch.setattr("core.cache.time.time", lambda: clock[0])
    cache = SimpleCache("test", max_size=2, persist=persist)
    monkeypatch.setattr(cache, "_get_cache_file_path", lambda: str(tmp_path / "cache.sqlite3"))
    cache.set("first", {"value": 1})
    clock[0] += 1
    cache.set("second", {"value": 2})
    clock[0] += 1
    cache.get("first")
    clock[0] += 1
    cache.set("third", {"value": 3})
    assert cache.get("second") is None
    assert cache.get("first") == {"value": 1}
    assert cache.get("third") == {"value": 3}
