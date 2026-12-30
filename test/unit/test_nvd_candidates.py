from types import SimpleNamespace

import pytest

from core import cpe_mapper


@pytest.mark.parametrize(("version", "expected"), [
    ("1.9", False), ("2.0", True), ("2.9", True), ("3.0", False),
])
def test_nvd_range_evidence_respects_inclusive_and_exclusive_bounds(version, expected):
    cpe = "cpe:2.3:a:vendor:demo:*:*:*:*:*:*:*:*"
    cve = {"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [{
        "vulnerable": True, "criteria": cpe,
        "versionStartIncluding": "2.0", "versionEndExcluding": "3.0",
    }]}]}]}
    evidence = cpe_mapper.version_range_evidence(cve, cpe, version)
    assert evidence[0]["range_match"] is expected


def test_nvd_unknown_versions_and_other_products_do_not_prove_applicability():
    cpe = "cpe:2.3:a:vendor:demo:*:*:*:*:*:*:*:*"
    cve = {"configurations": [{"nodes": [{"operator": "AND", "cpeMatch": [
        {"vulnerable": True, "criteria": cpe, "versionEndExcluding": "vendor-release"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:other:demo:*:*:*:*:*:*:*:*"},
    ]}]}]}
    evidence = cpe_mapper.version_range_evidence(cve, cpe, "2.0")
    assert len(evidence) == 1
    assert evidence[0]["range_match"] is None


def test_nvd_ambiguous_vendors_are_not_chosen(monkeypatch):
    products = [{"cpe": {"cpeName": f"cpe:2.3:a:{vendor}:demo:*:*:*:*:*:*:*:*"}}
                for vendor in ("vendor-a", "vendor-b")]
    monkeypatch.setattr(cpe_mapper, "request", lambda *args, **kwargs: SimpleNamespace(
        raise_for_status=lambda: None, json=lambda: {"totalResults": 2, "products": products},
    ))
    assert cpe_mapper.map_package_to_cpe("demo") is None


def test_nvd_truncated_cpe_search_is_not_treated_as_unique(monkeypatch):
    monkeypatch.setattr(cpe_mapper, "request", lambda *args, **kwargs: SimpleNamespace(
        raise_for_status=lambda: None,
        json=lambda: {"totalResults": 2, "products": [{"cpe": {
            "cpeName": "cpe:2.3:a:vendor:demo:*:*:*:*:*:*:*:*"}}]},
    ))
    assert cpe_mapper.map_package_to_cpe("demo") is None


def test_nvd_cpe_search_excludes_rejected_cves(monkeypatch):
    calls = []
    monkeypatch.setattr(cpe_mapper, "request", lambda *args, **kwargs: (
        calls.append(kwargs["params"]) or SimpleNamespace(
            raise_for_status=lambda: None, json=lambda: {"vulnerabilities": []},
        )
    ))
    cpe_mapper.search_cve_by_cpe("cpe:2.3:a:vendor:demo:*:*:*:*:*:*:*:*")
    assert "noRejected" in calls[0]
