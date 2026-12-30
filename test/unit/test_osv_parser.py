import copy

import pytest

from core.osv_parser import extract_severity, parse_osv_response


def test_osv_parser_preserves_finding_data_and_does_not_mutate_input():
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    payload = {"vulns": [{
        "id": "TEST-1",
        "summary": "Example",
        "details": "Details",
        "severity": [{"type": "CVSS_V3", "score": vector}],
        "aliases": ["CVE-2026-1234"],
        "references": [{"url": "https://example.invalid/advisory"}],
    }]}
    original = copy.deepcopy(payload)
    result = parse_osv_response(payload, "1.0")
    assert payload == original
    assert result["version"] == "1.0"
    assert result["vulnerabilities"] == [{
        "id": "TEST-1",
        "summary": "Example",
        "details": "Details",
        "severity": {"type": "CVSS_V3", "score": 9.8, "vector": vector},
        "raw_severity": payload["vulns"][0]["severity"],
        "aliases": ["CVE-2026-1234"],
        "references": [{"url": "https://example.invalid/advisory"}],
    }]
    assert "coverage_status" not in result


@pytest.mark.parametrize(("payload", "expected"), [
    ({}, {"version": "1", "vulnerabilities": []}),
    (None, {"version": "1", "error": "OSV returned an unrecognized response."}),
    ({"unexpected": True}, {"version": "1", "error": "OSV returned an unrecognized response."}),
    ({"vulns": None}, {"version": "1", "error": "OSV returned an invalid vulnerability list."}),
])
def test_osv_parser_preserves_empty_and_invalid_response_contract(payload, expected):
    assert parse_osv_response(payload, "1") == expected


@pytest.mark.parametrize(("vulns", "status"), [
    ([{"id": "TEST-1"}, None], "partial"),
    ([None], "failed"),
    ([], "failed"),
])
def test_osv_parser_marks_partial_or_missing_pages(vulns, status):
    result = parse_osv_response({"vulns": vulns, "next_page_token": "more"}, "1")
    assert result["coverage_status"] == status
    assert "additional pages were not retrieved" in result["coverage_error"]


def test_scanner_keeps_existing_severity_import():
    from core import scanner

    assert scanner.extract_severity is extract_severity
