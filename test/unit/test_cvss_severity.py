from core.scanner import extract_severity
from web.scans.tasks import _extract_cvss_score, _normalize_severity


def test_osv_cvss_vector_is_scored_and_preserved():
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    severity = extract_severity({"severity": [{"type": "CVSS_V3", "score": vector}]})
    assert severity["score"] == 9.8
    assert severity["vector"] == vector
    assert _normalize_severity(severity) == "critical"
    assert _extract_cvss_score(severity) == 9.8


def test_invalid_cvss_does_not_invent_a_score():
    severity = extract_severity({"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/INVALID"}]})
    assert severity == "UNKNOWN"


def test_known_database_label_is_used_when_no_vector_is_available():
    severity = extract_severity({"database_specific": {"severity": "HIGH"}})
    assert _normalize_severity(severity) == "high"
