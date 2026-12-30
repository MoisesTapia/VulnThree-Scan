"""Unit tests for core modules — scanner utilities and formatters."""

import os
import sys
import tempfile

import pytest

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, ROOT_DIR)


class TestScannerInputValidation:
    """Test input validation in core.scanner."""

    def test_sanitize_input_valid(self):
        from core.scanner import sanitize_input
        assert sanitize_input("flask") == "flask"
        assert sanitize_input("django==4.2") == "django==4.2"
        assert sanitize_input("  requests  ") == "requests"

    def test_sanitize_input_blocks_injection(self):
        from core.scanner import sanitize_input
        # These should be sanitized or return empty
        result = sanitize_input("flask; rm -rf /")
        assert ";" not in result or result == ""

    def test_resolve_package_version_validates_exact_pin(self):
        from core.scanner import resolve_package_version
        assert resolve_package_version("pip", "23.0") == "23.0"
        with pytest.raises(ValueError):
            resolve_package_version("pip", ">=23.0")

    @pytest.mark.parametrize("function", ["get_dependency_tree", "extract_dependency_list"])
    def test_download_failure_never_substitutes_latest_version(self, monkeypatch, function):
        from core import scanner
        import subprocess

        calls = []

        def fail_download(args, **kwargs):
            calls.append(args)
            if "--report" in args:
                raise subprocess.CalledProcessError(1, args, stderr=b"version not found")
            return subprocess.CompletedProcess(args, 0)

        monkeypatch.setattr(scanner.subprocess, "run", fail_download)
        with pytest.raises(RuntimeError, match="Could not resolve pip==23.0"):
            getattr(scanner, function)("pip==23.0", allow_unsafe_build=True)
        assert sum("--report" in call for call in calls) == 1
        assert "pip==23.0" in calls[-1]


class TestScannerRequirementsFile:
    """Test requirements file parsing."""

    def test_scan_from_requirements_valid_file(self, monkeypatch):
        from core import scanner
        from core.scanner import scan_from_requirements
        monkeypatch.setattr(scanner, "osv_vuln_check", lambda lib, version: {
            "version": version, "vulnerabilities": [],
        })
        # Create a minimal requirements file
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("requests==2.31.0\n")
            f.write("# comment line\n")
            f.write("\n")
            tmp_path = f.name

        try:
            results = scan_from_requirements(tmp_path)
            assert isinstance(results, dict)
            assert results["requests"]["version"] == "2.31.0"
        finally:
            os.unlink(tmp_path)

    def test_scan_from_requirements_empty_file(self):
        from core.scanner import scan_from_requirements
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("# only comments\n\n")
            tmp_path = f.name

        try:
            with pytest.raises(ValueError, match="No pinned packages"):
                scan_from_requirements(tmp_path)
        finally:
            os.unlink(tmp_path)


class TestMultiDBScanner:
    """Test multi-database scanner utility functions."""

    def test_scan_multiple_libraries_returns_dict(self, monkeypatch):
        from core import vulnerability_scanner
        from core.vulnerability_scanner import scan_multiple_libraries
        for name in ("osv_vuln_check", "nvd_vuln_check", "snyk_vuln_check"):
            monkeypatch.setattr(vulnerability_scanner, name, lambda lib, version: {
                "version": version, "vulnerabilities": [],
            })
        results = scan_multiple_libraries(["pip==21.0"])
        assert isinstance(results, dict)
        assert "pip" in results


class TestWebScanTasks:
    """Test scan task helper functions."""

    @pytest.fixture(autouse=True)
    def skip_if_no_flask(self):
        pytest.importorskip("flask_sqlalchemy")

    def test_normalize_severity(self):
        from web.scans.tasks import _normalize_severity
        assert _normalize_severity("critical") == "critical"
        assert _normalize_severity("HIGH") == "high"
        assert _normalize_severity({"score": 9.5}) == "critical"
        assert _normalize_severity({"score": 7.0}) == "high"
        assert _normalize_severity({"score": 4.0}) == "medium"
        assert _normalize_severity({"score": 1.0}) == "low"
        assert _normalize_severity(None) == "unknown"

    def test_extract_cvss_score(self):
        from web.scans.tasks import _extract_cvss_score
        assert _extract_cvss_score({"score": 7.5}) == 7.5
        assert _extract_cvss_score({"score": "9.0"}) == 9.0
        assert _extract_cvss_score(None) is None
        assert _extract_cvss_score([{"score": 5.5}]) == 5.5


class TestLambdaLayerExtraction:
    """Test Lambda Layer ZIP extraction."""

    @pytest.fixture(autouse=True)
    def skip_if_no_flask(self):
        pytest.importorskip("flask_sqlalchemy")

    def test_extract_from_empty_zip(self):
        import zipfile
        from web.scans.lambda_layer import extract_packages_from_layer

        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as f:
            tmp_path = f.name

        try:
            # Create empty zip
            with zipfile.ZipFile(tmp_path, "w") as zf:
                zf.writestr("empty.txt", "nothing here")

            packages = extract_packages_from_layer(tmp_path)
            assert packages == []
        finally:
            os.unlink(tmp_path)

    def test_extract_from_layer_with_dist_info(self):
        import zipfile
        from web.scans.lambda_layer import extract_packages_from_layer

        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as f:
            tmp_path = f.name

        try:
            with zipfile.ZipFile(tmp_path, "w") as zf:
                # Simulate a dist-info structure
                zf.writestr(
                    "python/lib/python3.11/site-packages/requests-2.31.0.dist-info/METADATA",
                    "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n"
                )
                zf.writestr(
                    "python/lib/python3.11/site-packages/flask-3.0.0.dist-info/METADATA",
                    "Metadata-Version: 2.1\nName: Flask\nVersion: 3.0.0\n"
                )

            packages = extract_packages_from_layer(tmp_path)
            assert len(packages) == 2
            names = [p[0] for p in packages]
            assert "requests" in names
            assert "flask" in names
        finally:
            os.unlink(tmp_path)

    def test_extract_requirements_from_layer_fallback(self):
        import zipfile
        from web.scans.lambda_layer import extract_requirements_from_layer

        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as f:
            tmp_path = f.name

        try:
            with zipfile.ZipFile(tmp_path, "w") as zf:
                # No dist-info, but has requirements.txt
                zf.writestr("requirements.txt", "flask==3.0.0\nrequests==2.31.0\n")

            content = extract_requirements_from_layer(tmp_path)
            assert "flask==3.0.0" in content
            assert "requests==2.31.0" in content
        finally:
            os.unlink(tmp_path)


class TestSecurityValidation:
    """Test security input validation functions."""

    @pytest.fixture(autouse=True)
    def skip_if_no_flask(self):
        pytest.importorskip("flask_sqlalchemy")

    def test_validate_package_name_valid(self):
        from web.security import validate_package_name
        assert validate_package_name("flask") == "flask"
        assert validate_package_name("django-rest-framework") == "django-rest-framework"
        assert validate_package_name("numpy") == "numpy"
        assert validate_package_name("Pillow") == "Pillow"

    def test_validate_package_name_invalid(self):
        from web.security import validate_package_name
        assert validate_package_name("") is None
        assert validate_package_name("flask; rm -rf /") is None
        assert validate_package_name("pkg$(whoami)") is None
        assert validate_package_name("a" * 200) is None
        assert validate_package_name("-invalid") is None

    def test_validate_version_valid(self):
        from web.security import validate_version
        assert validate_version("2.2.5") == "2.2.5"
        assert validate_version("1.0.0") == "1.0.0"
        assert validate_version("3.0rc1") == "3.0rc1"

    def test_validate_version_invalid(self):
        from web.security import validate_version
        assert validate_version("") is None
        assert validate_version("abc") is None
        assert validate_version("; rm -rf /") is None

    def test_validate_requirements_content(self):
        from web.security import validate_requirements_content
        content, err = validate_requirements_content("flask==2.2.5\nrequests==2.31.0")
        assert err is None
        assert "flask==2.2.5" in content
        assert "requests==2.31.0" in content

    def test_validate_requirements_content_blocks_injection(self):
        from web.security import validate_requirements_content
        content, err = validate_requirements_content("flask==2.2.5\nos; rm -rf /\nrequests")
        assert content is None
        assert "Line 2" in err and "Line 3" in err

    def test_validate_requirements_content_too_large(self):
        from web.security import validate_requirements_content
        huge = "a==1.0\n" * 100000
        content, err = validate_requirements_content(huge)
        assert content is None
        assert "exceeds" in err.lower() or "too many" in err.lower()

    def test_validate_requirements_content_empty(self):
        from web.security import validate_requirements_content
        content, err = validate_requirements_content("")
        assert content is None
        assert err is not None
