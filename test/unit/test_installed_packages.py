import subprocess

from core import installed_packages, scanner


def test_installed_package_queries_keep_scanner_contract(monkeypatch):
    def check_output(command, timeout):
        assert timeout == 300
        if command == ["pip", "freeze"]:
            return b"demo==1.0\neditable @ file:///tmp/editable\n"
        assert command == ["pip", "show", "demo"]
        return b"Name: demo\nVersion: 1.0\n"

    monkeypatch.setattr(installed_packages.subprocess, "check_output", check_output)
    assert scanner.get_installed_libraries() == ["demo"]
    assert scanner.get_installed_version("demo") == "1.0"
    assert scanner.get_installed_version("") == "unknown"


def test_installed_package_query_timeout_keeps_existing_result(monkeypatch, capsys):
    def timeout(command, **kwargs):
        raise subprocess.TimeoutExpired(command, 300)

    monkeypatch.setattr(installed_packages.subprocess, "check_output", timeout)
    assert scanner.get_installed_libraries() == []
    assert scanner.get_installed_version("demo") == "unknown"
    assert "timed out" in capsys.readouterr().out
