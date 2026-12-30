"""Exercise the installed CLI and reports without importing the source checkout."""

import json
import os
import sys
import sysconfig
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from cli import main
from core import scanner


def verify():
    purelib = os.path.realpath(sysconfig.get_path("purelib"))
    for module in (main, scanner):
        if os.path.commonpath((purelib, os.path.realpath(module.__file__))) != purelib:
            raise RuntimeError(f"{module.__name__} was not imported from the installed wheel")

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        requirements = root / "requirements.txt"
        junit = root / "junit.xml"
        sarif = root / "results.sarif"
        requirements.write_text("demo==1.0\n", encoding="utf-8")
        scanner.osv_vuln_check = lambda name, version: {
            "version": version,
            "vulnerabilities": [{"id": "TEST-WHEEL", "severity": "high"}],
        }
        sys.argv = ["vulnthree", "-sr", str(requirements),
                    "--junit-xml", str(junit), "--sarif", str(sarif)]
        main.main()

        xml = ET.parse(str(junit)).getroot()
        if not any("TEST-WHEEL" in (failure.text or "") for failure in xml.iter("failure")):
            raise AssertionError("Installed CLI JUnit report lost the finding")
        payload = json.loads(sarif.read_text(encoding="utf-8"))
        if not any(item["ruleId"] == "TEST-WHEEL" for item in payload["runs"][0]["results"]):
            raise AssertionError("Installed CLI SARIF report lost the finding")
        findings = {"demo": {"version": "1.0+local", "vulnerabilities": []}}
        main.formatter.to_cyclonedx(findings, str(root))
        main.formatter.to_spdx(findings, str(root))
        cyclonedx = json.loads((root / "vulnthree_cyclonedx.cdx.json").read_text(encoding="utf-8"))
        spdx = json.loads((root / "vulnthree_spdx.spdx.json").read_text(encoding="utf-8"))
        if not any(item.get("purl", "").startswith("pkg:pypi/demo@") for item in cyclonedx["components"]):
            raise AssertionError("Installed CLI CycloneDX report lost the PyPI identity")
        if not spdx["packages"][0]["externalRefs"][0]["referenceLocator"].startswith("pkg:pypi/demo@"):
            raise AssertionError("Installed CLI SPDX report lost the PyPI identity")
        print("Installed wheel scan and reports verified")


if __name__ == "__main__":
    verify()
