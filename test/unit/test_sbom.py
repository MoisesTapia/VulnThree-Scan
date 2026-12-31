import json

import pytest

from web.scans.sbom import parse_sbom


@pytest.mark.parametrize(("format", "content"), [
    ("cyclonedx-json", json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "components": [{"name": "demo", "version": "1.0", "purl": "pkg:pypi/demo@1.0"},
                       {"name": "web", "version": "2", "purl": "pkg:npm/web@2"}],
    })),
    ("cyclonedx-xml", """<bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components>
        <component type="library"><name>demo</name><version>1.0</version><purl>pkg:pypi/demo@1.0</purl></component>
        <component type="library"><name>web</name><version>2</version><purl>pkg:npm/web@2</purl></component>
        </components></bom>"""),
    ("spdx-json", json.dumps({
        "spdxVersion": "SPDX-2.3",
        "packages": [{"name": "demo", "versionInfo": "1.0",
                      "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/demo@1.0"}]},
                     {"name": "web", "versionInfo": "2",
                      "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/web@2"}]}],
    })),
    ("spdx-tag", """SPDXVersion: SPDX-2.3
PackageName: demo
PackageVersion: 1.0
ExternalRef: PACKAGE-MANAGER purl pkg:pypi/demo@1.0
PackageName: web
PackageVersion: 2
ExternalRef: PACKAGE-MANAGER purl pkg:npm/web@2
"""),
])
def test_extract_python_and_mark_other_ecosystems(format, content):
    result = parse_sbom(content.encode(), format)
    assert result.requirements == "demo==1.0"
    assert result.skipped == 1
    assert [item["status"] for item in result.components] == ["ready", "skipped"]


def test_nested_components_duplicates_and_ambiguous_versions():
    content = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"name": "demo", "version": "1", "purl": "pkg:pypi/demo@1", "components": [
            {"name": "other", "version": "2", "purl": "pkg:pypi/other@2"},
            {"name": "other", "version": "2.0", "purl": "pkg:pypi/other@2.0"},
        ]},
        {"name": "demo", "version": "2", "purl": "pkg:pypi/demo@2"},
    ]}
    result = parse_sbom(json.dumps(content).encode(), "cyclonedx-json")
    assert result.requirements == "other==2"
    assert result.skipped == 2
    assert [item["status"] for item in result.components] == ["skipped", "ready", "duplicate", "skipped"]


@pytest.mark.parametrize(("format", "content"), [
    ("cyclonedx-json", json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "components": [{"name": "first", "version": "1", "purl": "pkg:pypi/first@1", "bom-ref": "a"},
                       {"name": "second", "version": "2", "purl": "pkg:pypi/second@2", "bom-ref": "b"}],
        "dependencies": [{"ref": "a", "dependsOn": ["b", "missing"]}],
    })),
    ("cyclonedx-xml", """<bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components>
        <component bom-ref="a"><name>first</name><version>1</version><purl>pkg:pypi/first@1</purl></component>
        <component bom-ref="b"><name>second</name><version>2</version><purl>pkg:pypi/second@2</purl></component>
        </components><dependencies><dependency ref="a"><dependency ref="b"/><dependency ref="missing"/>
        </dependency></dependencies></bom>"""),
    ("spdx-json", json.dumps({
        "spdxVersion": "SPDX-2.3", "packages": [
            {"SPDXID": "a", "name": "first", "versionInfo": "1",
             "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/first@1"}]},
            {"SPDXID": "b", "name": "second", "versionInfo": "2",
             "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/second@2"}]}],
        "relationships": [{"spdxElementId": "b", "relationshipType": "DEPENDENCY_OF", "relatedSpdxElement": "a"},
                          {"spdxElementId": "a", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "missing"}],
    })),
    ("spdx-tag", """SPDXVersion: SPDX-2.3
PackageName: first
SPDXID: a
PackageVersion: 1
ExternalRef: PACKAGE-MANAGER purl pkg:pypi/first@1
PackageName: second
SPDXID: b
PackageVersion: 2
ExternalRef: PACKAGE-MANAGER purl pkg:pypi/second@2
Relationship: a DEPENDS_ON b
Relationship: a DEPENDS_ON missing
"""),
])
def test_dependency_relationships_are_preserved_without_raw_references(format, content):
    parsed = parse_sbom(content.encode(), format)
    assert parsed.components[0]["dependency_indices"] == [1]
    assert parsed.components[0]["unresolved_dependencies"] == 1
    assert parsed.components[1]["dependency_indices"] == []
    assert "missing" not in json.dumps(parsed.components)


def test_ambiguous_sbom_reference_does_not_invent_an_edge():
    content = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"name": "first", "version": "1", "purl": "pkg:pypi/first@1", "bom-ref": "a"},
        {"name": "second", "version": "2", "purl": "pkg:pypi/second@2", "bom-ref": "b"},
        {"name": "third", "version": "3", "purl": "pkg:pypi/third@3", "bom-ref": "b"},
    ], "dependencies": [{"ref": "a", "dependsOn": ["b"]}]}
    parsed = parse_sbom(json.dumps(content).encode(), "cyclonedx-json")
    assert parsed.components[0]["dependency_indices"] == []
    assert parsed.components[0]["unresolved_dependencies"] == 1


def test_mixed_inventory_scan_preserves_ecosystems_and_unknown_scope(monkeypatch):
    from web.scans.sbom import scan_sbom_inventory

    content = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"name": "demo", "version": "1", "purl": "pkg:pypi/demo@1"},
        {"name": "vendor/demo", "version": "2", "purl": "pkg:composer/vendor/demo@2"},
        {"name": "vendor/tool", "version": "dev-main", "purl": "pkg:composer/vendor/tool@dev-main"},
    ]}
    calls = []

    def fake_osv(name, version, ecosystem="PyPI"):
        calls.append((name, version, ecosystem))
        return {"version": version, "vulnerabilities": []}

    monkeypatch.setattr("core.scanner.osv_vuln_check", fake_osv)
    parsed = parse_sbom(json.dumps(content).encode(), "cyclonedx-json")
    results = scan_sbom_inventory(parsed.requirements)
    assert calls == [("demo", "1", "PyPI"), ("vendor/demo", "2", "Packagist")]
    assert results["vendor/demo"]["scope"] == "unknown"
    assert results["vendor/tool"]["coverage_status"] == "skipped"
    assert parsed.skipped == 0


def test_composer_sbom_rejects_conflicting_versions_and_snapshot_duplicates():
    from web.scans.sbom import scan_sbom_inventory

    content = {"spdxVersion": "SPDX-2.3", "packages": [
        {"name": "vendor/demo", "versionInfo": version,
         "externalRefs": [{"referenceType": "purl", "referenceLocator": f"pkg:composer/vendor/demo@{version}"}]}
        for version in ("1", "2")
    ]}
    parsed = parse_sbom(json.dumps(content).encode(), "spdx-json")
    assert parsed.skipped == 2 and not parsed.requirements
    snapshot = json.dumps({"schema": "vulnthree-sbom-v1", "python": [],
                           "composer": [{"name": "vendor/demo", "version": "1"}] * 2})
    with pytest.raises(ValueError, match="snapshot"):
        scan_sbom_inventory(snapshot)


def test_unverifiable_identities_and_incomplete_compositions_are_partial():
    content = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"name": "demo", "version": "1", "purl": "pkg:pypi/demo@2"},
        {"name": "private", "version": "1", "purl": "pkg:pypi/private@1?repository_url=https%3A%2F%2Fexample.com"},
        {"name": "unknown", "version": "1"},
    ], "compositions": [{"aggregate": "incomplete"}], "services": [{"name": "service"}]}
    result = parse_sbom(json.dumps(content).encode(), "cyclonedx-json")
    assert not result.requirements
    assert result.skipped == 5
    assert "example.com" not in json.dumps(result.components)


@pytest.mark.parametrize(("format", "filename", "generator"), [
    ("cyclonedx-json", "vulnthree_cyclonedx.cdx.json", "to_cyclonedx"),
    ("spdx-json", "vulnthree_spdx.spdx.json", "to_spdx"),
])
def test_generated_sbom_identifies_python_artifact_for_import(tmp_path, format, filename, generator):
    from core import __version__, formatter

    getattr(formatter, generator)({"demo": {"version": "1.0+local", "vulnerabilities": []}}, str(tmp_path))
    if format == "cyclonedx-json":
        components = json.loads((tmp_path / filename).read_text())["components"]
        assert any(item.get("name") == "vulnthree" and item.get("version") == __version__
                   for item in components)
    result = parse_sbom((tmp_path / filename).read_bytes(), format)
    assert result.requirements == "demo==1.0+local"


def test_generated_sbom_does_not_infer_purl_from_multiple_pins(capsys):
    from core.formatter import _python_identity

    _, _, purl = _python_identity("first==1\nsecond", "2")
    assert purl is None
    assert "Cannot identify" in capsys.readouterr().out


def test_sbom_child_process_scans_requirements(monkeypatch, tmp_path):
    import io
    import os
    import sys

    from web.scans import compute

    monkeypatch.setattr("core.scanner.osv_vuln_check", lambda name, version: {
        "version": version, "vulnerabilities": [],
    })
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({
        "scan_type": "sbom", "packages_input": "demo==1",
    })))
    output = tmp_path / "output.json"
    with output.open("wb") as stream:
        monkeypatch.setattr(sys, "argv", ["compute", str(os.dup(stream.fileno()))])
        compute.main()
    assert json.loads(output.read_text())["demo"]["version"] == "1"


def test_sbom_limits_size_and_component_count():
    with pytest.raises(ValueError, match="2 MiB"):
        parse_sbom(b"x" * (2 * 1024 * 1024 + 1), "spdx-json")
    document = {"spdxVersion": "SPDX-2.3", "packages": [{"name": "item"}] * 501}
    with pytest.raises(ValueError, match="500 components"):
        parse_sbom(json.dumps(document).encode(), "spdx-json")


def test_invalid_component_text_is_not_persisted_or_scanned():
    document = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"name": "demo\u0000", "version": "1", "purl": "pkg:pypi/demo@1"},
    ]}
    result = parse_sbom(json.dumps(document).encode(), "cyclonedx-json")
    assert result.skipped == 1
    assert not result.requirements
    assert "\u0000" not in json.dumps(result.components)


@pytest.mark.parametrize(("format", "content"), [
    ("cyclonedx-json", b'{"bomFormat":"CycloneDX","bomFormat":"CycloneDX","specVersion":"1.5"}'),
    ("cyclonedx-json", b'{"bomFormat":"CycloneDX","specVersion":"1.7","components":[]}'),
    ("spdx-json", b'{"spdxVersion":"SPDX-3.0","packages":[]}'),
    ("cyclonedx-xml", b'<!DOCTYPE bom [<!ENTITY x "x">]><bom xmlns="http://cyclonedx.org/schema/bom/1.5">&x;</bom>'),
    ("spdx-tag", b'SPDXVersion: SPDX-2.3\nPackageName: x\nPackageComment: <text>unclosed'),
])
def test_rejects_unsupported_malformed_or_unsafe_documents(format, content):
    with pytest.raises(ValueError):
        parse_sbom(content, format)
