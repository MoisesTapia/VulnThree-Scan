"""Resolve pinned package artifacts and retain their reported provenance."""

import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Optional, Tuple, Union
from urllib.parse import quote, urlsplit

import requests
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from .requirements import parse_pinned_requirements
from . import http_client


@dataclass(frozen=True)
class ResolvedArtifact:
    name: str
    version: str
    source: str
    sha256: Optional[str]


@dataclass(frozen=True)
class DependencyResolution:
    requested_name: str
    requested_version: str
    root: ResolvedArtifact
    dependencies: Tuple[ResolvedArtifact, ...]
    requirements: Tuple[str, ...]
    artifact_declarations: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()


@dataclass(frozen=True)
class DeclaredDependencyMetadata:
    requested_name: str
    requested_version: str
    name: str
    version: str
    source: str
    requirements: Tuple[str, ...]
    requirements_available: bool = True


def fetch_pypi_declared_dependencies(package: str) -> DeclaredDependencyMetadata:
    """Read PyPI release metadata without downloading or executing artifacts."""
    parsed = parse_pinned_requirements(package)
    if len(parsed) != 1:
        raise ValueError("Dependency lookup requires exactly one pinned package.")
    name, version = parsed[0]
    pin = f"{name}=={version}"
    url = f"https://pypi.org/pypi/{canonicalize_name(name)}/{quote(version, safe='')}/json"
    try:
        with http_client.request("get", url, stream=True, allow_redirects=False) as response:
            if response.status_code != 200:
                raise RuntimeError(f"Could not retrieve PyPI metadata for {pin} (HTTP {response.status_code}).")
            content = bytearray()
            for chunk in response.iter_content(chunk_size=65536):
                content.extend(chunk)
                if len(content) > 2 * 1024 * 1024:
                    raise RuntimeError(f"PyPI metadata for {pin} exceeds the size limit.")
            data = json.loads(content)
    except (requests.RequestException, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Could not retrieve valid PyPI metadata for {pin}.") from exc

    info = data.get("info") if isinstance(data, dict) else None
    if not isinstance(info, dict):
        raise RuntimeError(f"PyPI metadata for {pin} is invalid.")
    actual_name, actual_version = info.get("name"), info.get("version")
    if not isinstance(actual_name, str) or not isinstance(actual_version, str):
        raise RuntimeError(f"PyPI metadata for {pin} lacks a package name or version.")
    try:
        actual = parse_pinned_requirements(f"{actual_name}=={actual_version}")
        if (len(actual) != 1 or actual[0] != (actual_name, actual_version)
                or canonicalize_name(actual_name) != canonicalize_name(name)
                or Version(actual_version) != Version(version)):
            raise ValueError("Mismatched package identity")
    except ValueError as exc:
        raise RuntimeError(f"PyPI metadata does not match the requested package {pin}.") from exc
    requirements = _declared_requirements({"metadata": info})
    _dependency_names(requirements)
    return DeclaredDependencyMetadata(
        name, version, actual_name, actual_version, "https://pypi.org",
        requirements, info.get("requires_dist") is not None,
    )


def _source_origin(url):
    if not isinstance(url, str):
        raise RuntimeError("Dependency report is missing artifact provenance.")
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme == "file" and not parts.netloc:
            return "file://"
        if scheme not in ("http", "https", "file", "git+https", "git+http", "git+ssh", "ssh"):
            raise ValueError("Unsupported source")
        host = (parts.hostname or "").encode("idna").decode("ascii")
        if not host or not re.fullmatch(r"[a-zA-Z0-9.:-]+", host):
            raise ValueError("Invalid host")
        port = parts.port
    except (ValueError, UnicodeError) as exc:
        raise RuntimeError("Dependency report contains an invalid artifact source.") from exc
    if ":" in host:
        host = f"[{host}]"
    return f"{scheme}://{host}" + (f":{port}" if port is not None else "")


def _artifact(item):
    if not isinstance(item, dict) or not isinstance(item.get("metadata"), dict):
        raise RuntimeError("Dependency report contains invalid package metadata.")
    metadata = item["metadata"]
    name, version = metadata.get("name"), metadata.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        raise RuntimeError("Dependency report contains a package without a name or version.")
    try:
        parsed = parse_pinned_requirements(f"{name}=={version}")
    except ValueError as exc:
        raise RuntimeError("Dependency report contains an invalid package name or version.") from exc
    if len(parsed) != 1 or parsed[0] != (name, version):
        raise RuntimeError("Dependency report contains an invalid package name or version.")

    info = item.get("download_info")
    if not isinstance(info, dict):
        raise RuntimeError("Dependency report is missing artifact provenance.")
    source = _source_origin(info.get("url"))
    archive = info.get("archive_info") or {}
    if not isinstance(archive, dict) or not isinstance(archive.get("hashes", {}), dict):
        raise RuntimeError("Dependency report contains invalid artifact hashes.")
    sha256 = archive.get("hashes", {}).get("sha256")
    if sha256 is not None:
        if not isinstance(sha256, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", sha256):
            raise RuntimeError("Dependency report contains an invalid artifact hash.")
        sha256 = sha256.lower()
    return ResolvedArtifact(name, version, source, sha256)


def resolve_dependencies(
    package: str, include_transitive: bool = True, *, allow_unsafe_build: bool = False,
) -> DependencyResolution:
    """Resolve with pip only when the caller explicitly accepts package code execution."""
    parsed = parse_pinned_requirements(package)
    if len(parsed) != 1:
        raise ValueError("Dependency resolution requires exactly one pinned package.")
    name, version = parsed[0]
    pin = f"{name}=={version}"
    if allow_unsafe_build is not True:
        raise RuntimeError(
            "Pip dependency resolution may execute package code; explicitly enable "
            "--allow-unsafe-build only for trusted packages."
        )
    with tempfile.TemporaryDirectory() as tmpdir:
        venv_path = os.path.join(tmpdir, "venv")
        report_path = os.path.join(tmpdir, "resolved.json")
        pip_path = os.path.join(venv_path, "Scripts", "pip.exe") if os.name == "nt" else os.path.join(
            venv_path, "bin", "pip"
        )
        try:
            subprocess.run([sys.executable, "-m", "venv", venv_path], check=True, timeout=300,
                           capture_output=True)
            command = [pip_path, "install", pin, "--dry-run", "--ignore-installed",
                       "--no-input", "--disable-pip-version-check", "--report", report_path]
            if not include_transitive:
                command.append("--no-deps")
            subprocess.run(command, check=True, capture_output=True, timeout=300)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Could not resolve {pin}: pip timed out.") from exc
        except (subprocess.CalledProcessError, OSError) as exc:
            raise RuntimeError(f"Could not resolve {pin}: pip failed or the package is unavailable.") from exc

        try:
            with open(report_path, encoding="utf-8") as report:
                data = json.load(report)
        except (OSError, ValueError) as exc:
            raise RuntimeError(f"Could not resolve {pin}: pip did not produce a valid report.") from exc

    if not isinstance(data, dict) or not isinstance(data.get("install"), list):
        raise RuntimeError("Dependency report contains an invalid install list.")
    artifacts = [(_artifact(item), item) for item in data["install"]]
    roots = [(artifact, item) for artifact, item in artifacts
             if canonicalize_name(artifact.name) == canonicalize_name(name)]
    if len(roots) != 1 or Version(roots[0][0].version) != Version(version):
        raise RuntimeError(f"Dependency report does not contain the requested root package {pin}.")
    root, root_item = roots[0]
    dependencies = tuple(artifact for artifact, _ in artifacts if artifact is not root)
    names = [canonicalize_name(artifact.name) for artifact in dependencies]
    if len(names) != len(set(names)):
        raise RuntimeError("Dependency report contains duplicate packages.")
    requirements = _declared_requirements(root_item)
    declarations = tuple(
        (canonicalize_name(artifact.name), tuple(_dependency_names(_declared_requirements(item))))
        for artifact, item in artifacts if artifact is not root
    )
    return DependencyResolution(name, version, root, dependencies, requirements, declarations)


def describe_artifact(artifact: ResolvedArtifact) -> str:
    result = f"{artifact.name}=={artifact.version} (source: {artifact.source}"
    if artifact.sha256:
        result += f", sha256: {artifact.sha256}"
    return result + ")"


def _declared_requirements(item):
    requirements = item["metadata"].get("requires_dist")
    if requirements is None:
        return ()
    if not isinstance(requirements, list) or not all(isinstance(req, str) for req in requirements):
        raise RuntimeError("Dependency report contains invalid declared requirements.")
    return tuple(requirements)


def _dependency_names(requirements):
    names = []
    seen = set()
    for requirement in requirements:
        try:
            name = Requirement(requirement).name
        except InvalidRequirement as exc:
            raise RuntimeError("Dependency report contains an invalid requirement.") from exc
        key = canonicalize_name(name)
        if key not in seen:
            names.append(name)
            seen.add(key)
    return names


def declared_dependency_names(result: Union[DependencyResolution, DeclaredDependencyMetadata]):
    return _dependency_names(result.requirements)
