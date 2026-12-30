"""Resolve pinned package artifacts and retain their reported provenance."""

import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Optional, Tuple
from urllib.parse import urlsplit

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from .requirements import parse_pinned_requirements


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


def resolve_dependencies(package: str, include_transitive: bool = True) -> DependencyResolution:
    """Resolve a single pin with pip, failing unless the reported root matches it."""
    parsed = parse_pinned_requirements(package)
    if len(parsed) != 1:
        raise ValueError("Dependency resolution requires exactly one pinned package.")
    name, version = parsed[0]
    pin = f"{name}=={version}"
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
    requirements = root_item["metadata"].get("requires_dist") or []
    if not isinstance(requirements, list) or not all(isinstance(req, str) for req in requirements):
        raise RuntimeError("Dependency report contains invalid declared requirements.")
    dependencies = tuple(artifact for artifact, _ in artifacts if artifact is not root)
    names = [canonicalize_name(artifact.name) for artifact in dependencies]
    if len(names) != len(set(names)):
        raise RuntimeError("Dependency report contains duplicate packages.")
    return DependencyResolution(name, version, root, dependencies, tuple(requirements))


def describe_artifact(artifact: ResolvedArtifact) -> str:
    result = f"{artifact.name}=={artifact.version} (source: {artifact.source}"
    if artifact.sha256:
        result += f", sha256: {artifact.sha256}"
    return result + ")"


def declared_dependency_names(result: DependencyResolution):
    names = []
    seen = set()
    for requirement in result.requirements:
        try:
            name = Requirement(requirement).name
        except InvalidRequirement as exc:
            raise RuntimeError("Dependency report contains an invalid requirement.") from exc
        key = canonicalize_name(name)
        if key not in seen:
            names.append(name)
            seen.add(key)
    return names
