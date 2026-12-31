"""Bounded, non-executing parsing of Composer lockfiles."""

import json
import re
from typing import Dict, List


MAX_COMPOSER_BYTES = 2 * 1024 * 1024
MAX_COMPOSER_PACKAGES = 500
MAX_COMPOSER_DEPENDENCIES = 10000
_PACKAGE_NAME = re.compile(r"[a-z0-9](?:[_.-]?[a-z0-9]+)*/[a-z0-9](?:(?:[_.]|-{1,2})?[a-z0-9]+)*")
_RELEASE_VERSION = re.compile(r"v?[0-9]+(?:\.[0-9]+){0,3}(?:[-+._][A-Za-z0-9][A-Za-z0-9.+-]*)?")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+/-]*")


def valid_composer_identity(name: str, version: str) -> bool:
    return bool(
        isinstance(name, str) and len(name) <= 200 and _PACKAGE_NAME.fullmatch(name)
        and isinstance(version, str) and 1 <= len(version) <= 50
        and _VERSION.fullmatch(version)
    )


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON fields are not supported.")
        result[key] = value
    return result


def parse_composer_lock(raw: bytes) -> List[Dict[str, str]]:
    """Extract package identities and scopes without executing Composer."""
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_COMPOSER_BYTES:
        raise ValueError("composer.lock must be between 1 byte and 2 MiB.")
    try:
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_fields)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Invalid composer.lock JSON.") from exc
    if not isinstance(data, dict) or not all(isinstance(data.get(key), list) for key in ("packages", "packages-dev")):
        raise ValueError("Expected composer.lock with packages and packages-dev; composer.json is not supported.")
    packages = []
    seen = set()
    for section, scope in (("packages", "production"), ("packages-dev", "development")):
        for item in data[section]:
            if not isinstance(item, dict):
                raise ValueError("Invalid Composer package entry.")
            name, version = item.get("name"), item.get("version")
            if not valid_composer_identity(name, version):
                raise ValueError("Invalid Composer package name or version.")
            if name in seen:
                raise ValueError(f"Duplicate Composer package: {name}.")
            seen.add(name)
            packages.append({"name": name, "version": version, "scope": scope})
            if len(packages) > MAX_COMPOSER_PACKAGES:
                raise ValueError("composer.lock contains more than 500 packages.")
    if not packages:
        raise ValueError("composer.lock contains no packages.")
    return packages


def is_composer_release(version: str) -> bool:
    """Only tagged numeric releases can be queried by package version."""
    return bool(_RELEASE_VERSION.fullmatch(version)) and "dev" not in version.lower()


def composer_dependencies(raw: bytes) -> Dict[str, List[str]]:
    """Extract declared package names without retaining constraints or metadata."""
    packages = parse_composer_lock(raw)
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_fields)
    recorded = data.get("_vulnthree_dependencies")
    if recorded is not None and (not isinstance(recorded, dict) or set(recorded) != {p["name"] for p in packages}):
        raise ValueError("Invalid Composer dependency snapshot.")
    graph = {}
    count = 0
    for item in data["packages"] + data["packages-dev"]:
        dependencies = recorded[item["name"]] if recorded is not None else item.get("require", {})
        if recorded is None:
            if not isinstance(dependencies, dict) or not all(
                isinstance(name, str) and isinstance(constraint, str) for name, constraint in dependencies.items()
            ):
                raise ValueError("Invalid Composer package requirements.")
            dependencies = list(dependencies)
        if not isinstance(dependencies, list) or not all(isinstance(name, str) for name in dependencies):
            raise ValueError("Invalid Composer dependency snapshot.")
        names = []
        for name in dependencies:
            if "/" in name:
                if not valid_composer_identity(name, "1"):
                    raise ValueError("Invalid Composer dependency name.")
                names.append(name)
            elif recorded is not None:
                raise ValueError("Invalid Composer dependency name.")
        if len(set(names)) != len(names):
            raise ValueError("Duplicate Composer dependency name.")
        count += len(names)
        if count > MAX_COMPOSER_DEPENDENCIES:
            raise ValueError("composer.lock contains too many dependency relationships.")
        graph[item["name"]] = names
    return graph


def composer_lock_snapshot(packages: List[Dict[str, str]], dependencies=None) -> str:
    """Keep package identities and scopes without retaining repository metadata."""
    data = {"packages": [], "packages-dev": []}
    for package in packages:
        section = "packages" if package["scope"] == "production" else "packages-dev"
        data[section].append({"name": package["name"], "version": package["version"]})
    if dependencies is not None:
        data["_vulnthree_dependencies"] = dependencies
    return json.dumps(data, separators=(",", ":"), ensure_ascii=True)
