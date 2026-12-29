"""Lambda Layer scanning — extract packages from a layer ZIP and scan them."""

import re
import zipfile
import zlib
from typing import List, Tuple

from web.security import MAX_REQUIREMENTS_LENGTH


MAX_LAYER_ENTRIES = 10000
MAX_LAYER_UNCOMPRESSED_SIZE = 100 * 1024 * 1024


def _validated_entries(archive):
    entries = archive.infolist()
    if len(entries) > MAX_LAYER_ENTRIES:
        raise ValueError(f"Lambda Layer ZIP contains more than {MAX_LAYER_ENTRIES} entries.")
    if sum(info.file_size for info in entries) > MAX_LAYER_UNCOMPRESSED_SIZE:
        raise ValueError("Lambda Layer ZIP exceeds the uncompressed size limit (100MB).")
    if any(info.flag_bits & 1 for info in entries):
        raise ValueError("Encrypted Lambda Layer ZIP entries are not supported.")
    return entries


def _extract_packages(entries):
    packages = {}
    for info in entries:
        name = info.filename
        match = re.search(r"([^/]+)-([^/]+)\.dist-info/METADATA$", name)
        if match:
            pkg_name = _normalize_package_name(match.group(1))
            version = match.group(2)
            packages[pkg_name] = version
            continue

        match = re.search(r"([^/]+)-([^/]+)\.egg-info/PKG-INFO$", name)
        if match:
            pkg_name = _normalize_package_name(match.group(1))
            version = match.group(2)
            if pkg_name not in packages:
                packages[pkg_name] = version

    return [(name, ver) for name, ver in sorted(packages.items())]


def extract_packages_from_layer(zip_path: str) -> List[Tuple[str, str]]:
    """Extract package names and versions from bounded ZIP metadata."""
    try:
        with zipfile.ZipFile(zip_path, "r") as archive:
            return _extract_packages(_validated_entries(archive))
    except zipfile.BadZipFile as exc:
        raise ValueError("Invalid or corrupt Lambda Layer ZIP.") from exc


def extract_requirements_from_layer(zip_path: str) -> str:
    """Extract packages as requirements.txt format string."""
    try:
        with zipfile.ZipFile(zip_path, "r") as archive:
            entries = _validated_entries(archive)
            packages = _extract_packages(entries)
            if packages:
                return "\n".join(f"{name}=={ver}" for name, ver in packages)
            for info in entries:
                if info.filename.endswith("requirements.txt") and not info.is_dir():
                    if info.file_size > MAX_REQUIREMENTS_LENGTH:
                        raise ValueError("Layer requirements file exceeds the 50KB limit.")
                    chunks = []
                    size = 0
                    with archive.open(info) as source:
                        while True:
                            chunk = source.read(min(8192, MAX_REQUIREMENTS_LENGTH + 1 - size))
                            if not chunk:
                                break
                            size += len(chunk)
                            if size > MAX_REQUIREMENTS_LENGTH:
                                raise ValueError("Layer requirements file exceeds the 50KB limit.")
                            chunks.append(chunk)
                    content = b"".join(chunks).decode("utf-8")
                    if content.strip():
                        return content
            return ""
    except (zipfile.BadZipFile, EOFError, UnicodeDecodeError, RuntimeError, NotImplementedError, zlib.error) as exc:
        raise ValueError("Invalid or corrupt Lambda Layer ZIP.") from exc


def _normalize_package_name(name: str) -> str:
    """Normalize package name (replace - and _ with -, lowercase)."""
    return re.sub(r"[-_.]+", "-", name).lower()
