"""Lambda Layer scanning — extract packages from a layer ZIP and scan them."""

import os
import re
import tempfile
import zipfile
from typing import List, Tuple


def extract_packages_from_layer(zip_path: str) -> List[Tuple[str, str]]:
    """Extract installed package names and versions from a Lambda Layer ZIP.

    Lambda layers for Python contain packages in:
      - python/lib/python3.x/site-packages/
      - python/

    Returns list of (package_name, version) tuples.
    """
    packages = {}

    with zipfile.ZipFile(zip_path, "r") as zf:
        for name in zf.namelist():
            # Look for .dist-info directories which contain metadata
            # Pattern: .../PACKAGE_NAME-VERSION.dist-info/METADATA
            match = re.search(
                r"([^/]+)-([^/]+)\.dist-info/METADATA$", name
            )
            if match:
                pkg_name = _normalize_package_name(match.group(1))
                version = match.group(2)
                packages[pkg_name] = version
                continue

            # Also check for .egg-info
            match = re.search(
                r"([^/]+)-([^/]+)\.egg-info/PKG-INFO$", name
            )
            if match:
                pkg_name = _normalize_package_name(match.group(1))
                version = match.group(2)
                if pkg_name not in packages:
                    packages[pkg_name] = version

    return [(name, ver) for name, ver in sorted(packages.items())]


def extract_requirements_from_layer(zip_path: str) -> str:
    """Extract packages as requirements.txt format string."""
    packages = extract_packages_from_layer(zip_path)
    if not packages:
        # Fallback: look for a requirements.txt inside the zip
        with zipfile.ZipFile(zip_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith("requirements.txt"):
                    content = zf.read(name).decode("utf-8", errors="ignore")
                    if content.strip():
                        return content

    return "\n".join(f"{name}=={ver}" for name, ver in packages)


def _normalize_package_name(name: str) -> str:
    """Normalize package name (replace - and _ with -, lowercase)."""
    return re.sub(r"[-_.]+", "-", name).lower()
