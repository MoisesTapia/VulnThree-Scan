"""Strict, non-executing validation of pinned Python requirements."""

import re
from typing import List, Tuple

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version


def parse_pinned_requirements(content: str) -> List[Tuple[str, str]]:
    """Return exact package versions or reject the entire input with line numbers."""
    if not isinstance(content, str):
        raise ValueError("Requirements content must be text.")

    packages = []
    errors = []
    seen = {}
    for line_number, raw_line in enumerate(content.splitlines(), 1):
        line = re.split(r"\s+#", raw_line, maxsplit=1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if len(line) > 1000:
            errors.append(f"Line {line_number}: entry exceeds 1000 characters.")
            continue
        try:
            requirement = Requirement(line)
        except InvalidRequirement:
            errors.append(f"Line {line_number}: invalid or unsupported requirement.")
            continue
        if requirement.url or requirement.marker or requirement.extras:
            errors.append(f"Line {line_number}: URLs, markers and extras are not supported.")
            continue
        specifiers = list(requirement.specifier)
        if len(specifiers) != 1 or specifiers[0].operator != "==":
            errors.append(f"Line {line_number}: an exact version (name==version) is required.")
            continue
        version = specifiers[0].version
        try:
            Version(version)
        except InvalidVersion:
            errors.append(f"Line {line_number}: invalid or wildcard version.")
            continue
        name = requirement.name
        if len(name) > 128 or len(version) > 64:
            errors.append(f"Line {line_number}: package name or version is too long.")
            continue
        normalized_name = canonicalize_name(name)
        if normalized_name in seen:
            errors.append(f"Line {line_number}: duplicate package from line {seen[normalized_name]}.")
            continue
        seen[normalized_name] = line_number
        packages.append((name, version))

    if not packages and not errors:
        errors.append("No pinned packages found.")
    if errors:
        raise ValueError("\n".join(errors))
    return packages
