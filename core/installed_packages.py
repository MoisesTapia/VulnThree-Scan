"""Queries for packages installed in the current pip environment."""

import subprocess
from typing import List

from .utils import sanitize_input


def get_installed_libraries() -> List[str]:
    try:
        output = subprocess.check_output(["pip", "freeze"], timeout=300).decode()
    except subprocess.TimeoutExpired:
        print("❌ Command 'pip freeze' timed out after 300 seconds.")
        return []
    libraries = [line.strip() for line in output.splitlines() if "==" in line]
    sanitized_libs = []
    for lib in libraries:
        sanitized_name = sanitize_input(lib.split("==")[0])
        if sanitized_name:
            sanitized_libs.append(sanitized_name)
    return sanitized_libs


def get_installed_version(package_name: str) -> str:
    package_name = sanitize_input(package_name)
    try:
        if not package_name:
            return "unknown"
        output = subprocess.check_output(["pip", "show", package_name], timeout=300).decode()
        for line in output.splitlines():
            if line.startswith("Version:"):
                return line.split(":", 1)[1].strip()
    except subprocess.TimeoutExpired:
        print(f"❌ Command 'pip show {package_name}' timed out after 300 seconds.")
        return "unknown"
    except subprocess.CalledProcessError:
        return "unknown"
    return "unknown"
