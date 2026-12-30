# test_pypi.py - Moved from test/ root

import requests
import pytest

pytestmark = pytest.mark.external


def test_pypi_api():
    response = requests.get("https://pypi.org/pypi/flask/json", timeout=10)
    response.raise_for_status()
    info = response.json()["info"]
    assert info["name"].lower() == "flask"
    assert info["version"]


if __name__ == "__main__":
    test_pypi_api()
