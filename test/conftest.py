import pytest


def pytest_addoption(parser):
    parser.addoption(
        "--run-external", action="store_true", default=False,
        help="Run legacy integration tests that require external services.",
    )


def pytest_collection_modifyitems(config, items):
    if config.getoption("--run-external"):
        return
    skip = pytest.mark.skip(reason="requires external services; use --run-external")
    for item in items:
        if item.get_closest_marker("external"):
            item.add_marker(skip)