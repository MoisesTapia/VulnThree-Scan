# test/integration/test_get_resolved.py
import pytest

from core.utils import get_resolved_dependencies_list

pytestmark = pytest.mark.external


def test_get_resolved_dependencies_list_real():
    resolved = get_resolved_dependencies_list("flask==2.0", allow_unsafe_build=True)

    # flask==2.0 tiene dependencias como Werkzeug, Jinja2, etc.
    assert isinstance(resolved, list)
    assert any("werkzeug==" in dep.lower() for dep in resolved)
    assert any("jinja2==" in dep.lower() for dep in resolved)
