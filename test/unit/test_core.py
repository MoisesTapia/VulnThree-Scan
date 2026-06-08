# test/unit/test_core.py
from core.utils import mostrar_tabla_resultados
# test/conftest.py
from test.fixtures.common_fixtures import *


def test_mostrar_tabla_resultados_con_vulnerabilidades(results_con_vulnerabilidades, capsys):
    mostrar_tabla_resultados(results_con_vulnerabilidades)
    output = capsys.readouterr().out

    assert "📘 Librería: flask==2.0.0" in output
    assert "OSV-123" in output
    assert "HIGH" in output
    assert "CVE-2023-1234" in output
    assert "OSV-456" in output
    assert "MEDIUM" in output
    assert "N/A" in output

def test_mostrar_tabla_resultados_sin_vulnerabilidades(results_sin_vulnerabilidades, capsys):
    mostrar_tabla_resultados(results_sin_vulnerabilidades)
    output = capsys.readouterr().out

    assert "📘 Librería: requests==2.25.1" in output
    assert "✅ Sin vulnerabilidades reportadas en OSV" in output