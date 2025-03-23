import json
import os
from datetime import datetime

def to_json(data, output_dir="reports"):
    """Guarda los resultados en formato JSON plano."""
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, "output.json")
    with open(path, "w") as f:
        json.dump(data, f, indent=4)
    print(f"✅ Reporte JSON guardado en: {path}")


def to_cyclonedx(data, output_dir="reports"):
    """Prepara y guarda reporte en formato CycloneDX (por implementar)."""
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, "output.cdx.json")

    # Placeholder
    with open(path, "w") as f:
        json.dump({"message": "Formato CycloneDX aún no implementado."}, f, indent=4)
    print(f"⚠️  Reporte CycloneDX (simulado) guardado en: {path}")


def to_spdx(data, output_dir="reports"):
    """Prepara y guarda reporte en formato SPDX (por implementar)."""
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, "output.spdx.json")

    # Placeholder
    with open(path, "w") as f:
        json.dump({"message": "Formato SPDX aún no implementado."}, f, indent=4)
    print(f"⚠️  Reporte SPDX (simulado) guardado en: {path}")


def to_swid(data, output_dir="reports"):
    """Prepara y guarda reporte en formato SWID (por implementar)."""
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, "output.swid.json")

    # Placeholder
    with open(path, "w") as f:
        json.dump({"message": "Formato SWID aún no implementado."}, f, indent=4)
    print(f"⚠️  Reporte SWID (simulado) guardado en: {path}")
