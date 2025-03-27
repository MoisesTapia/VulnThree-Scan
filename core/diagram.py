from graphviz import Digraph
import os

def generar_diagrama_dependencias(lib, dependencies, output_dir="reports"):
    os.makedirs(output_dir, exist_ok=True)

    dot = Digraph(comment=f"Dependency tree for {lib}")
    dot.attr('node', shape='circle')

    # Nodo raíz
    dot.node(lib, label=lib)

    for dep in dependencies:
        dep_name = dep.split(";")[0].strip()  # Limpiar condiciones extra
        dot.node(dep_name, label=dep_name)
        dot.edge(dep_name, lib)

    path = os.path.join(output_dir, f"{lib.replace('==', '_')}_deps.png")
    dot.render(path, format='png', cleanup=True)
    print(f"📊 Diagrama generado en: {path}")
