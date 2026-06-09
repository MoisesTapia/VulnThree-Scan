from graphviz import Digraph
import os
import re

from core.formatter import generate_consistent_filename

def generar_diagrama_dependencias(lib, dependencies, output_dir="reports"):
    # Verificar si el directorio de salida existe, si no, crearlo
    if not os.path.exists(output_dir):
        try:
            os.makedirs(output_dir, exist_ok=True)
            print(f"📁 Output directory created: {output_dir}")
        except Exception as e:
            print(f"❌ Error creating output directory: {e}")
            return
    elif not os.path.isdir(output_dir):
        print(f"❌ The specified path is not a directory: {output_dir}")
        return

    dot = Digraph(comment=f"Dependency tree for {lib}")
    dot.attr('node', shape='circle')

    # Root node
    dot.node(lib, label=lib)

    for dep in dependencies:
        dep_name = dep.split(";")[0].strip()  # Clean extra conditions
        dot.node(dep_name, label=dep_name)
        dot.edge(lib, dep_name)  # Fixed: the library depends on its dependencies

    # Generate consistent filename
    safe_lib_name = re.sub(r'[^a-zA-Z0-9_.-]', '_', lib.replace('==', '_'))
    path = generate_consistent_filename(safe_lib_name, "deps.png", output_dir)
    dot.render(path.replace('.png', ''), format='png', cleanup=True)
    print(f"📊 Diagram generated in: {path}")
