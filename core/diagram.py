from graphviz import Digraph
import os
import re

def generate_consistent_filename(base_name, extension, output_dir="reports"):
    """Genera un nombre de archivo consistente para todos los reportes."""
    # Sanitizar el nombre base
    safe_base_name = re.sub(r'[^a-zA-Z0-9_.-]', '_', base_name)[:50]
    # Remover dobles guiones bajos
    safe_base_name = re.sub(r'_+', '_', safe_base_name)
    # Remover guiones bajos al inicio o final
    safe_base_name = safe_base_name.strip('_')
    
    # Si el nombre queda vacío, usar un nombre por defecto
    if not safe_base_name:
        safe_base_name = "vulnthree_diagram"
    
    # Generar el nombre de archivo completo
    filename = f"{safe_base_name}.{extension}"
    return os.path.join(output_dir, filename)

def generar_diagrama_dependencias(lib, dependencies, output_dir="reports"):
    # Verificar si el directorio de salida existe, si no, crearlo
    if not os.path.exists(output_dir):
        try:
            os.makedirs(output_dir, exist_ok=True)
            print(f"📁 Directorio de salida creado: {output_dir}")
        except Exception as e:
            print(f"❌ Error al crear el directorio de salida: {e}")
            return
    elif not os.path.isdir(output_dir):
        print(f"❌ El path especificado no es un directorio: {output_dir}")
        return

    dot = Digraph(comment=f"Dependency tree for {lib}")
    dot.attr('node', shape='circle')

    # Nodo raíz
    dot.node(lib, label=lib)

    for dep in dependencies:
        dep_name = dep.split(";")[0].strip()  # Limpiar condiciones extra
        dot.node(dep_name, label=dep_name)
        dot.edge(lib, dep_name)  # Corregido: la librería depende de sus dependencias

    # Generar nombre de archivo consistente
    safe_lib_name = re.sub(r'[^a-zA-Z0-9_.-]', '_', lib.replace('==', '_'))
    path = generate_consistent_filename(safe_lib_name, "deps.png", output_dir)
    dot.render(path.replace('.png', ''), format='png', cleanup=True)
    print(f"📊 Diagrama generado en: {path}")
