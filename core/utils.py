from tabulate import tabulate
import tempfile
import subprocess
import sys
import os
import json
import matplotlib.pyplot as plt
import networkx as nx
import re


def mostrar_tabla_resultados(results):
    """Muestra resultados en tabla solo con ID, Severidad y CVE."""
    for lib, data in results.items():
        print(f"\n📘 Librería: {lib}=={data['version']}")
        vulns = data.get("vulnerabilities", [])

        if not vulns:
            print("✅ Sin vulnerabilidades reportadas en OSV\n")
            continue

        tabla = []
        for vuln in vulns:
            # Extraer solo los aliases que contienen "CVE-"
            cves = [a for a in vuln.get("aliases", []) if "CVE-" in a]
            cve_str = ", ".join(cves) if cves else "N/A"

            tabla.append([
                vuln.get("id", "N/A"),
                vuln.get("severity", "UNKNOWN"),
                cve_str
            ])

        headers = ["ID", "Severidad", "CVE"]
        print(tabulate(tabla, headers=headers, tablefmt="fancy_grid"))


def sanitize_input(input_str):
    """Sanitiza las entradas para prevenir inyecciones de comandos.
    
    Legacy wrapper - use sanitize_package_name, sanitize_version, or
    sanitize_file_path for more specific validation.
    """
    if not isinstance(input_str, str):
        raise ValueError("Input must be a string")
    
    # Eliminar caracteres peligrosos para shell injection
    dangerous_chars = [';', '&', '|', '`', '$', '(', ')', '{', '}', '<', '>']
    for char in dangerous_chars:
        input_str = input_str.replace(char, '')
    
    # Limitar la longitud
    input_str = input_str[:200]
    
    return input_str.strip()


# Patron PEP 508 para nombres de paquetes validos
PACKAGE_NAME_PATTERN = re.compile(r'^([A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?)$')

# Patron para versiones validas (PEP 440 simplificado)
VERSION_PATTERN = re.compile(r'^[0-9]+(\.[0-9]+)*([a-zA-Z0-9._-]*)$')


def sanitize_package_name(name):
    """Valida y sanitiza un nombre de paquete PyPI segun PEP 508."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Package name must be a non-empty string")
    
    name = name.strip()[:128]
    
    if not PACKAGE_NAME_PATTERN.match(name):
        raise ValueError(f"Invalid package name: {name}")
    
    return name


def sanitize_version(version):
    """Valida y sanitiza una version de paquete."""
    if not isinstance(version, str) or not version.strip():
        raise ValueError("Version must be a non-empty string")
    
    version = version.strip()[:64]
    
    if not VERSION_PATTERN.match(version):
        raise ValueError(f"Invalid version: {version}")
    
    return version


def sanitize_file_path(path):
    """Valida una ruta de archivo sin modificar caracteres validos de rutas."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError("File path must be a non-empty string")
    
    # Prevenir traversal
    if '..' in path:
        raise ValueError("Path traversal detected")
    
    # No eliminar caracteres validos de rutas como / y .
    dangerous_chars = [';', '&', '|', '`', '$', '(', ')', '{', '}', '<', '>']
    for char in dangerous_chars:
        if char in path:
            raise ValueError(f"Dangerous character in path")
    
    return path.strip()[:500]



def get_resolved_dependencies_list(package):
    """Obtiene la lista de dependencias resueltas para un paquete dado."""
    # Sanitizar entrada
    package = sanitize_input(package)
    
    try:
        lib_name, lib_version = [part.strip() for part in package.strip().split("==")]
    except ValueError:
        print(" Formato inválido. Usa el formato: paquete==versión (ej: flask==2.0)")
        return []

    with tempfile.TemporaryDirectory() as tmpdir:
        # Verificar permisos del directorio temporal
        if not os.access(tmpdir, os.R_OK | os.W_OK | os.X_OK):
            print("❌ No se tienen permisos adecuados para el directorio temporal.")
            return []
        
        venv_path = os.path.join(tmpdir, "venv")
        report_path = os.path.join(tmpdir, "resolved.json")

        subprocess.run([sys.executable, "-m", "venv", venv_path], check=True)
        # Compatibilidad multiplataforma para la ruta de pip
        if os.name == "nt":  # Windows
            pip_path = os.path.join(venv_path, "Scripts", "pip.exe")
        else:  # Unix/Linux/macOS
            pip_path = os.path.join(venv_path, "bin", "pip")

        try:
            subprocess.run(
                [pip_path, "install", package, "--dry-run", "--report", report_path],
                check=True,
                capture_output=True
            )
        except subprocess.CalledProcessError as e:
            print(" pip error:", e.stderr.decode())
            return []

        if not os.path.exists(report_path):
            print(" No se generó el archivo resolved.json.")
            return []

        # Verificar permisos del archivo reporte
        if not os.access(report_path, os.R_OK):
            print("❌ No se tienen permisos de lectura para el archivo resolved.json.")
            return []

        with open(report_path) as f:
            data = json.load(f)

        installs = data.get("install", [])
        if not installs:
            print("  No se encontraron dependencias.")
            return []

        resolved = []
        for pkg in installs:
            metadata = pkg.get("metadata", {})
            name = metadata.get("name", "").strip()
            version = metadata.get("version", "").strip()

            if not name or not version:
                continue

            # Omitir el paquete raíz
            if name.lower() == lib_name.lower() and version == lib_version:
                continue

            resolved.append(f"{name}=={version}")

        return resolved
    # El archivo resolved.json se elimina automáticamente al salir del bloque with tempfile.TemporaryDirectory()

def resolve_dependency_tree(lib_with_version):
    """Resuelve el árbol de dependencias para un paquete dado y muestra el resultado.
    
    Esta función unifica la lógica de resolución de dependencias que antes estaba duplicada
    en scanner.py y utils.py.
    """
    print(f"\n🔎 Resolviendo árbol de dependencias de {lib_with_version}...\n")
    
    resolved = get_resolved_dependencies_list(lib_with_version)
    
    if not resolved:
        print("⚠️  No se encontraron dependencias.")
        return []
    
    # Mostrar las dependencias resueltas
    for dep in resolved:
        print(f"  ➤ {dep}")
    
    return resolved

def generate_dependency_diagram(lib_with_version, dependencies):
    if not dependencies:
        print(f"⚠️  No se encontraron dependencias para {lib_with_version}")
        return
        
    # Asegurarse de que las dependencias sean cadenas
    dependencies = [str(dep) for dep in dependencies if dep and str(dep).strip()]
    
    if not dependencies:
        print(f"⚠️  No hay dependencias válidas para generar el diagrama de {lib_with_version}")
        return

    G = nx.DiGraph()
    G.add_node(lib_with_version, type='library')

    added_deps = set()  # Para evitar duplicados
    
    for dep in dependencies:
        try:
            # Limpiar el nombre de la dependencia
            dep_clean = dep.split(";")[0].strip()
            if not dep_clean or dep_clean == lib_with_version:
                continue
                
            if dep_clean not in added_deps:
                G.add_node(dep_clean, type='dependency')
                G.add_edge(lib_with_version, dep_clean)
                added_deps.add(dep_clean)
        except Exception as e:
            print(f"⚠️  Error al procesar la dependencia '{dep}': {str(e)}")
    
    if len(added_deps) == 0:
        print(f"ℹ️  No se pudieron agregar dependencias al diagrama para {lib_with_version}")
        return

    try:
        # Crear directorio si no existe
        os.makedirs("reports", exist_ok=True)
        
        # Generar el diagrama
        pos = nx.spring_layout(G, k=0.5, iterations=50)  # Ajustar parámetros para mejor visualización
        plt.figure(figsize=(10, 8))
        
        # Colores diferentes para la librería principal y sus dependencias
        node_colors = ['lightgreen' if n == lib_with_version else 'lightblue' for n in G.nodes()]
        
        nx.draw(
            G, pos, 
            with_labels=True, 
            node_size=3000, 
            node_color=node_colors,
            arrows=True, 
            font_size=10,
            edge_color='gray',
            width=1.5,
            alpha=0.8
        )
        
        plt.title(f"Árbol de Dependencias para {lib_with_version}", pad=20)
        plt.tight_layout()
        
        # Guardar el diagrama
        safe_name = "".join(c if c.isalnum() or c in '._-' else '_' for c in lib_with_version)
        output_path = f"reports/{safe_name}_diagram.png"
        plt.savefig(output_path, dpi=150, bbox_inches='tight')
        plt.close()
        
        print(f"✅ Diagrama generado exitosamente: {output_path}")
        print(f"   - Nodos: {len(G.nodes())} (1 librería principal + {len(G.nodes())-1} dependencias)")
        
    except Exception as e:
        print(f"❌ Error al generar el diagrama: {str(e)}")

def generate_html_from_diagram_data(results, output_html="reports/vuln_diagram.html"):
    os.makedirs(os.path.dirname(output_html), exist_ok=True)

    nodes = []
    links = []
    added_nodes = set()
    node_id_map = {}  # Mapa para rastrear IDs de nodos y evitar duplicados

    def add_node(node_id, node_type):
        if node_id not in added_nodes:
            nodes.append({"id": node_id, "group": node_type})
            added_nodes.add(node_id)
            node_id_map[node_id] = len(nodes) - 1
        return node_id_map[node_id]

    # Procesar cada librería en los resultados
    for lib, info in results.items():
        if not info or not isinstance(info, dict):
            continue

        # Obtener la versión del paquete
        version = info.get('version', 'unknown')
        lib_id = f"{lib}=={version}"
        
        # Añadir nodo para la librería
        lib_idx = add_node(lib_id, "library")

        # Procesar fuentes de vulnerabilidades (OSV, NVD, Snyk)
        sources = info.get('sources', {})
        
        # Procesar vulnerabilidades de todas las fuentes
        all_vulns = []
        for source_name, source_data in sources.items():
            if not isinstance(source_data, dict):
                continue
                
            # Obtener vulnerabilidades de esta fuente
            source_vulns = source_data.get('vulnerabilities', [])
            if not isinstance(source_vulns, list):
                continue
                
            for vuln in source_vulns:
                if not isinstance(vuln, dict):
                    continue
                    
                # Usar el ID de vulnerabilidad o buscar en aliases
                vuln_id = vuln.get('id', '')
                if not vuln_id and 'aliases' in vuln and isinstance(vuln['aliases'], list):
                    for alias in vuln['aliases']:
                        if isinstance(alias, str) and alias.startswith(("CVE-", "GHSA-", "PYSEC-")):
                            vuln_id = alias
                            break
                            
                if vuln_id and vuln_id not in [v.get('id', '') for v in all_vulns]:
                    all_vulns.append({
                        'id': vuln_id,
                        'summary': vuln.get('summary', ''),
                        'severity': vuln.get('severity', 'unknown'),
                        'source': source_name.upper()
                    })
        
        # Añadir las vulnerabilidades al gráfico
        for vuln in all_vulns:
            vuln_id = vuln['id']
            if vuln_id and vuln_id not in added_nodes:
                vuln_idx = add_node(vuln_id, "vuln")
                links.append({"source": vuln_idx, "target": lib_idx})
                
        # Procesar dependencias si están disponibles
        if 'dependencies' in info and isinstance(info['dependencies'], list):
            for dep in info['dependencies']:
                if not dep:
                    continue
                dep_id = dep.strip()
                if dep_id and dep_id != lib_id:  # Evitar auto-referencias
                    dep_idx = add_node(dep_id, "dependency")
                    links.append({"source": lib_idx, "target": dep_idx})

    # HTML con D3.js mejorado - Versión simplificada
    html_template = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Dependency & Vulnerability Graph</title>
    <script src="https://d3js.org/d3.v7.min.js"></script>
    <style>
        html, body {
            margin: 0;
            padding: 0;
            width: 100%;
            height: 100%;
            overflow: hidden;
            font-family: Arial, sans-serif;
        }
        body {
            display: flex;
            flex-direction: column;
            padding: 10px;
            box-sizing: border-box;
        }
        .header {
            text-align: center;
            margin-bottom: 10px;
            flex-shrink: 0;
        }
        h2 {
            margin: 5px 0;
            color: #333;
        }
        .legend {
            display: flex;
            justify-content: center;
            flex-wrap: wrap;
            gap: 15px;
            margin: 5px 0 10px 0;
            font-size: 14px;
        }
        .legend-item {
            display: flex;
            align-items: center;
            margin: 0 5px;
        }
        .legend-color {
            width: 12px;
            height: 12px;
            border-radius: 50%;
            margin-right: 5px;
            border: 1px solid rgba(0,0,0,0.1);
        }
        #graph-container {
            flex-grow: 1;
            border: 1px solid #ddd;
            border-radius: 4px;
            background: white;
            overflow: hidden;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        .node circle {
            stroke: #fff;
            stroke-width: 1.5px;
        }
        .node text {
            font-size: 10px;
            font-family: Arial, sans-serif;
        }
        .link {
            stroke: #999;
            stroke-opacity: 0.6;
        }
        .tooltip {
            position: absolute;
            padding: 8px 12px;
            background: rgba(0, 0, 0, 0.8);
            color: white;
            border-radius: 4px;
            pointer-events: none;
            font-size: 12px;
            max-width: 300px;
            line-height: 1.4;
            box-shadow: 0 2px 8px rgba(0,0,0,0.2);
        }
        .tooltip strong {
            color: #4fc3f7;
        }
    </style>
</head>
<body>
    <div class="header">
        <h2>📦 Dependency and Vulnerability Graph</h2>
        <div class="legend">
            <div class="legend-item"><span class="legend-color" style="background: #1f77b4;"></span> Library</div>
            <div class="legend-item"><span class="legend-color" style="background: #ff7f0e;"></span> Dependency</div>
            <div class="legend-item"><span class="legend-color" style="background: #d62728;"></span> Vulnerability (CVE)</div>
        </div>
    </div>
    <div id="graph-container">
        <svg width="100%" height="100%"></svg>
    </div>
    <div class="tooltip"></div>

    <script>
        try {
            // Datos del gráfico (serán reemplazados por Python)
            const graphData = GRAPH_DATA_PLACEHOLDER;
            
            // Verificar si hay datos
            if (!graphData || !graphData.nodes || !graphData.links) {
                throw new Error('Datos del gráfico no válidos o faltantes');
            }
            
            console.log('Datos del gráfico cargados:', {
                nodes: graphData.nodes.length,
                links: graphData.links.length
            });

            // Configuración del contenedor
            const container = document.getElementById('graph-container');
            const width = container.clientWidth;
            const height = container.clientHeight;
            
            // Crear SVG
            const svg = d3.select("svg")
                .attr("width", width)
                .attr("height", height);

            // Limpiar SVG
            svg.selectAll("*").remove();
            
            // Crear grupo principal
            const g = svg.append("g");

            // Escala de colores
            const color = d3.scaleOrdinal()
                .domain(["library", "dependency", "vuln"])
                .range(["#1f77b4", "#ff7f0e", "#d62728"]);

            // Configuración de zoom
            const zoom = d3.zoom()
                .scaleExtent([0.1, 4])
                .on("zoom", (event) => {
                    g.attr("transform", event.transform);
                });

            svg.call(zoom);

            // Crear simulación de fuerzas
            const simulation = d3.forceSimulation(graphData.nodes)
                .force("link", d3.forceLink(graphData.links)
                    .id(d => d.index)
                    .distance(100))
                .force("charge", d3.forceManyBody().strength(-500))
                .force("center", d3.forceCenter(width / 2, height / 2))
                .force("collision", d3.forceCollide().radius(30));

            // Crear líneas de conexión
            const link = g.append("g")
                .selectAll("line")
                .data(graphData.links)
                .enter().append("line")
                .attr("class", "link")
                .attr("stroke-width", 1);

            // Crear grupos de nodos
            const node = g.append("g")
                .selectAll(".node")
                .data(graphData.nodes)
                .enter().append("g")
                .attr("class", "node")
                .call(d3.drag()
                    .on("start", dragstarted)
                    .on("drag", dragged)
                    .on("end", dragended));

            // Añadir círculos a los nodos
            node.append("circle")
                .attr("r", d => d.group === 'vuln' ? 6 : 8)
                .attr("fill", d => color(d.group))
                .attr("stroke", "#fff")
                .attr("stroke-width", 1.5);

            // Añadir etiquetas a los nodos
            const labels = node.append("text")
                .text(d => d.id)
                .attr("dy", ".35em")
                .attr("text-anchor", "middle")
                .attr("y", d => d.group === 'vuln' ? 15 : 18);

            // Tooltip
            const tooltip = d3.select(".tooltip");

            node.on("mouseover", function(event, d) {
                tooltip.transition()
                    .duration(200)
                    .style("opacity", .9);
                tooltip.html('<strong>' + d.id + '</strong><br/>Type: ' + d.group)
                    .style("left", (event.pageX + 10) + "px")
                    .style("top", (event.pageY - 28) + "px");
            })
            .on("mouseout", function() {
                tooltip.transition()
                    .duration(500)
                    .style("opacity", 0);
            });

            // Actualizar posiciones en cada paso de la simulación
            simulation.on("tick", () => {
                link.attr("x1", d => d.source.x || 0)
                    .attr("y1", d => d.source.y || 0)
                    .attr("x2", d => d.target.x || 0)
                    .attr("y2", d => d.target.y || 0);

                node.attr("transform", d => `translate(${d.x || 0},${d.y || 0})`);
            });

            // Ajustar el zoom para que todos los nodos sean visibles
            function zoomToFit() {
                const bounds = svg.node().getBBox();
                const parent = svg.node().parentElement;
                const fullWidth = parent.clientWidth;
                const fullHeight = parent.clientHeight;
                const width = bounds.width;
                const height = bounds.height;
                const midX = bounds.x + width / 2;
                const midY = bounds.y + height / 2;
                
                if (width === 0 || height === 0) return;
                
                const scale = 0.9 / Math.max(width / fullWidth, height / fullHeight);
                const translate = [
                    fullWidth / 2 - scale * midX,
                    fullHeight / 2 - scale * midY
                ];
                
                svg.transition()
                    .duration(750)
                    .call(
                        zoom.transform,
                        d3.zoomIdentity
                            .translate(translate[0], translate[1])
                            .scale(scale)
                    );
            }

            // Funciones para el arrastre de nodos
            function dragstarted(event, d) {
                if (!event.active) simulation.alphaTarget(0.3).restart();
                d.fx = d.x;
                d.fy = d.y;
            }

            function dragged(event, d) {
                d.fx = event.x;
                d.fy = event.y;
            }

            function dragended(event, d) {
                if (!event.active) simulation.alphaTarget(0);
                d.fx = null;
                d.fy = null;
            }
            
            // Ajustar el zoom después de que la simulación se estabilice
            setTimeout(zoomToFit, 1000);
            
        } catch (error) {
            console.error('Error al renderizar el gráfico:', error);
            d3.select("#graph-container")
                .html('<div style="padding: 20px; color: #721c24; background-color: #f8d7da; border: 1px solid #f5c6cb; border-radius: 4px; margin: 10px;">' +
                      '<h3>Error al cargar el gráfico</h3>' +
                      '<p>' + error.message + '</p>' +
                      '<p>Por favor, intente recargar la página o verifique los datos.</p></div>');
        }
    </script>
</body>
</html>"""
    
    # Asegurarse de que los nodos tengan índices numéricos
    for i, node in enumerate(nodes):
        node['index'] = i
    
    # Asegurarse de que los enlaces tengan índices numéricos
    for link in links:
        if isinstance(link['source'], str):
            link['source'] = next((i for i, n in enumerate(nodes) if n['id'] == link['source']), -1)
        if isinstance(link['target'], str):
            link['target'] = next((i for i, n in enumerate(nodes) if n['id'] == link['target']), -1)
    
    # Crear el objeto graph para el JSON
    graph_data = {
        'nodes': nodes,
        'links': links
    }
    
    # Debug: Mostrar estructura de datos
    print("\n📊 Estructura de datos del gráfico:")
    print(f"Nodos ({len(nodes)}):")
    for node in nodes[:5]:  # Mostrar primeros 5 nodos
        print(f"  - {node['id']} ({node['group']})")
    if len(nodes) > 5:
        print(f"  ... y {len(nodes) - 5} nodos más")
    
    print(f"\nEnlaces ({len(links)}):")
    for link in links[:5]:  # Mostrar primeros 5 enlaces
        source = nodes[link['source']]['id'] if link['source'] < len(nodes) else '?'
        target = nodes[link['target']]['id'] if link['target'] < len(nodes) else '?'
        print(f"  - {source} -> {target}")
    if len(links) > 5:
        print(f"  ... y {len(links) - 5} enlaces más")
    
    # Insertar los datos en la plantilla
    try:
        # Convertir los datos a JSON
        json_data = json.dumps(graph_data, indent=2, ensure_ascii=False)
        
        # Reemplazar el marcador de posición con los datos JSON
        html_content = html_template.replace(
            'const graphData = GRAPH_DATA_PLACEHOLDER;',
            f'const graphData = {json_data};',
            1  # Solo reemplazar la primera ocurrencia
        )
        
        print("\n✅ Datos del gráfico generados correctamente")
    except Exception as e:
        print(f"\n❌ Error al generar el JSON del gráfico: {str(e)}")
        raise
    # Crear directorio reports si no existe
    os.makedirs(os.path.dirname(output_html), exist_ok=True)
    with open(output_html, "w", encoding="utf-8") as f:
        f.write(html_content)

    print(f"✅ Interactive HTML diagram saved to: {output_html}")
    return output_html
