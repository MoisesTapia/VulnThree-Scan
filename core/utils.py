from tabulate import tabulate
import tempfile
import subprocess
import sys
import os
import json
import matplotlib.pyplot as plt
import networkx as nx
import re


def sanitize_input(input_str):
    """Sanitize inputs to prevent command injection."""
    if not isinstance(input_str, str):
        raise ValueError("Input must be a string")
    
    # Remove dangerous characters
    dangerous_chars = [';', '&', '|', '`', '$', '(', ')', '{', '}', '[', ']', '<', '>', '\\', '*', '?', '"', "'", '!', '~', '#', '%', '^', '=']
    for char in dangerous_chars:
        input_str = input_str.replace(char, '')
    
    # Limit the length
    input_str = input_str[:100]
    
    # Validate that it only contains safe characters for package names
    if not re.match(r'^[a-zA-Z0-9_.-]+$', input_str):
        # If it contains disallowed characters after sanitization, return an empty string
        return ''
    
    return input_str

def mostrar_tabla_resultados(results):
    """Display results in a table with ID, Severity and CVE only."""
    for lib, data in results.items():
        print(f"\n📘 Librería: {lib}=={data['version']}")
        vulns = data.get("vulnerabilities", [])

        if not vulns:
            print("✅ Sin vulnerabilidades reportadas en OSV\n")
            continue

        tabla = []
        for vuln in vulns:
            # Extract only aliases containing "CVE-"
            cves = [a for a in vuln.get("aliases", []) if "CVE-" in a]
            cve_str = ", ".join(cves) if cves else "N/A"

            tabla.append([
                vuln.get("id", "N/A"),
                vuln.get("severity", "UNKNOWN"),
                cve_str
            ])

        headers = ["ID", "Severity", "CVE"]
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
    """Get the list of resolved dependencies for a given package."""
    # Sanitize input
    package = sanitize_input(package)
    
    try:
        lib_name, lib_version = [part.strip() for part in package.strip().split("==")]
    except ValueError:
        print(" Invalid format. Use the format: package==version (e.g.: flask==2.0)")
        return []

    with tempfile.TemporaryDirectory() as tmpdir:
        # Verify permissions for temporary directory
        if not os.access(tmpdir, os.R_OK | os.W_OK | os.X_OK):
            print("❌ Insufficient permissions for temporary directory.")
            return []
        
        venv_path = os.path.join(tmpdir, "venv")
        report_path = os.path.join(tmpdir, "resolved.json")

        # Validate that the paths are safe
        if not venv_path or not report_path:
            raise ValueError("Invalid paths")
        subprocess.run([sys.executable, "-m", "venv", venv_path], check=True)
        # Platform compatibility for pip path
        if os.name == "nt":  # Windows
            pip_path = os.path.join(venv_path, "Scripts", "pip.exe")
        else:  # Unix/Linux/macOS
            pip_path = os.path.join(venv_path, "bin", "pip")

        try:
            # Sanitize the package name
            sanitized_package = sanitize_input(package)
            if not sanitized_package:
                raise ValueError("Invalid package name")
            print(f"\n📥 Resolving dependencies for {sanitized_package}...")
            subprocess.run(
                [pip_path, "install", sanitized_package, "--dry-run", "--report", report_path],
                check=True,
                capture_output=True
            )
        except subprocess.CalledProcessError as e:
            print(" pip error:", e.stderr.decode())
            return []

        if not os.path.exists(report_path):
            print(" No se generó el archivo resolved.json.")
            return []

        # Verify read permissions for the report file
        if not os.access(report_path, os.R_OK):
            print("❌ No se tienen permisos de lectura para el archivo resolved.json.")
            return []

        with open(report_path, encoding='utf-8') as f:
            data = json.load(f)

        installs = data.get("install", [])
        if not installs:
            print("  No dependencies found.")
            return []


        resolved = []
        for pkg in installs:
            metadata = pkg.get("metadata", {})
            name = metadata.get("name", "").strip()
            version = metadata.get("version", "").strip()

            if not name or not version:
                continue

            # Omit the root package
            if name.lower() == lib_name.lower() and version == lib_version:
                continue

            resolved.append(f"{name}=={version}")

        return resolved
    # The resolved.json file is automatically deleted when exiting the with tempfile.TemporaryDirectory() block

def resolve_dependency_tree(lib_with_version):
    """Resolve the dependency tree for a given package and display the result.
    
    This function unifies the dependency resolution logic that was previously duplicated
    in scanner.py and utils.py.
    """
    print(f"\n🔎 Resolving dependency tree of {lib_with_version}...\n")
    
    resolved = get_resolved_dependencies_list(lib_with_version)
    
    if not resolved:
        print("⚠️  No dependencies found.")
        return []
    
    # Show the resolved dependencies
    for dep in resolved:
        print(f"  ➤ {dep}")
    
    return resolved

def generate_dependency_diagram(lib_with_version, dependencies):
    if not dependencies:
        print(f"⚠️  No dependencies found for {lib_with_version}")
        return
        
    # Ensure dependencies are strings
    dependencies = [str(dep) for dep in dependencies if dep and str(dep).strip()]
    
    if not dependencies:
        print(f"⚠️  No valid dependencies to generate diagram for {lib_with_version}")
        return

    G = nx.DiGraph()
    G.add_node(lib_with_version, type='library')

    added_deps = set()  # To avoid duplicates
    
    for dep in dependencies:
        try:
            # Clean the dependency name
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
        # Create directory if it doesn't exist
        os.makedirs("reports", exist_ok=True)
        
        # Generate the diagram
        pos = nx.spring_layout(G, k=0.5, iterations=50)  # Adjust parameters for better visualization
        plt.figure(figsize=(10, 8))
        
        # Colors for the main library and its dependencies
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
        
        plt.title(f"Dependency Tree for {lib_with_version}", pad=20)
        plt.tight_layout()
        
        # Save the diagram
        safe_name = "".join(c if c.isalnum() or c in '._-' else '_' for c in lib_with_version)
        output_path = f"reports/{safe_name}_diagram.png"
        plt.savefig(output_path, dpi=150, bbox_inches='tight')
        plt.close()
        
        print(f"✅ Diagrama generado exitosamente: {output_path}")
        print(f"   - Nodes: {len(G.nodes())} (1 main library + {len(G.nodes())-1} dependencies)")
        
    except Exception as e:
        print(f"❌ Error al generar el diagrama: {str(e)}")

def generate_html_from_diagram_data(results, output_html="reports/vuln_diagram.html"):
    os.makedirs(os.path.dirname(output_html), exist_ok=True)

    nodes = []
    links = []
    added_nodes = set()
    node_id_map = {}  # Map to track node IDs and avoid duplicates

    def add_node(node_id, node_type):
        if node_id not in added_nodes:
            nodes.append({"id": node_id, "group": node_type})
            added_nodes.add(node_id)
            node_id_map[node_id] = len(nodes) - 1
        return node_id_map[node_id]

    # Process each library in the results
    for lib, info in results.items():
        if not info or not isinstance(info, dict):
            continue

        # Get the package version
        version = info.get('version', 'unknown')
        lib_id = f"{lib}=={version}"
        
        # Add node for the library
        lib_idx = add_node(lib_id, "library")

        # Process vulnerability sources (OSV, NVD, Snyk)
        sources = info.get('sources', {})
        
        # Process vulnerabilities from all sources
        all_vulns = []
        for source_name, source_data in sources.items():
            if not isinstance(source_data, dict):
                continue
                
            # Get vulnerabilities from this source
            source_vulns = source_data.get('vulnerabilities', [])
            if not isinstance(source_vulns, list):
                continue
                
            for vuln in source_vulns:
                if not isinstance(vuln, dict):
                    continue
                    
                # Use the vulnerability ID or search in aliases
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
        
        # Add vulnerabilities to the graph
        for vuln in all_vulns:
            vuln_id = vuln['id']
            if vuln_id and vuln_id not in added_nodes:
                vuln_idx = add_node(vuln_id, "vuln")
                links.append({"source": vuln_idx, "target": lib_idx})
                
        # Process dependencies if available
        if 'dependencies' in info and isinstance(info['dependencies'], list):
            for dep in info['dependencies']:
                if not dep:
                    continue
                dep_id = dep.strip()
                if dep_id and dep_id != lib_id:  # Avoid self-references
                    dep_idx = add_node(dep_id, "dependency")
                    links.append({"source": lib_idx, "target": dep_idx})

    # HTML with D3.js improved - Simplified version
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
    
    # Ensure nodes have numeric indices
    for i, node in enumerate(nodes):
        node['index'] = i
    
    # Ensure links have numeric indices
    for link in links:
        if isinstance(link['source'], str):
            link['source'] = next((i for i, n in enumerate(nodes) if n['id'] == link['source']), -1)
        if isinstance(link['target'], str):
            link['target'] = next((i for i, n in enumerate(nodes) if n['id'] == link['target']), -1)
    
    # Create the graph object for JSON
    graph_data = {
        'nodes': nodes,
        'links': links
    }
    
    # Debug: Show data structure
    print("\n📊 Graph data structure:")
    print(f"Nodes ({len(nodes)}):")
    for node in nodes[:5]:  # Show first 5 nodes
        print(f"  - {node['id']} ({node['group']})")
    if len(nodes) > 5:
        print(f"  ... and {len(nodes) - 5} more nodes")
    
    print(f"\nLinks ({len(links)}):")
    for link in links[:5]:  # Show first 5 links
        source = nodes[link['source']]['id'] if link['source'] < len(nodes) else '?'
        target = nodes[link['target']]['id'] if link['target'] < len(nodes) else '?'
        print(f"  - {source} -> {target}")
    if len(links) > 5:
        print(f"  ... and {len(links) - 5} more links")
    
    # Insert the data into the template
    try:
        # Convert the data to JSON
        json_data = json.dumps(graph_data, indent=2, ensure_ascii=False)
        
        # Replace the placeholder with the JSON data
        html_content = html_template.replace(
            'const graphData = GRAPH_DATA_PLACEHOLDER;',
            f'const graphData = {json_data};',
            1  # Only replace the first occurrence
        )
        
        print("\n✅ Chart data generated successfully")
    except Exception as e:
        print(f"\n❌ Error generating graph JSON: {str(e)}")
        raise
    # Create reports directory if it doesn't exist
    os.makedirs(os.path.dirname(output_html), exist_ok=True)
    with open(output_html, "w", encoding="utf-8") as f:
        f.write(html_content)

    print(f"✅ Interactive HTML diagram saved to: {output_html}")
    return output_html
