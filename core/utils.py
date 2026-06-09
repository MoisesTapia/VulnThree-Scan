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
        subprocess.run([sys.executable, "-m", "venv", venv_path], check=True, timeout=300)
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
                capture_output=True,
                timeout=300
            )
        except subprocess.TimeoutExpired:
            print("❌ pip install --dry-run timed out after 300 seconds.")
            return []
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

    # Build per-library graph data for the selector
    libraries_data = {}

    for lib, info in results.items():
        if not info or not isinstance(info, dict):
            continue

        version = info.get('version', 'unknown')
        lib_id = f"{lib}=={version}"

        lib_nodes = []
        lib_links = []
        added_nodes = set()
        node_id_map = {}

        def add_node(node_id, node_type, extra=None):
            if node_id not in added_nodes:
                node = {"id": node_id, "group": node_type}
                if extra:
                    node.update(extra)
                lib_nodes.append(node)
                added_nodes.add(node_id)
                node_id_map[node_id] = len(lib_nodes) - 1
            return node_id_map[node_id]

        # Add the library node
        add_node(lib_id, "library")

        # Process vulnerability sources
        sources = info.get('sources', {})
        all_vulns = []
        for source_name, source_data in sources.items():
            if not isinstance(source_data, dict):
                continue
            source_vulns = source_data.get('vulnerabilities', [])
            if not isinstance(source_vulns, list):
                continue
            for vuln in source_vulns:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = vuln.get('id', '')
                if not vuln_id and 'aliases' in vuln and isinstance(vuln['aliases'], list):
                    for alias in vuln['aliases']:
                        if isinstance(alias, str) and alias.startswith(("CVE-", "GHSA-", "PYSEC-")):
                            vuln_id = alias
                            break
                if vuln_id and vuln_id not in [v.get('id', '') for v in all_vulns]:
                    severity = vuln.get('severity', 'unknown')
                    if isinstance(severity, dict):
                        sev_label = severity.get('type', 'unknown')
                        sev_score = severity.get('score', '')
                        severity_str = f"{sev_label}: {sev_score}" if sev_score else sev_label
                    else:
                        severity_str = str(severity)
                    all_vulns.append({
                        'id': vuln_id,
                        'summary': vuln.get('summary', 'No description'),
                        'severity': severity_str,
                        'source': source_name.upper()
                    })

        # Add vulnerability nodes
        for vuln in all_vulns:
            vuln_id = vuln['id']
            if vuln_id and vuln_id not in added_nodes:
                vuln_idx = add_node(vuln_id, "vuln", {
                    "summary": vuln.get('summary', ''),
                    "severity": vuln.get('severity', ''),
                    "source": vuln.get('source', '')
                })
                lib_idx = node_id_map[lib_id]
                lib_links.append({"source": lib_idx, "target": vuln_idx})

        # Process dependencies if available
        if 'dependencies' in info and isinstance(info['dependencies'], list):
            for dep in info['dependencies']:
                if not dep:
                    continue
                dep_id = dep.strip()
                if dep_id and dep_id != lib_id:
                    dep_idx = add_node(dep_id, "dependency")
                    lib_idx = node_id_map[lib_id]
                    lib_links.append({"source": lib_idx, "target": dep_idx})

        # Assign indices
        for i, node in enumerate(lib_nodes):
            node['index'] = i

        libraries_data[lib_id] = {
            "nodes": lib_nodes,
            "links": lib_links,
            "vuln_count": len(all_vulns),
            "dep_count": len([n for n in lib_nodes if n['group'] == 'dependency'])
        }

    # Build the HTML template
    html_template = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VulnThree — Vulnerability Report</title>
    <script src="https://d3js.org/d3.v7.min.js"></script>
    <style>
        :root {
            --bg-primary: #0d1117;
            --bg-secondary: #161b22;
            --bg-tertiary: #21262d;
            --border: #30363d;
            --text-primary: #e6edf3;
            --text-secondary: #8b949e;
            --accent-blue: #58a6ff;
            --accent-orange: #d29922;
            --accent-red: #f85149;
            --accent-green: #3fb950;
            --accent-purple: #bc8cff;
        }
        * { margin: 0; padding: 0; box-sizing: border-box; }
        html, body {
            width: 100%; height: 100%;
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            overflow: hidden;
        }
        body { display: flex; flex-direction: column; }

        /* Header */
        .header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 16px 24px;
            background: var(--bg-secondary);
            border-bottom: 1px solid var(--border);
            flex-shrink: 0;
        }
        .header-left {
            display: flex;
            align-items: center;
            gap: 12px;
        }
        .header-left h1 {
            font-size: 18px;
            font-weight: 600;
            color: var(--text-primary);
        }
        .header-left .badge {
            font-size: 11px;
            padding: 2px 8px;
            border-radius: 12px;
            background: var(--accent-blue);
            color: var(--bg-primary);
            font-weight: 600;
        }
        .header-right {
            display: flex;
            align-items: center;
            gap: 16px;
        }

        /* Select */
        .lib-select {
            padding: 6px 12px;
            border-radius: 6px;
            border: 1px solid var(--border);
            background: var(--bg-tertiary);
            color: var(--text-primary);
            font-size: 13px;
            cursor: pointer;
            min-width: 200px;
        }
        .lib-select:focus { outline: none; border-color: var(--accent-blue); }

        /* Stats bar */
        .stats-bar {
            display: flex;
            gap: 24px;
            padding: 10px 24px;
            background: var(--bg-secondary);
            border-bottom: 1px solid var(--border);
            flex-shrink: 0;
        }
        .stat-item {
            display: flex;
            align-items: center;
            gap: 8px;
            font-size: 13px;
            color: var(--text-secondary);
        }
        .stat-dot {
            width: 10px; height: 10px;
            border-radius: 50%;
        }
        .stat-value {
            font-weight: 600;
            color: var(--text-primary);
        }

        /* Graph */
        #graph-container {
            flex: 1;
            position: relative;
            overflow: hidden;
        }
        #graph-container svg {
            width: 100%;
            height: 100%;
            display: block;
        }

        /* Links */
        .link {
            stroke: var(--border);
            stroke-opacity: 0.6;
            stroke-width: 1.5px;
        }
        .link:hover { stroke-opacity: 1; stroke: var(--text-secondary); }

        /* Nodes */
        .node { cursor: pointer; }
        .node circle {
            stroke-width: 2px;
            transition: r 0.2s ease;
        }
        .node:hover circle { r: 14; }
        .node text {
            font-size: 11px;
            fill: var(--text-secondary);
            pointer-events: none;
            text-anchor: middle;
        }

        /* Tooltip */
        .tooltip {
            position: absolute;
            padding: 12px 16px;
            background: var(--bg-tertiary);
            border: 1px solid var(--border);
            border-radius: 8px;
            color: var(--text-primary);
            font-size: 12px;
            line-height: 1.5;
            pointer-events: none;
            opacity: 0;
            max-width: 360px;
            box-shadow: 0 8px 24px rgba(0,0,0,0.4);
            z-index: 1000;
        }
        .tooltip .tt-title {
            font-weight: 600;
            font-size: 13px;
            margin-bottom: 4px;
            color: var(--accent-blue);
        }
        .tooltip .tt-type {
            font-size: 11px;
            color: var(--text-secondary);
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 6px;
        }
        .tooltip .tt-detail {
            color: var(--text-secondary);
            font-size: 11px;
        }

        /* Legend */
        .legend {
            display: flex;
            gap: 16px;
            font-size: 12px;
            color: var(--text-secondary);
        }
        .legend-item {
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .legend-dot {
            width: 8px; height: 8px;
            border-radius: 50%;
        }
    </style>
</head>
<body>
    <div class="header">
        <div class="header-left">
            <h1>VulnThree</h1>
            <span class="badge">Vulnerability Report</span>
        </div>
        <div class="header-right">
            <div class="legend">
                <div class="legend-item"><span class="legend-dot" style="background:var(--accent-blue)"></span> Library</div>
                <div class="legend-item"><span class="legend-dot" style="background:var(--accent-orange)"></span> Dependency</div>
                <div class="legend-item"><span class="legend-dot" style="background:var(--accent-red)"></span> Vulnerability</div>
            </div>
            <select class="lib-select" id="libSelector" style="display:none;">
                <option value="__all__">All Libraries</option>
            </select>
        </div>
    </div>
    <div class="stats-bar" id="statsBar">
        <div class="stat-item">
            <span class="stat-dot" style="background:var(--accent-blue)"></span>
            Libraries: <span class="stat-value" id="statLibs">0</span>
        </div>
        <div class="stat-item">
            <span class="stat-dot" style="background:var(--accent-red)"></span>
            Vulnerabilities: <span class="stat-value" id="statVulns">0</span>
        </div>
        <div class="stat-item">
            <span class="stat-dot" style="background:var(--accent-orange)"></span>
            Dependencies: <span class="stat-value" id="statDeps">0</span>
        </div>
    </div>
    <div id="graph-container">
        <svg></svg>
    </div>
    <div class="tooltip" id="tooltip"></div>

    <script>
    (function() {
        const librariesData = LIBRARIES_DATA_PLACEHOLDER;
        const libKeys = Object.keys(librariesData);
        const selector = document.getElementById('libSelector');
        const tooltip = document.getElementById('tooltip');

        // Show selector only if more than one library
        if (libKeys.length > 1) {
            selector.style.display = 'block';
            libKeys.forEach(key => {
                const opt = document.createElement('option');
                opt.value = key;
                opt.textContent = key;
                selector.appendChild(opt);
            });
        }

        // Color scale
        const colors = {
            library: '#58a6ff',
            dependency: '#d29922',
            vuln: '#f85149'
        };

        let simulation = null;

        function getGraphData(selectedLib) {
            if (selectedLib === '__all__' || libKeys.length === 1) {
                // Merge all libraries
                const allNodes = [];
                const allLinks = [];
                const added = new Set();
                const idxMap = {};

                libKeys.forEach(key => {
                    const data = librariesData[key];
                    const offset = allNodes.length;
                    data.nodes.forEach((n, i) => {
                        if (!added.has(n.id)) {
                            added.add(n.id);
                            idxMap[n.id] = allNodes.length;
                            allNodes.push({...n, index: allNodes.length});
                        }
                    });
                    data.links.forEach(l => {
                        const srcId = data.nodes[l.source] ? data.nodes[l.source].id : null;
                        const tgtId = data.nodes[l.target] ? data.nodes[l.target].id : null;
                        if (srcId && tgtId && idxMap[srcId] !== undefined && idxMap[tgtId] !== undefined) {
                            allLinks.push({source: idxMap[srcId], target: idxMap[tgtId]});
                        }
                    });
                });
                return {nodes: allNodes, links: allLinks};
            } else {
                const data = librariesData[selectedLib];
                if (!data) return {nodes: [], links: []};
                return {
                    nodes: data.nodes.map((n, i) => ({...n, index: i})),
                    links: data.links.map(l => ({...l}))
                };
            }
        }

        function updateStats(graphData) {
            const libs = graphData.nodes.filter(n => n.group === 'library').length;
            const vulns = graphData.nodes.filter(n => n.group === 'vuln').length;
            const deps = graphData.nodes.filter(n => n.group === 'dependency').length;
            document.getElementById('statLibs').textContent = libs;
            document.getElementById('statVulns').textContent = vulns;
            document.getElementById('statDeps').textContent = deps;
        }

        function renderGraph(selectedLib) {
            const container = document.getElementById('graph-container');
            const width = container.clientWidth;
            const height = container.clientHeight;

            const svg = d3.select('#graph-container svg');
            svg.selectAll('*').remove();
            svg.attr('width', width).attr('height', height);

            const graphData = getGraphData(selectedLib);
            updateStats(graphData);

            if (!graphData.nodes.length) return;

            const g = svg.append('g');

            // Zoom
            const zoom = d3.zoom()
                .scaleExtent([0.2, 5])
                .on('zoom', (event) => g.attr('transform', event.transform));
            svg.call(zoom);

            // Simulation
            if (simulation) simulation.stop();
            simulation = d3.forceSimulation(graphData.nodes)
                .force('link', d3.forceLink(graphData.links).id(d => d.index).distance(120))
                .force('charge', d3.forceManyBody().strength(-400))
                .force('center', d3.forceCenter(width / 2, height / 2))
                .force('collision', d3.forceCollide().radius(35));

            // Links
            const link = g.append('g')
                .selectAll('line')
                .data(graphData.links)
                .enter().append('line')
                .attr('class', 'link');

            // Nodes
            const node = g.append('g')
                .selectAll('.node')
                .data(graphData.nodes)
                .enter().append('g')
                .attr('class', 'node')
                .call(d3.drag()
                    .on('start', (event, d) => {
                        if (!event.active) simulation.alphaTarget(0.3).restart();
                        d.fx = d.x; d.fy = d.y;
                    })
                    .on('drag', (event, d) => { d.fx = event.x; d.fy = event.y; })
                    .on('end', (event, d) => {
                        if (!event.active) simulation.alphaTarget(0);
                        d.fx = null; d.fy = null;
                    })
                );

            node.append('circle')
                .attr('r', d => d.group === 'library' ? 12 : d.group === 'vuln' ? 8 : 9)
                .attr('fill', d => colors[d.group])
                .attr('stroke', d => d.group === 'library' ? '#1f6feb' : 'transparent')
                .attr('stroke-width', 2);

            node.append('text')
                .text(d => d.id.length > 28 ? d.id.substring(0, 25) + '...' : d.id)
                .attr('dy', d => d.group === 'library' ? 24 : 20)
                .attr('text-anchor', 'middle');

            // Tooltip
            node.on('mouseover', function(event, d) {
                let html = '<div class="tt-title">' + d.id + '</div>';
                html += '<div class="tt-type">' + d.group + '</div>';
                if (d.group === 'vuln') {
                    if (d.severity) html += '<div class="tt-detail">Severity: ' + d.severity + '</div>';
                    if (d.source) html += '<div class="tt-detail">Source: ' + d.source + '</div>';
                    if (d.summary) html += '<div class="tt-detail" style="margin-top:4px">' + d.summary.substring(0, 150) + '</div>';
                }
                tooltip.innerHTML = html;
                tooltip.style.opacity = 1;
                tooltip.style.left = (event.pageX + 12) + 'px';
                tooltip.style.top = (event.pageY - 12) + 'px';
            })
            .on('mousemove', function(event) {
                tooltip.style.left = (event.pageX + 12) + 'px';
                tooltip.style.top = (event.pageY - 12) + 'px';
            })
            .on('mouseout', function() {
                tooltip.style.opacity = 0;
            });

            // Tick
            simulation.on('tick', () => {
                link.attr('x1', d => d.source.x).attr('y1', d => d.source.y)
                    .attr('x2', d => d.target.x).attr('y2', d => d.target.y);
                node.attr('transform', d => `translate(${d.x},${d.y})`);
            });

            // Fit to view after settling
            setTimeout(() => {
                const bounds = g.node().getBBox();
                if (bounds.width === 0 || bounds.height === 0) return;
                const scale = 0.85 / Math.max(bounds.width / width, bounds.height / height);
                const tx = width / 2 - scale * (bounds.x + bounds.width / 2);
                const ty = height / 2 - scale * (bounds.y + bounds.height / 2);
                svg.transition().duration(600).call(
                    zoom.transform,
                    d3.zoomIdentity.translate(tx, ty).scale(scale)
                );
            }, 1200);
        }

        // Initial render
        renderGraph(libKeys.length === 1 ? libKeys[0] : '__all__');

        // Selector change
        selector.addEventListener('change', (e) => renderGraph(e.target.value));

        // Resize
        window.addEventListener('resize', () => {
            const selected = selector.value || (libKeys.length === 1 ? libKeys[0] : '__all__');
            renderGraph(selected);
        });
    })();
    </script>
</body>
</html>"""

    # Convert libraries_data to JSON
    json_data = json.dumps(libraries_data, indent=2, ensure_ascii=False)
    html_content = html_template.replace(
        'const librariesData = LIBRARIES_DATA_PLACEHOLDER;',
        f'const librariesData = {json_data};',
        1
    )

    # Summary
    total_vulns = sum(d['vuln_count'] for d in libraries_data.values())
    total_deps = sum(d['dep_count'] for d in libraries_data.values())
    print(f"\n📊 Report summary:")
    print(f"   Libraries: {len(libraries_data)}")
    print(f"   Vulnerabilities: {total_vulns}")
    print(f"   Dependencies: {total_deps}")

    with open(output_html, "w", encoding="utf-8") as f:
        f.write(html_content)

    print(f"✅ Interactive HTML diagram saved to: {output_html}")
    return output_html
