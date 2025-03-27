from tabulate import tabulate
import tempfile
import subprocess
import sys
import os
import json
import matplotlib.pyplot as plt
import networkx as nx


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

def get_resolved_dependencies_list(lib_with_version: str):
    """Devuelve una lista de dependencias resueltas en formato [ 'lib==version', ... ]"""
    try:
        lib_name, lib_version = [part.strip() for part in lib_with_version.strip().split("==")]
    except ValueError:
        print("❌ Formato inválido. Usa el formato: paquete==versión (ej: flask==2.0)")
        return []

    with tempfile.TemporaryDirectory() as tmpdir:
        venv_path = os.path.join(tmpdir, "venv")
        report_path = os.path.join(tmpdir, "resolved.json")

        subprocess.run([sys.executable, "-m", "venv", venv_path], check=True)
        pip_path = os.path.join(venv_path, "bin", "pip")

        try:
            subprocess.run(
                [pip_path, "install", lib_with_version, "--dry-run", "--report", report_path],
                check=True,
                capture_output=True
            )
        except subprocess.CalledProcessError as e:
            print("❌ pip error:", e.stderr.decode())
            return []

        if not os.path.exists(report_path):
            print("❌ No se generó el archivo resolved.json.")
            return []

        with open(report_path) as f:
            data = json.load(f)

        installs = data.get("install", [])
        if not installs:
            print("⚠️  No se encontraron dependencias.")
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

def generate_dependency_diagram(lib_with_version, dependencies):

    G = nx.DiGraph()
    G.add_node(lib_with_version)

    for dep in dependencies:
        dep_clean = dep.split(";")[0].strip()
        G.add_node(dep_clean)
        G.add_edge(lib_with_version, dep_clean)

    pos = nx.spring_layout(G)
    plt.figure(figsize=(8, 6))
    nx.draw(G, pos, with_labels=True, node_size=3000, node_color="lightblue", arrows=True, font_size=10)
    plt.title(f"Dependency Tree for {lib_with_version}")
    output_path = f"reports/{lib_with_version.replace('==', '_')}_diagram.png"
    plt.savefig(output_path)
    print(f"🖼️ Diagrama generado: {output_path}")

def generate_html_from_diagram_data(results, output_html="reports/vuln_diagram.html"):
    os.makedirs(os.path.dirname(output_html), exist_ok=True)

    nodes = []
    links = []
    added_nodes = set()

    for lib, info in results.items():
        if not info:
            continue

        lib_id = f"{lib}=={info.get('version')}"
        if lib_id not in added_nodes:
            nodes.append({"id": lib_id, "group": "library"})
            added_nodes.add(lib_id)

        # Conectar dependencias (aún sin vulnerabilidades)
        for dep in info.get("dependencies", []):
            dep_id = dep.strip()
            if dep_id not in added_nodes:
                nodes.append({"id": dep_id, "group": "dependency"})
                added_nodes.add(dep_id)
            links.append({"source": lib_id, "target": dep_id})

        # Conectar vulnerabilidades
        for vuln in info.get("vulnerabilities", []):
            for alias in vuln.get("aliases", []):
                if alias.startswith("CVE-"):
                    if alias not in added_nodes:
                        nodes.append({"id": alias, "group": "vuln"})
                        added_nodes.add(alias)
                    links.append({"source": alias, "target": lib_id})

    # HTML con D3.js mejorado
    html_template = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Dependency & Vulnerability Graph</title>
    <script src="https://d3js.org/d3.v7.min.js"></script>
    <style>
        body {{
            font-family: Arial, sans-serif;
            background-color: #f8f9fa;
            margin: 0;
            padding: 20px;
        }}
        h2 {{
            text-align: center;
            color: #333;
        }}
        svg {{
            width: 100%;
            height: 800px;
            border: 1px solid #ccc;
            background-color: #fff;
        }}
        .legend {{
            font-size: 14px;
            margin-top: 10px;
            text-align: center;
        }}
        .legend span {{
            margin-right: 20px;
        }}
        .legend .lib {{ color: #1f77b4; }}
        .legend .dep {{ color: #ff7f0e; }}
        .legend .vuln {{ color: #d62728; }}
    </style>
</head>
<body>
    <h2>📦 Dependency and Vulnerability Graph</h2>
    <div class="legend">
        <span class="lib">🟦 Library</span>
        <span class="dep">🟧 Dependency</span>
        <span class="vuln">🟥 Vulnerability (CVE)</span>
    </div>
    <svg></svg>
    <script>
        const graph = {json.dumps({"nodes": nodes, "links": links}, indent=4)};

        const svg = d3.select("svg"),
              width = window.innerWidth,
              height = +svg.attr("height");

        const color = d3.scaleOrdinal()
            .domain(["library", "dependency", "vuln"])
            .range(["#1f77b4", "#ff7f0e", "#d62728"]);

        const simulation = d3.forceSimulation(graph.nodes)
            .force("link", d3.forceLink(graph.links).id(d => d.id).distance(120))
            .force("charge", d3.forceManyBody().strength(-600))
            .force("center", d3.forceCenter(width / 2, height / 2));

        const link = svg.append("g")
            .attr("stroke", "#aaa")
            .selectAll("line")
            .data(graph.links)
            .join("line")
            .attr("stroke-width", 1.5);

        const node = svg.append("g")
            .attr("stroke", "#fff")
            .attr("stroke-width", 1.5)
            .selectAll("circle")
            .data(graph.nodes)
            .join("circle")
            .attr("r", 10)
            .attr("fill", d => color(d.group))
            .call(drag(simulation));

        const label = svg.append("g")
            .selectAll("text")
            .data(graph.nodes)
            .join("text")
            .text(d => d.id)
            .attr("font-size", "10px")
            .attr("x", 12)
            .attr("y", 3);

        simulation.on("tick", () => {{
            link.attr("x1", d => d.source.x)
                .attr("y1", d => d.source.y)
                .attr("x2", d => d.target.x)
                .attr("y2", d => d.target.y);

            node.attr("cx", d => d.x)
                .attr("cy", d => d.y);

            label.attr("x", d => d.x + 12)
                 .attr("y", d => d.y);
        }});

        function drag(simulation) {{
            function dragstarted(event) {{
                if (!event.active) simulation.alphaTarget(0.3).restart();
                event.subject.fx = event.subject.x;
                event.subject.fy = event.subject.y;
            }}
            function dragged(event) {{
                event.subject.fx = event.x;
                event.subject.fy = event.y;
            }}
            function dragended(event) {{
                if (!event.active) simulation.alphaTarget(0);
                event.subject.fx = null;
                event.subject.fy = null;
            }}
            return d3.drag()
                .on("start", dragstarted)
                .on("drag", dragged)
                .on("end", dragended);
        }}
    </script>
</body>
</html>
"""
    with open(output_html, "w") as f:
        f.write(html_template)

    print(f"✅ Interactive HTML diagram saved to: {output_html}")
    return output_html
