"""Extract identifiable findings from known public Snyk page layouts."""

import re
from urllib.parse import urlsplit

from bs4 import BeautifulSoup


_FINDING_PATH = re.compile(r"/vuln/(SNYK-[A-Za-z0-9][A-Za-z0-9-]*)")
_SEVERITY_LABELS = {
    "c": "critical", "critical": "critical",
    "h": "high", "high": "high",
    "m": "medium", "medium": "medium",
    "l": "low", "low": "low",
}


def parse_public_findings(html):
    soup = BeautifulSoup(html, "html.parser")
    containers = soup.select(
        ".vulns-table__wrapper tr, table.vue--table tr, div.vue--card__content"
    )
    findings = []
    seen = set()
    for container in containers:
        cells = container.find_all("td", recursive=False) if container.name == "tr" else []
        if container.name == "tr" and not cells:
            continue
        scope = cells[0] if cells else container
        for link in scope.select("a[href]"):
            if link.find_parent(class_="vulns-table__description"):
                continue
            try:
                target = urlsplit(link["href"])
            except ValueError:
                continue
            if target.netloc and (target.scheme != "https" or target.netloc != "security.snyk.io"):
                continue
            if target.scheme and not target.netloc:
                continue
            match = _FINDING_PATH.fullmatch(target.path)
            if not match or match.group(1) in seen:
                continue
            finding_id = match.group(1)
            severity_tag = container.select_one(".severity__text")
            label = ""
            if severity_tag:
                label = (severity_tag.get("title") or severity_tag.get_text(" ", strip=True)).lower()
            severity = _SEVERITY_LABELS.get(label.split()[0], "unknown") if label.split() else "unknown"
            description = container.select_one(".vulns-table__description")
            if description is None and len(cells) >= 3:
                description = cells[2]
            if description is None:
                description = scope.find("p")
            findings.append({
                "id": finding_id,
                "title": link.get_text(" ", strip=True) or "No title",
                "severity": {"score": severity, "type": "text"},
                "description": description.get_text(" ", strip=True) if description else "No description",
                "references": [{"url": f"https://security.snyk.io/vuln/{finding_id}"}],
                "aliases": [],
            })
            seen.add(finding_id)
    return findings
