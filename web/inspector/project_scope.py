"""Fail-closed filtering for project-authorized Inspector resources."""


def project_snapshot(findings, coverage, grants, account_id, region):
    allowed = set(grants)
    selected_findings = []
    selected_coverage = []
    for finding in findings or []:
        if not isinstance(finding, dict) or finding.get("awsAccountId") != account_id:
            continue
        resources = finding.get("resources")
        if not isinstance(resources, list) or not resources:
            continue
        if not all(
            isinstance(resource, dict)
            and (resource.get("type"), resource.get("id")) in allowed
            and resource.get("region", region) == region
            and resource.get("providerAccountId", account_id) == account_id
            for resource in resources
        ):
            continue
        result = {key: finding[key] for key in ("findingArn", "title", "description", "severity", "status", "type")
                  if key in finding}
        result["resources"] = [{"type": resource["type"], "id": resource["id"]} for resource in resources]
        details = finding.get("packageVulnerabilityDetails")
        if isinstance(details, dict):
            selected = {key: details[key] for key in ("vulnerabilityId", "source", "sourceUrl")
                        if key in details}
            packages = details.get("vulnerablePackages")
            if isinstance(packages, list):
                selected["vulnerablePackages"] = [
                    {key: package[key] for key in ("name", "version", "fixedInVersion", "packageManager")
                     if key in package}
                    for package in packages if isinstance(package, dict)
                ]
            result["packageVulnerabilityDetails"] = selected
        selected_findings.append(result)
    for item in coverage or []:
        if (not isinstance(item, dict) or item.get("accountId") != account_id
                or (item.get("resourceType"), item.get("resourceId")) not in allowed
                or item.get("providerRegion", region) != region):
            continue
        selected_coverage.append({key: item[key] for key in
                                  ("resourceId", "resourceType", "scanType", "scanStatus", "lastScannedAt")
                                  if key in item})
    return selected_findings, selected_coverage
