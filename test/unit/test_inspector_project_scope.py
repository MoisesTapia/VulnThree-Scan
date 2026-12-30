from web.inspector.project_scope import project_snapshot


def test_scope_excludes_unassigned_mixed_and_foreign_resources():
    account, region = "123456789012", "us-east-1"
    allowed = ("AWS_LAMBDA_FUNCTION", "allowed")
    other = {"type": "AWS_LAMBDA_FUNCTION", "id": "other"}
    resource = {"type": allowed[0], "id": allowed[1]}
    base = {"awsAccountId": account, "severity": "HIGH", "type": "PACKAGE_VULNERABILITY"}
    findings = [
        {**base, "title": "visible", "resources": [resource]},
        {**base, "title": "mixed", "resources": [resource, other]},
        {**base, "title": "missing", "resources": []},
        {**base, "title": "foreign", "resources": [{**resource, "providerAccountId": "999999999999"}]},
    ]
    coverage = [
        {"accountId": account, "resourceType": allowed[0], "resourceId": allowed[1], "scanType": "PACKAGE"},
        {"accountId": account, "resourceType": allowed[0], "resourceId": "other"},
    ]
    filtered, visible_coverage = project_snapshot(findings, coverage, [allowed], account, region)
    assert [item["title"] for item in filtered] == ["visible"]
    assert [item["resourceId"] for item in visible_coverage] == ["allowed"]
