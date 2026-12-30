import boto3
from botocore.stub import Stubber

from web.inspector import service


def test_inspector_uses_supported_account_filters_and_pagination():
    client = boto3.client(
        "inspector2", region_name="us-east-1",
        aws_access_key_id="test", aws_secret_access_key="test",
    )
    match = [{"comparison": "EQUALS", "value": "123456789012"}]
    filters = {"awsAccountId": match, "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}]}
    with Stubber(client) as stub:
        stub.add_response("list_findings", {"findings": [], "nextToken": "next"}, {
            "filterCriteria": filters, "maxResults": 100,
        })
        stub.add_response("list_findings", {"findings": []}, {
            "filterCriteria": filters, "maxResults": 100, "nextToken": "next",
        })
        items, error = service._collect(client, "list_findings", "findings", "awsAccountId", "123456789012", filters)
    assert items == [] and error is None


def test_inspector_coverage_filter_matches_aws_sdk_contract():
    client = boto3.client(
        "inspector2", region_name="us-east-1",
        aws_access_key_id="test", aws_secret_access_key="test",
    )
    filters = {"accountId": [{"comparison": "EQUALS", "value": "123456789012"}]}
    with Stubber(client) as stub:
        stub.add_response("list_coverage", {"coveredResources": []}, {
            "filterCriteria": filters, "maxResults": 100,
        })
        items, error = service._collect(
            client, "list_coverage", "coveredResources", "accountId", "123456789012", filters,
        )
    assert items == [] and error is None
