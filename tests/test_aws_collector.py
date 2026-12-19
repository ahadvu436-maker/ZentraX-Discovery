from unittest.mock import MagicMock

import pytest

from connectors.aws.collector import AwsDiscoveryCollector, AwsScope


def test_scope_requires_account_and_regions():
    with pytest.raises(ValueError):
        AwsScope(account_id="123", regions=("us-east-1",)).validate()
    with pytest.raises(ValueError):
        AwsScope(account_id="123456789012", regions=()).validate()


def test_collector_rejects_wrong_aws_account():
    session = MagicMock()
    collector = AwsDiscoveryCollector(
        AwsScope("123456789012", ("us-east-1",)),
        session=session,
        account_id_resolver=lambda _: "999999999999",
    )
    with pytest.raises(PermissionError):
        collector.collect()


def test_collector_collects_ec2_and_rds_using_read_only_calls():
    session = MagicMock()
    session.client.return_value.get_paginator.return_value.paginate.side_effect = [
        [{"Reservations": [{"Instances": [{
            "InstanceId": "i-demo", "State": {"Name": "running"},
            "InstanceType": "t3.micro", "Tags": [{"Key": "Name", "Value": "demo-web"}],
            "SecurityGroups": [{"GroupId": "sg-demo"}],
        }]}]}],
        [{"DBInstances": [{
            "DBInstanceIdentifier": "demo-db", "DBInstanceArn": "arn:aws:rds:region:acct:db:demo-db",
            "Engine": "postgres", "StorageEncrypted": True, "MultiAZ": False,
            "PubliclyAccessible": False, "DBSubnetGroup": {"VpcId": "vpc-demo"},
        }]}],
    ]
    session.client.return_value.list_buckets.return_value = {"Buckets": [{"Name": "demo-bucket"}]}

    collector = AwsDiscoveryCollector(
        AwsScope("123456789012", ("us-east-1",)),
        session=session,
        account_id_resolver=lambda _: "123456789012",
    )
    result = collector.collect()

    assert {a["asset_type"] for a in result["assets"]} == {
        "compute_instance", "database_instance", "storage_bucket"
    }
    called_services = [call.args[0] for call in session.client.call_args_list]
    assert "sts" not in called_services
    assert "ec2" in called_services
    assert "rds" in called_services
    assert "s3" in called_services
    assert not any("put" in str(call).lower() or "delete" in str(call).lower()
                   for call in session.client.call_args_list)
