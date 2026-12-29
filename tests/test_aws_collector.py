from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ReadTimeoutError

from connectors.aws.collector import AwsDiscoveryCollector, AwsScope
from risk_analysis.engine import analyze_risks
from connectors.provider_timeouts import ProviderTimeoutSettings


ACCOUNT = "123456789012"


class FakePaginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kwargs):
        return iter(self.pages)


class FakeClient:
    def __init__(self, *, pages=None, buckets=None, error=None, error_operation=None):
        self.pages = pages or []
        self.buckets = buckets or []
        self.error = error
        self.error_operation = error_operation
        self.paginator_names = []

    def get_paginator(self, operation):
        self.paginator_names.append(operation)
        if self.error and (self.error_operation is None or self.error_operation == operation):
            raise self.error
        return FakePaginator(self.pages)

    def list_buckets(self):
        if self.error:
            raise self.error
        return {"Buckets": self.buckets}

    def get_public_access_block(self, Bucket):
        return {"PublicAccessBlockConfiguration": {
            "BlockPublicAcls": False, "IgnorePublicAcls": False,
            "BlockPublicPolicy": False, "RestrictPublicBuckets": False,
        }}

    def get_bucket_policy_status(self, Bucket):
        return {"PolicyStatus": {"IsPublic": True}}

    def get_bucket_location(self, Bucket):
        return {"LocationConstraint": "us-east-1"}

    def get_bucket_acl(self, Bucket):
        return {"Grants": [{
            "Grantee": {"Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
            "Permission": "READ",
        }]}

    def get_bucket_encryption(self, Bucket):
        return {"ServerSideEncryptionConfiguration": {
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        }}

    def get_bucket_versioning(self, Bucket):
        return {"VersioningConfiguration": {"Status": "Enabled"}}

    def get_backup_plan(self, BackupPlanId):
        return {"BackupPlan": {"Rules": [{
            "RuleName": "daily", "ScheduleExpression": "cron(0 5 * * ? *)",
            "TargetBackupVaultName": "vault-1",
        }]}}


class FakeSession:
    def __init__(self, clients):
        self.clients = clients
        self.calls = []

    def client(self, service, **kwargs):
        self.calls.append((service, kwargs))
        return self.clients[service]


def make_session():
    return FakeSession({
        "ec2": FakeClient(pages=[{
            "Reservations": [{"Instances": [{
                "InstanceId": "i-demo",
                "State": {"Name": "running"},
                "InstanceType": "t3.micro",
                "VpcId": "vpc-demo",
                "SubnetId": "subnet-demo",
                "Tags": [{"Key": "Name", "Value": "demo-web"}],
                "SecurityGroups": [{"GroupId": "sg-demo"}],
            }]}],
            "Vpcs": [{"VpcId": "vpc-demo", "CidrBlock": "10.0.0.0/16", "State": "available", "IsDefault": False}],
            "Subnets": [{"SubnetId": "subnet-demo", "VpcId": "vpc-demo", "CidrBlock": "10.0.1.0/24", "AvailabilityZone": "us-east-1a", "AvailableIpAddressCount": 250, "MapPublicIpOnLaunch": False, "State": "available"}],
            "SecurityGroups": [{"GroupId": "sg-demo", "GroupName": "web", "VpcId": "vpc-demo", "Description": "demo group", "IpPermissions": [], "IpPermissionsEgress": []}],
            "Volumes": [{"VolumeId": "vol-demo", "State": "in-use", "Size": 20, "VolumeType": "gp3", "Encrypted": True, "KmsKeyId": "kms-demo", "AvailabilityZone": "us-east-1a", "Attachments": [{"InstanceId": "i-demo"}]}],
        }]),
        "rds": FakeClient(pages=[{"DBInstances": [{
            "DBInstanceIdentifier": "demo-db",
            "DBInstanceArn": "arn:aws:rds:us-east-1:123456789012:db:demo-db",
            "Engine": "postgres",
            "EngineVersion": "16.1",
            "DBInstanceStatus": "available",
            "StorageEncrypted": True,
            "MultiAZ": False,
            "PubliclyAccessible": False,
            "DBSubnetGroup": {"VpcId": "vpc-demo"},
        }]}]),
        "s3": FakeClient(buckets=[{"Name": "demo-bucket"}]),
        "backup": FakeClient(pages=[
            {"BackupPlansList": [{"BackupPlanId": "plan-1", "BackupPlanArn": "arn:aws:backup:us-east-1:123456789012:backup-plan:plan-1", "BackupPlanName": "daily"}]},
            {"BackupVaultList": [{"BackupVaultName": "vault-1", "BackupVaultArn": "arn:aws:backup:us-east-1:123456789012:backup-vault:vault-1", "NumberOfRecoveryPoints": 1, "Locked": False}]},
            {"RecoveryPoints": [{"RecoveryPointArn": "arn:aws:backup:us-east-1:123456789012:recovery-point:rp-1", "Status": "COMPLETED", "ResourceArn": "arn:aws:ec2:us-east-1:123456789012:volume/vol-demo", "IsEncrypted": True}]},
        ]),
    })


def test_scope_requires_valid_account_and_regions():
    with pytest.raises(ValueError):
        AwsScope(account_id="123", regions=("us-east-1",)).validate()
    with pytest.raises(ValueError):
        AwsScope(account_id=ACCOUNT, regions=()).validate()
    twenty_regions = tuple(f"region-{i}" for i in range(20))
    twenty_one_regions = tuple(f"region-{i}" for i in range(21))
    assert len(twenty_regions) == 20
    assert len(twenty_one_regions) == 21

    # The configured upper boundary is inclusive: 20 accepted, 21 rejected.
    AwsScope(account_id=ACCOUNT, regions=twenty_regions).validate()
    with pytest.raises(ValueError, match="between 1 and 20"):
        AwsScope(account_id=ACCOUNT, regions=twenty_one_regions).validate()


def test_collector_rejects_wrong_aws_account_before_collection():
    session = MagicMock()
    collector = AwsDiscoveryCollector(
        AwsScope(ACCOUNT, ("us-east-1",)),
        session=session,
        account_id_resolver=lambda _: "999999999999",
    )

    with pytest.raises(PermissionError):
        collector.collect()

    session.client.assert_not_called()


def test_collector_normalizes_ec2_rds_and_s3_inventory():
    session = make_session()
    collector = AwsDiscoveryCollector(
        AwsScope(ACCOUNT, ("us-east-1",)),
        session=session,
        account_id_resolver=lambda _: ACCOUNT,
    )

    result = collector.collect()

    by_type = {asset["asset_type"]: asset for asset in result["assets"]}
    assert set(by_type) == {
        "compute_instance", "database_instance", "storage_bucket", "backup_plan",
        "backup_vault", "backup_recovery_point",
        "virtual_network", "network_subnet", "network_security_group",
        "block_storage_volume",
    }
    assert by_type["compute_instance"]["name"] == "demo-web"
    assert by_type["compute_instance"]["observed"]["security_group_ids"] == ["sg-demo"]
    assert by_type["database_instance"]["observed"]["storage_encrypted"] is True
    risk_analysis = analyze_risks([{
        "id": by_type["database_instance"]["resource_id"],
        "type": by_type["database_instance"]["asset_type"],
        "provider": by_type["database_instance"]["provider"],
        "metadata": by_type["database_instance"]["observed"],
    }])
    assert not any(item["code"] == "UNENCRYPTED_ASSET"
                   for item in risk_analysis["findings"])
    assert by_type["storage_bucket"]["resource_id"] == "arn:aws:s3:::demo-bucket"
    assert by_type["storage_bucket"]["region"] == "us-east-1"
    assert by_type["storage_bucket"]["observed"]["publicly_accessible"] is True
    assert by_type["storage_bucket"]["observed"]["acl_public"] is True
    assert by_type["storage_bucket"]["observed"]["blocks_public_access"] is False
    assert by_type["storage_bucket"]["observed"]["versioning"]["Status"] == "Enabled"
    assert by_type["virtual_network"]["observed"]["cidr_block"] == "10.0.0.0/16"
    assert by_type["network_subnet"]["observed"]["vpc_id"] == "vpc-demo"
    assert by_type["network_security_group"]["observed"]["vpc_id"] == "vpc-demo"
    assert by_type["block_storage_volume"]["observed"]["encrypted"] is True
    assert by_type["block_storage_volume"]["observed"]["attached_instance_ids"] == ["i-demo"]
    assert by_type["backup_plan"]["name"] == "daily"
    assert by_type["backup_plan"]["observed"]["backup_plan_rules"][0]["schedule_expression"].startswith("cron(")
    assert by_type["backup_vault"]["observed"]["number_of_recovery_points"] == 1
    assert by_type["backup_recovery_point"]["observed"]["is_encrypted"] is True
    assert result["collection_errors"] == []
    ec2_options = next(options for service, options in session.calls if service == "ec2")
    assert ec2_options["region_name"] == "us-east-1"
    config = ec2_options["config"]
    assert config.connect_timeout == 10.0
    assert config.read_timeout == 60.0
    assert config.retries["total_max_attempts"] == 3
    assert any(service == "rds" for service, _ in session.calls)
    assert any(service == "s3" for service, _ in session.calls)


def test_aws_provider_timeout_is_classified_and_partial_inventory_is_retained():
    session = make_session()
    session.clients["ec2"] = FakeClient(
        pages=make_session().clients["ec2"].pages,
        error=ReadTimeoutError(
            endpoint_url="https://example.invalid",
            error="sensitive provider response",
        ),
        error_operation="describe_instances",
    )
    result = AwsDiscoveryCollector(
        AwsScope(ACCOUNT, ("us-east-1",)),
        session=session,
        account_id_resolver=lambda _: ACCOUNT,
        timeouts=ProviderTimeoutSettings(2.5, 35),
    ).collect()

    failure = next(item for item in result["collection_errors"] if item["service"] == "ec2")
    assert failure == {
        "service": "ec2", "region": "us-east-1",
        "error": "ReadTimeoutError", "failure_category": "timeout",
    }
    assert "sensitive provider response" not in repr(result)
    assert any(asset["asset_type"] == "database_instance" for asset in result["assets"])
    ec2_options = next(options for service, options in session.calls if service == "ec2")
    assert ec2_options["config"].connect_timeout == 2.5
    assert ec2_options["config"].read_timeout == 35


def test_collection_error_is_reported_without_claiming_resource_absence():
    session = make_session()
    session.clients["ec2"] = FakeClient(
        pages=make_session().clients["ec2"].pages,
        error=RuntimeError("simulated access denied"),
        error_operation="describe_instances",
    )

    result = AwsDiscoveryCollector(
        AwsScope(ACCOUNT, ("us-east-1",)),
        session=session,
        account_id_resolver=lambda _: ACCOUNT,
    ).collect()

    assert result["collection_errors"] == [
        {"service": "ec2", "region": "us-east-1", "error": "RuntimeError"}
    ]
    assert any("not proof" in item for item in result["limitations"])
    # Other services are still collected when one service fails.
    assert {asset["asset_type"] for asset in result["assets"]} == {
        "database_instance", "storage_bucket", "virtual_network",
        "network_subnet", "network_security_group", "block_storage_volume",
        "backup_plan", "backup_vault", "backup_recovery_point",
    }


def test_collector_uses_only_read_only_inventory_operations():
    session = make_session()

    AwsDiscoveryCollector(
        AwsScope(ACCOUNT, ("us-east-1",)),
        session=session,
        account_id_resolver=lambda _: ACCOUNT,
    ).collect()

    operations = (
        session.clients["ec2"].paginator_names
        + session.clients["rds"].paginator_names
    )
    assert operations == [
        "describe_instances", "describe_vpcs", "describe_subnets",
        "describe_security_groups", "describe_volumes", "describe_db_instances",
    ]
    assert all(operation.startswith("describe_") for operation in operations)
    backup_operations = session.clients["backup"].paginator_names
    assert backup_operations == [
        "list_backup_plans", "list_backup_vaults", "list_recovery_points_by_backup_vault"
    ]

def test_backup_plan_detail_failure_is_recorded_without_aborting_backup_inventory():
    session = make_session()

    def fail_get_backup_plan(**_kwargs):
        raise RuntimeError("sensitive backup provider response")

    session.clients["backup"].get_backup_plan = fail_get_backup_plan
    result = AwsDiscoveryCollector(
        AwsScope(ACCOUNT, ("us-east-1",)),
        session=session,
        account_id_resolver=lambda _: ACCOUNT,
    ).collect()

    failure = next(
        item for item in result["collection_errors"]
        if item["service"] == "backup.get_backup_plan"
    )
    assert failure == {
        "service": "backup.get_backup_plan",
        "region": "us-east-1",
        "error": "RuntimeError",
    }
    plan = next(asset for asset in result["assets"] if asset["asset_type"] == "backup_plan")
    assert plan["observed"]["plan_detail_error"] == "RuntimeError"
    assert any(asset["asset_type"] == "backup_vault" for asset in result["assets"])
    assert "sensitive backup provider response" not in repr(result)
