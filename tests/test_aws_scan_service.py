from backend.app.aws_scan_service import run_authorized_aws_discovery


class EmptyPaginator:
    def paginate(self):
        return iter([])


class FakeClient:
    def get_paginator(self, operation):
        assert operation in {
            "describe_instances", "describe_vpcs", "describe_subnets",
            "describe_security_groups", "describe_volumes", "describe_db_instances",
            "list_backup_plans", "list_backup_vaults", "list_recovery_points_by_backup_vault",
        }
        return EmptyPaginator()

    def list_buckets(self):
        return {"Buckets": []}

    def get_caller_identity(self):
        return {"Account": "123456789012"}


class FakeSession:
    def __init__(self):
        self.calls = []

    def client(self, service, **kwargs):
        self.calls.append((service, kwargs))
        return FakeClient()


def test_service_adapter_returns_scoped_read_only_inventory():
    session = FakeSession()

    result = run_authorized_aws_discovery(
        account_id="123456789012",
        regions=("us-east-1",),
        session=session,
    )

    assert result["provider"] == "aws"
    assert result["account_id"] == "123456789012"
    assert result["authorized_regions"] == ["us-east-1"]
    assert result["read_only"] is True
    assert result["assets"] == []
    assert result["collection_errors"] == []
    assert {service for service, _ in session.calls} >= {"sts", "ec2", "rds", "s3"}
    for _, options in session.calls:
        config = options["config"]
        assert config.connect_timeout == 10.0
        assert config.read_timeout == 60.0
    assert all(
        options.get("region_name") == "us-east-1"
        for service, options in session.calls
        if service in {"ec2", "rds", "backup"}
    )
