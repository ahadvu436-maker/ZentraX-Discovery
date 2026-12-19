from unittest.mock import MagicMock

from backend.app.aws_scan_service import run_authorized_aws_discovery


def test_service_adapter_returns_scoped_read_only_inventory():
    session = MagicMock()
    session.client.return_value.get_paginator.return_value.paginate.return_value = []
    session.client.return_value.list_buckets.return_value = {"Buckets": []}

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
