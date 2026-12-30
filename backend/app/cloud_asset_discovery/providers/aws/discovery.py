from __future__ import annotations

from typing import Callable

from core.retry_manager import RetryManager
from core.scan_manager import ScanContext, ScanManager
from providers.aws import (ebs, ec2, iam_inventory, load_balancers, rds, s3, security_groups,
                           vpc)
from providers.aws.connector import AwsClient, AwsReader, Boto3AwsClient
from providers.common.scanner import ResourceScanner

DEFINITIONS = tuple(d for m in (ec2, ebs, s3, vpc, security_groups, load_balancers, rds,
                                iam_inventory) for d in m.DEFINITIONS)
SPECS = tuple(d.spec for d in DEFINITIONS)


def register_aws_scanners(manager: ScanManager, retry: RetryManager,
                          client_factory: Callable[[ScanContext], AwsClient] = Boto3AwsClient
                          ) -> None:
    for definition in DEFINITIONS:
        manager.register(ResourceScanner(
            definition, lambda ctx: AwsReader(client_factory(ctx), retry)))
