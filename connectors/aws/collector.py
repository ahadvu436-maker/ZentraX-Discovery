"""Scoped, read-only AWS inventory collector.

This module only invokes AWS describe/list APIs. It never changes customer resources.
Credentials must be supplied by the runtime's AWS credential chain or an injected
boto3 session; do not put credentials in source files or request them in chat.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from connectors.provider_timeouts import (
    ProviderTimeoutSettings,
    aws_client_config,
    safe_provider_failure,
)

MAX_AUTHORIZED_REGIONS = 20

try:
    import boto3
except ImportError:  # Keep the demo app usable without the optional AWS dependency.
    boto3 = None  # type: ignore[assignment]


@dataclass(frozen=True)
class AwsScope:
    account_id: str
    regions: tuple[str, ...]

    def validate(self) -> None:
        if not self.account_id or not self.account_id.isdigit() or len(self.account_id) != 12:
            raise ValueError("A 12-digit AWS account ID is required.")
        # Materialize once so validation is deterministic for iterable inputs.
        regions = tuple(self.regions)
        region_count = len(regions)
        if region_count < 1 or region_count > MAX_AUTHORIZED_REGIONS:
            raise ValueError(
                f"Provide between 1 and {MAX_AUTHORIZED_REGIONS} explicitly authorized AWS regions."
            )
        if any(not isinstance(r, str) or not r or len(r) > 32 for r in regions):
            raise ValueError("Invalid AWS region in authorized scope.")


class AwsDiscoveryCollector:
    """Collect limited AWS inventory within an explicitly authorized account/region scope."""

    def __init__(self, scope: AwsScope, session: Any | None = None,
                 account_id_resolver: Callable[[Any], str] | None = None,
                 timeouts: ProviderTimeoutSettings | None = None) -> None:
        scope.validate()
        if session is None:
            if boto3 is None:
                raise RuntimeError("Install boto3 to use the AWS connector.")
            session = boto3.Session()
        self.session = session
        self.scope = scope
        self.timeouts = timeouts or ProviderTimeoutSettings.from_env()
        self._account_id_resolver = account_id_resolver or self._resolve_account_id

    def _client(self, service: str, *, region_name: str | None = None) -> Any:
        if boto3 is None:
            raise RuntimeError("Install boto3 to use the AWS connector.")
        client_options: dict[str, Any] = {
            "config": aws_client_config(self.timeouts)
        }
        if region_name is not None:
            client_options["region_name"] = region_name
        return self.session.client(service, **client_options)

    def _resolve_account_id(self, session: Any) -> str:
        sts = self._client("sts")
        return str(sts.get_caller_identity().get("Account", ""))

    def _verify_account(self) -> None:
        actual = self._account_id_resolver(self.session)
        if actual != self.scope.account_id:
            raise PermissionError("AWS credentials do not match the authorized account scope.")

    def collect(self) -> dict[str, Any]:
        self._verify_account()
        assets: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []

        for region in self.scope.regions:
            self._collect_region(region, assets, errors)

        # S3 bucket listing is account-wide. It is called once and records metadata only.
        try:
            s3 = self._client("s3")
            for bucket in s3.list_buckets().get("Buckets", []):
                name = bucket.get("Name", "")
                observed: dict[str, Any] = {
                    "creation_date": str(bucket.get("CreationDate", "")),
                }
                # Bucket-level reads provide evidence for exposure and resilience.
                # Individual permission failures are recorded without dropping the
                # bucket inventory or implying that the setting is safe.
                for operation, output_key, response_key in (
                    ("get_public_access_block", "public_access_block", "PublicAccessBlockConfiguration"),
                    ("get_bucket_policy_status", "policy_status", "PolicyStatus"),
                    ("get_bucket_acl", "acl", "Grants"),
                    ("get_bucket_location", "location", "LocationConstraint"),
                    ("get_bucket_encryption", "encryption_configuration", "ServerSideEncryptionConfiguration"),
                    ("get_bucket_versioning", "versioning", "VersioningConfiguration"),
                ):
                    method = getattr(s3, operation, None)
                    if not callable(method):
                        continue
                    try:
                        response = method(Bucket=name)
                        if operation == "get_bucket_acl":
                            group_uris = {
                                "http://acs.amazonaws.com/groups/global/AllUsers",
                                "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
                            }
                            observed["acl_public"] = any(
                                isinstance(grant, dict)
                                and grant.get("Grantee", {}).get("URI") in group_uris
                                for grant in response.get("Grants", []) or []
                            )
                            continue
                        observed[output_key] = response.get(response_key) or {}
                        if operation == "get_bucket_policy_status":
                            observed["policy_is_public"] = (
                                response.get("PolicyStatus", {}).get("IsPublic") is True
                            )
                    except Exception as exc:
                        observed.setdefault("collection_errors", {})[operation] = safe_provider_failure(exc)
                        errors.append({
                            "service": f"s3.{operation}",
                            "region": "global",
                            **safe_provider_failure(exc),
                        })
                access_block = observed.get("public_access_block")
                if isinstance(access_block, dict):
                    observed["blocks_public_access"] = all(
                        access_block.get(flag) is True for flag in (
                            "BlockPublicAcls", "IgnorePublicAcls",
                            "BlockPublicPolicy", "RestrictPublicBuckets",
                        )
                    )
                acl_public = observed.get("acl_public") is True
                restrict_public_buckets = bool(
                    access_block and access_block.get("RestrictPublicBuckets") is True
                )
                ignore_public_acls = bool(
                    access_block and access_block.get("IgnorePublicAcls") is True
                )
                observed["publicly_accessible"] = (
                    (observed.get("policy_is_public") is True and not restrict_public_buckets)
                    or (acl_public and not ignore_public_acls)
                )
                location_failed = "get_bucket_location" in observed.get("collection_errors", {})
                bucket_region = observed.get("location") or ("unknown" if location_failed else "us-east-1")
                if bucket_region == "EU":
                    bucket_region = "eu-west-1"
                assets.append({
                    "provider": "aws", "asset_type": "storage_bucket",
                    "resource_id": f"arn:aws:s3:::{name}", "name": name,
                    "region": bucket_region,
                    "observed": observed,
                    "evidence_source": "s3.list_buckets+bucket_configuration",
                })
        except Exception as exc:
            errors.append({
                "service": "s3", "region": "global", **safe_provider_failure(exc)
            })

        return {
            "provider": "aws",
            "account_id": self.scope.account_id,
            "authorized_regions": list(self.scope.regions),
            "assets": assets,
            "collection_errors": errors,
            "limitations": [
                "Read-only inventory only; no configuration changes are made.",
                "Coverage is limited to the resource types implemented by this connector.",
                "A collection error or absent result is not proof that a resource does not exist.",
                "S3 bucket listing is account-wide and requires explicit authorization for the account.",
            ],
        }

    def _collect_region(self, region: str, assets: list[dict[str, Any]],
                        errors: list[dict[str, str]]) -> None:
        collectors = (
            ("ec2", self._collect_ec2),
            ("ec2_vpcs", self._collect_vpcs),
            ("ec2_subnets", self._collect_subnets),
            ("ec2_security_groups", self._collect_security_groups),
            ("ec2_volumes", self._collect_volumes),
            ("rds", self._collect_rds),
            ("backup", self._collect_backup),
        )
        for service, collector in collectors:
            try:
                if service == "backup":
                    collector(region, assets, errors)
                else:
                    collector(region, assets)
            except Exception as exc:
                errors.append({
                    "service": service, "region": region, **safe_provider_failure(exc)
                })

    def _collect_ec2(self, region: str, assets: list[dict[str, Any]]) -> None:
        client = self._client("ec2", region_name=region)
        paginator = client.get_paginator("describe_instances")
        for page in paginator.paginate():
            for reservation in page.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    tags = {t.get("Key"): t.get("Value") for t in instance.get("Tags", [])}
                    instance_id = instance.get("InstanceId", "")
                    assets.append({
                        "provider": "aws", "asset_type": "compute_instance",
                        "resource_id": instance_id, "name": tags.get("Name", instance_id),
                        "region": region,
                        "observed": {
                            "state": instance.get("State", {}).get("Name"),
                            "instance_type": instance.get("InstanceType"),
                            "vpc_id": instance.get("VpcId"),
                            "subnet_id": instance.get("SubnetId"),
                            "security_group_ids": [g.get("GroupId") for g in instance.get("SecurityGroups", [])],
                            "tags": tags,
                        },
                        "evidence_source": "ec2.describe_instances",
                    })

    def _collect_vpcs(self, region: str, assets: list[dict[str, Any]]) -> None:
        client = self._client("ec2", region_name=region)
        for page in client.get_paginator("describe_vpcs").paginate():
            for vpc in page.get("Vpcs", []):
                vpc_id = vpc.get("VpcId", "")
                assets.append({
                    "provider": "aws", "asset_type": "virtual_network",
                    "resource_id": vpc_id, "name": vpc_id, "region": region,
                    "observed": {
                        "cidr_block": vpc.get("CidrBlock"),
                        "state": vpc.get("State"),
                        "is_default": vpc.get("IsDefault"),
                        "tags": {t.get("Key"): t.get("Value") for t in vpc.get("Tags", [])},
                    },
                    "evidence_source": "ec2.describe_vpcs",
                })

    def _collect_subnets(self, region: str, assets: list[dict[str, Any]]) -> None:
        client = self._client("ec2", region_name=region)
        for page in client.get_paginator("describe_subnets").paginate():
            for subnet in page.get("Subnets", []):
                subnet_id = subnet.get("SubnetId", "")
                assets.append({
                    "provider": "aws", "asset_type": "network_subnet",
                    "resource_id": subnet_id, "name": subnet_id, "region": region,
                    "observed": {
                        "vpc_id": subnet.get("VpcId"),
                        "cidr_block": subnet.get("CidrBlock"),
                        "availability_zone": subnet.get("AvailabilityZone"),
                        "available_ip_address_count": subnet.get("AvailableIpAddressCount"),
                        "map_public_ip_on_launch": subnet.get("MapPublicIpOnLaunch"),
                        "state": subnet.get("State"),
                    },
                    "evidence_source": "ec2.describe_subnets",
                })

    def _collect_security_groups(self, region: str, assets: list[dict[str, Any]]) -> None:
        client = self._client("ec2", region_name=region)
        for page in client.get_paginator("describe_security_groups").paginate():
            for group in page.get("SecurityGroups", []):
                group_id = group.get("GroupId", "")
                assets.append({
                    "provider": "aws", "asset_type": "network_security_group",
                    "resource_id": group_id, "name": group.get("GroupName", group_id),
                    "region": region,
                    "observed": {
                        "vpc_id": group.get("VpcId"),
                        "description": group.get("Description"),
                        "ip_permissions": group.get("IpPermissions", []),
                        "ip_permissions_egress": group.get("IpPermissionsEgress", []),
                    },
                    "evidence_source": "ec2.describe_security_groups",
                })

    def _collect_volumes(self, region: str, assets: list[dict[str, Any]]) -> None:
        client = self._client("ec2", region_name=region)
        for page in client.get_paginator("describe_volumes").paginate():
            for volume in page.get("Volumes", []):
                volume_id = volume.get("VolumeId", "")
                assets.append({
                    "provider": "aws", "asset_type": "block_storage_volume",
                    "resource_id": volume_id, "name": volume_id, "region": region,
                    "observed": {
                        "state": volume.get("State"),
                        "size_gib": volume.get("Size"),
                        "volume_type": volume.get("VolumeType"),
                        "encrypted": volume.get("Encrypted"),
                        "kms_key_id": volume.get("KmsKeyId"),
                        "availability_zone": volume.get("AvailabilityZone"),
                        "attached_instance_ids": [
                            item.get("InstanceId") for item in volume.get("Attachments", [])
                        ],
                    },
                    "evidence_source": "ec2.describe_volumes",
                })

    def _collect_rds(self, region: str, assets: list[dict[str, Any]]) -> None:
        client = self._client("rds", region_name=region)
        paginator = client.get_paginator("describe_db_instances")
        for page in paginator.paginate():
            for db in page.get("DBInstances", []):
                db_id = db.get("DBInstanceIdentifier", "")
                assets.append({
                    "provider": "aws", "asset_type": "database_instance",
                    "resource_id": db.get("DBInstanceArn", db_id), "name": db_id,
                    "region": region,
                    "observed": {
                        "engine": db.get("Engine"),
                        "engine_version": db.get("EngineVersion"),
                        "status": db.get("DBInstanceStatus"),
                        "storage_encrypted": db.get("StorageEncrypted"),
                        "multi_az": db.get("MultiAZ"),
                        "publicly_accessible": db.get("PubliclyAccessible"),
                        "vpc_id": db.get("DBSubnetGroup", {}).get("VpcId"),
                    },
                    "evidence_source": "rds.describe_db_instances",
                })


    def _collect_backup(
        self,
        region: str,
        assets: list[dict[str, Any]],
        errors: list[dict[str, str]],
    ) -> None:
        """Collect AWS Backup plans, vaults and recovery-point metadata."""
        client = self._client("backup", region_name=region)
        for page in client.get_paginator("list_backup_plans").paginate():
            for plan in page.get("BackupPlansList", []):
                plan_id = plan.get("BackupPlanId", "")
                backup_plan_rules: list[dict[str, Any]] = []
                plan_detail_error = None
                get_backup_plan = getattr(client, "get_backup_plan", None)
                if callable(get_backup_plan):
                    try:
                        detail = get_backup_plan(BackupPlanId=plan_id).get("BackupPlan", {})
                        for rule in detail.get("Rules", []) or []:
                            if isinstance(rule, dict):
                                backup_plan_rules.append({
                                    "rule_name": rule.get("RuleName"),
                                    "schedule_expression": rule.get("ScheduleExpression"),
                                    "target_backup_vault_name": rule.get("TargetBackupVaultName"),
                                    "start_window_minutes": rule.get("StartWindowMinutes"),
                                    "completion_window_minutes": rule.get("CompletionWindowMinutes"),
                                    "lifecycle": rule.get("Lifecycle"),
                                })
                    except Exception as exc:
                        plan_detail_error = type(exc).__name__
                        errors.append({
                            "service": "backup.get_backup_plan",
                            "region": region,
                            **safe_provider_failure(exc),
                        })
                assets.append({
                    "provider": "aws", "asset_type": "backup_plan",
                    "resource_id": plan.get("BackupPlanArn", plan_id),
                    "name": plan.get("BackupPlanName", plan_id), "region": region,
                    "observed": {
                        "creation_date": str(plan.get("CreationDate", "")),
                        "last_execution_date": str(plan.get("LastExecutionDate", "")),
                        "backup_plan_id": plan_id,
                        "backup_plan_rules": backup_plan_rules,
                        "plan_detail_error": plan_detail_error,
                    },
                    "evidence_source": "backup.list_backup_plans+get_backup_plan",
                })
        vault_names: list[str] = []
        for page in client.get_paginator("list_backup_vaults").paginate():
            for vault in page.get("BackupVaultList", []):
                name = vault.get("BackupVaultName", "")
                vault_names.append(name)
                assets.append({
                    "provider": "aws", "asset_type": "backup_vault",
                    "resource_id": vault.get("BackupVaultArn", name),
                    "name": name, "region": region,
                    "observed": {
                        "number_of_recovery_points": vault.get("NumberOfRecoveryPoints"),
                        "encryption_key_arn": vault.get("EncryptionKeyArn"),
                        "locked": vault.get("Locked"),
                    },
                    "evidence_source": "backup.list_backup_vaults",
                })
        for vault_name in vault_names:
            for page in client.get_paginator("list_recovery_points_by_backup_vault").paginate(
                BackupVaultName=vault_name
            ):
                for point in page.get("RecoveryPoints", []):
                    point_arn = point.get("RecoveryPointArn", "")
                    assets.append({
                        "provider": "aws", "asset_type": "backup_recovery_point",
                        "resource_id": point_arn, "name": point_arn.rsplit(":", 1)[-1],
                        "region": region,
                        "observed": {
                            "status": point.get("Status"),
                            "creation_date": str(point.get("CreationDate", "")),
                            "completion_date": str(point.get("CompletionDate", "")),
                            "backup_size_bytes": point.get("BackupSizeInBytes"),
                            "source_resource_arn": point.get("ResourceArn"),
                            "is_encrypted": point.get("IsEncrypted"),
                        },
                        "evidence_source": "backup.list_recovery_points_by_backup_vault",
                    })
