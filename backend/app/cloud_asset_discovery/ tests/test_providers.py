"""All SDK access is faked; no network or cloud credentials are used."""
import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from config.provider_config import CloudProvider
from core.asset_normalizer import AssetNormalizer
from core.error_handler import ErrorHandler
from core.metadata_collector import MetadataCollector
from core.retry_manager import RetryManager, RetryPolicy
from core.scan_manager import ScanContext, ScanManager
from models.discovery_error import ErrorCode, ProviderError, RateLimitError
from models.provider_account import ProviderAccount
from providers.aws.discovery import SPECS as AWS, register_aws_scanners
from providers.azure.discovery import SPECS as AZURE, register_azure_scanners
from providers.common.rest import BearerJsonClient
from providers.gcp.discovery import SPECS as GCP, register_gcp_scanners
from providers.registry import build_resource_registry
from security.credential_manager import Credential

SUB = "00000000-0000-0000-0000-000000000000"


def context(provider, external_id, resource_type, region):
    account = ProviderAccount("t1", "a1", provider, external_id, "x", "vault://t1/x")
    credential = Credential("t1", "a1", {"access_token": "t"},
                            datetime.now(timezone.utc) + timedelta(hours=1))
    return ScanContext("t1", "j", account, resource_type, region, credential, 100)


def manager():
    retry = RetryManager(RetryPolicy(3, 0, 0))
    return ScanManager(retry, ErrorHandler()), retry


def run(scans, *contexts):
    return asyncio.run(scans.run(contexts))


class FakeAws:
    def __init__(self, responses):
        self.responses, self.calls = responses, []

    async def call(self, service, region, operation, params):
        self.calls.append((operation, dict(params)))
        result = self.responses.get(operation, [{}])
        item = result.pop(0) if len(result) > 1 else result[0]
        if isinstance(item, Exception):
            raise item
        return item


def test_registry_has_every_spec():
    registry = build_resource_registry()
    for spec in (*AWS, *AZURE, *GCP):
        assert registry.get(spec.key) == spec


def test_aws_pagination_tags_and_relationship_ids_match():
    fake = FakeAws({
        "describe_instances": [
            {"Reservations": [{"Instances": [{"InstanceId": "i-1", "VpcId": "vpc-1",
                                              "Tags": [{"Key": "Name", "Value": "web"}]}]}],
             "NextToken": "n"},
            {"Reservations": [{"Instances": [{"InstanceId": "i-2"}]}]}],
        "describe_vpcs": [{"Vpcs": [{"VpcId": "vpc-1"}]}]})
    scans, retry = manager()
    register_aws_scanners(scans, retry, lambda _: fake)
    contexts = [context(CloudProvider.AWS, "123456789012", k, "us-east-1")
                for k in ("aws.ec2.instance", "aws.ec2.vpc")]
    instances, vpcs = run(scans, *contexts)
    assert [r.native_id for r in instances.resources] == ["i-1", "i-2"]
    assert instances.resources[0].name == "web"
    normalizer = AssetNormalizer(MetadataCollector())
    _, edges = normalizer.normalize(instances.resources[0], account=contexts[0].account,
                                    resource_type="aws.ec2.instance")
    vpc, _ = normalizer.normalize(vpcs.resources[0], account=contexts[1].account,
                                  resource_type="aws.ec2.vpc")
    assert edges[0].target_asset_id == vpc.asset_id


def test_throttle_retries_only_the_failed_page():
    fake = FakeAws({"describe_volumes": [RateLimitError("slow"), {"Volumes": []}]})
    scans, retry = manager()
    register_aws_scanners(scans, retry, lambda _: fake)
    (out,) = run(scans, context(CloudProvider.AWS, "123456789012", "aws.ec2.volume", "us-east-1"))
    assert out.error is None and len(fake.calls) == 2


def test_exhausted_retries_do_not_restart_the_scan():
    fake = FakeAws({"describe_volumes": [RateLimitError("slow")]})
    scans, retry = manager()
    register_aws_scanners(scans, retry, lambda _: fake)
    (out,) = run(scans, context(CloudProvider.AWS, "123456789012", "aws.ec2.volume", "us-east-1"))
    assert out.error.code is ErrorCode.RATE_LIMITED and len(fake.calls) == 3


@pytest.mark.parametrize("specs,register,provider,external", [
    (AWS, register_aws_scanners, CloudProvider.AWS, "123456789012"),
    (AZURE, register_azure_scanners, CloudProvider.AZURE, SUB),
    (GCP, register_gcp_scanners, CloudProvider.GCP, "my-project"),
])
def test_every_scanner_handles_an_empty_account(specs, register, provider, external):
    class Empty:
        async def call(self, *args):
            return {}

        async def get_json(self, url, params):
            return {}

    scans, retry = manager()
    register(scans, retry, lambda _: Empty())
    outcomes = run(scans, *[context(provider, external, s.key,
                                    "global" if s.is_global else "eastus") for s in specs])
    assert all(o.error is None and not o.resources for o in outcomes)


def test_azure_follows_next_link_filters_region_and_lowercases_ids():
    class Fake:
        async def get_json(self, url, params):
            if "next" not in url:
                return {"value": [{"id": "/S/VM1", "location": "eastus",
                                   "managedBy": "/S/VM9", "name": "d"}],
                        "nextLink": "https://management.azure.com/next"}
            return {"value": [{"id": "/S/VM2", "location": "westus"}]}

    scans, retry = manager()
    register_azure_scanners(scans, retry, lambda _: Fake())
    (out,) = run(scans, context(CloudProvider.AZURE, SUB, "azure.compute.managed_disk", "eastus"))
    assert [r.native_id for r in out.resources] == ["/s/vm1"]
    assert out.resources[0].relations[0].target_native_id == "/s/vm9"


def test_gcp_aggregated_filters_zone_and_canonicalises():
    link = "https://www.googleapis.com/compute/v1/projects/p/zones/us-central1-a/instances/v"

    class Fake:
        async def get_json(self, url, params):
            return {"items": {"zones/us-central1-a": {"instances": [{"selfLink": link}]},
                              "zones/europe-west1-b": {"instances": [{"selfLink": link + "2"}]}}}

    scans, retry = manager()
    register_gcp_scanners(scans, retry, lambda _: Fake())
    (out,) = run(scans, context(CloudProvider.GCP, "my-project", "gcp.compute.instance",
                                "us-central1"))
    assert [r.native_id for r in out.resources] == [
        "projects/p/zones/us-central1-a/instances/v"]


@pytest.mark.parametrize("url", ["https://evil.example/x", "http://management.azure.com/x",
                                 "https://management.azure.com.evil.example/x"])
def test_token_is_never_sent_to_another_host(url):
    with pytest.raises(ProviderError):
        BearerJsonClient("t", "management.azure.com").check_url(url)


def test_aws_operations_and_parameters_exist_in_the_sdk_model():
    import boto3
    from botocore import xform_name
    from botocore.validate import validate_parameters

    class Recorder:
        calls = []

        async def call(self, service, region, operation, params):
            self.calls.append((service, operation, dict(params)))
            if operation == "describe_load_balancers":
                return {"LoadBalancers": [{"LoadBalancerArn": "arn:x"}]}
            return {}

    scans, retry = manager()
    register_aws_scanners(scans, retry, lambda _: Recorder())
    run(scans, *[context(CloudProvider.AWS, "123456789012", s.key, "us-east-1") for s in AWS])
    assert len(Recorder.calls) == len(AWS) + 1
    for service, operation, params in Recorder.calls:
        model = boto3.client(service, region_name="us-east-1").meta.service_model
        name = next(n for n in model.operation_names if xform_name(n) == operation)
        validate_parameters(params, model.operation_model(name).input_shape)


def test_imds_setting_survives_secret_redaction():
    fake = FakeAws({"describe_instances": [{"Reservations": [{"Instances": [
        {"InstanceId": "i-1", "MetadataOptions": {"HttpTokens": "required"}}]}]}]})
    scans, retry = manager()
    register_aws_scanners(scans, retry, lambda _: fake)
    ctx = context(CloudProvider.AWS, "123456789012", "aws.ec2.instance", "us-east-1")
    (out,) = run(scans, ctx)
    asset, _ = AssetNormalizer(MetadataCollector()).normalize(
        out.resources[0], account=ctx.account, resource_type=ctx.resource_type)
    assert asset.metadata.properties["ImdsV2"] is True
