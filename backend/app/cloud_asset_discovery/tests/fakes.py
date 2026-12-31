"""Mocked provider responses and a fully wired in-memory application."""
import asyncio
from datetime import datetime, timedelta, timezone

from bootstrap import build_container
from config.provider_config import CloudProvider
from config.settings import Settings
from integrations.database import Database
from integrations.existing_backend import StaticIdentityProvider, UnconfiguredSecretResolver
from schemas.discovery_request import DiscoveryRequest
from schemas.provider_schema import ProviderAccountCreate
from security.credential_manager import Credential, CredentialProvider
from security.tenant_context import TenantContext

ALL = frozenset({"discovery:run", "discovery:read", "discovery:cancel", "provider:manage"})
ALICE = TenantContext("t1", "alice", ALL)
BOB = TenantContext("t2", "bob", ALL)
VIEWER = TenantContext("t1", "viewer", frozenset({"discovery:read"}))
SUB = "00000000-0000-0000-0000-000000000000"


class FakeCredentials(CredentialProvider):
    async def fetch(self, account):
        return Credential(account.tenant_id, account.account_id, {"access_token": "t"},
                          datetime.now(timezone.utc) + timedelta(hours=1))


class FakeAws:
    def __init__(self):
        self.hang = False
        self.fail: Exception | None = None
        self.name = "web"

    async def call(self, service, region, operation, params):
        if self.hang:
            await asyncio.sleep(60)
        if self.fail and operation == "describe_volumes":
            raise self.fail
        return {
            "describe_instances": {"Reservations": [{"Instances": [
                {"InstanceId": "i-1", "VpcId": "vpc-1",
                 "Tags": [{"Key": "Name", "Value": self.name}]}]}]},
            "describe_vpcs": {"Vpcs": [{"VpcId": "vpc-1"}]},
        }.get(operation, {})


class FakeAzure:
    async def get_json(self, url, params):
        if "virtualMachines" in url:
            return {"value": [{"id": "/x/VM1", "name": "vm1", "location": "eastus"}]}
        return {}


class FakeGcp:
    async def get_json(self, url, params):
        if "storage.googleapis" in url:
            return {"items": [{"name": "bucket-1"}]}
        return {}


class App:
    def __init__(self):
        self.aws = FakeAws()
        identity = StaticIdentityProvider({"alice": ALICE, "bob": BOB, "viewer": VIEWER})
        fake = FakeCredentials()
        self.c = build_container(
            database=Database(), identity=identity, secrets=UnconfiguredSecretResolver(),
            settings=Settings(retry_base_delay_seconds=0, retry_max_delay_seconds=0),
            credential_providers={p: fake for p in CloudProvider},
            aws_client=lambda _: self.aws, azure_client=lambda _: FakeAzure(),
            gcp_client=lambda _: FakeGcp(), heartbeat_seconds=0.02)

    async def account(self, context=ALICE, provider=CloudProvider.AWS,
                      external_id="123456789012", grant=True):
        account = await self.c.providers.create(context, ProviderAccountCreate(
            provider=provider, external_id=external_id, display_name="x",
            credential_ref=f"vault://{context.tenant_id}/{provider.value}"))
        if grant:
            await self.c.providers.grant(context, account.account_id)
        return account

    async def submit(self, account, context=ALICE, types=(), key=None):
        return await self.c.discovery.start(context, DiscoveryRequest(
            account_id=account.account_id, resource_types=types, idempotency_key=key))

    async def work(self, job):
        from integrations.existing_worker import JobMessage
        await self.c.worker.process(JobMessage(job.tenant_id, job.job_id))
