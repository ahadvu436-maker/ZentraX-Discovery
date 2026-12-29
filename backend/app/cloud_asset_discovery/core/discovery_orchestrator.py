"""plan -> scan -> normalise -> persist, for one job."""
from __future__ import annotations

from ..config.provider_config import get_provider_config
from ..config.resource_registry import ResourceRegistry
from .asset_normalizer import AssetNormalizer
from .asset_registry import AssetRegistry
from .error_handler import ErrorHandler
from .scan_manager import ScanContext, ScanManager
from ..models.asset import Asset
from ..models.asset_relationship import AssetRelationship
from ..models.discovery_error import DiscoveryError
from ..models.discovery_job import DiscoveryJob
from ..models.discovery_result import DiscoveryResult
from ..models.provider_account import ProviderAccount
from ..security.credential_manager import Credential
from ..security.tenant_context import TenantContext


class DiscoveryOrchestrator:
    def __init__(self, resources: ResourceRegistry, scans: ScanManager,
                 normalizer: AssetNormalizer, assets: AssetRegistry,
                 errors: ErrorHandler) -> None:
        self._resources = resources
        self._scans = scans
        self._normalizer = normalizer
        self._assets = assets
        self._errors = errors

    def plan(self, job: DiscoveryJob, account: ProviderAccount,
             credential: Credential) -> tuple[ScanContext, ...]:
        page_size = get_provider_config(account.provider).page_size
        return tuple(
            ScanContext(job.tenant_id, job.job_id, account, key, region, credential, page_size)
            for key in job.resource_types
            for region in (("global",) if self._resources.get(key).is_global else job.regions))

    async def execute(self, context: TenantContext, job: DiscoveryJob,
                      account: ProviderAccount, credential: Credential) -> DiscoveryResult:
        for owner in (job.tenant_id, account.tenant_id, credential.tenant_id):
            context.require_tenant(owner)
        outcomes = await self._scans.run(self.plan(job, account, credential))
        assets: dict[str, Asset] = {}
        edges: set[AssetRelationship] = set()
        errors: list[DiscoveryError] = []
        succeeded = failed = 0
        for outcome in outcomes:
            if outcome.error:
                errors.append(outcome.error)
                failed += 1
                continue
            bad = 0
            for raw in outcome.resources:
                try:
                    asset, related = self._normalizer.normalize(
                        raw, account=account, resource_type=outcome.context.resource_type)
                except Exception as exc:  # one bad resource must not sink the job
                    errors.append(self._errors.normalize(
                        exc, tenant_id=context.tenant_id, provider=account.provider.value,
                        resource_type=outcome.context.resource_type,
                        region=outcome.context.region))
                    bad += 1
                    continue
                assets[asset.asset_id] = asset
                edges.update(related)
            failed += 1 if bad else 0
            succeeded += 0 if bad else 1
        await self._assets.upsert_assets(context.tenant_id, tuple(assets.values()))
        await self._assets.upsert_relationships(context.tenant_id, tuple(edges))
        return DiscoveryResult(context.tenant_id, job.job_id, tuple(assets.values()),
                               tuple(edges), tuple(errors), succeeded, failed)
