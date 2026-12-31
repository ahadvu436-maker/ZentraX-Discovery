"""Composition root: the one place where concrete classes are chosen."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Mapping

from config.provider_config import CloudProvider
from config.settings import Settings
from core.asset_normalizer import AssetNormalizer
from core.discovery_engine import DiscoveryEngine
from core.discovery_orchestrator import DiscoveryOrchestrator
from core.error_handler import ErrorHandler
from core.metadata_collector import MetadataCollector
from core.retry_manager import RetryManager, RetryPolicy
from core.scan_manager import ScanContext, ScanManager
from integrations.audit_integration import DatabaseAuditSink
from integrations.database import Database
from integrations.existing_backend import IdentityProvider
from integrations.existing_worker import InMemoryTaskQueue, TaskQueue
from providers.aws.authentication import AwsCredentialProvider, Boto3StsClient
from providers.aws.connector import AwsClient, Boto3AwsClient
from providers.aws.discovery import register_aws_scanners
from providers.azure.authentication import AzureCredentialProvider, IdentityTokenIssuer
from providers.azure.connector import default_azure_client
from providers.azure.discovery import register_azure_scanners
from providers.common.rest import JsonClient
from providers.common.secrets import SecretResolver
from providers.gcp.authentication import GcpCredentialProvider, GoogleAuthTokenIssuer
from providers.gcp.connector import default_gcp_client
from providers.gcp.discovery import register_gcp_scanners
from providers.registry import build_resource_registry
from repositories.account_repository import SqlAccountRepository
from repositories.asset_repository import SqlAssetRepository
from repositories.discovery_repository import DiscoveryRepository
from repositories.job_repository import SqlJobRepository
from repositories.metadata_repository import MetadataRepository
from security.authorization import AuthorizationService
from security.credential_manager import CredentialManager, CredentialProvider
from security.grant_validator import GrantValidator
from security.scope_validator import ScopeValidator
from services.asset_service import AssetService
from services.audit_service import AuditService
from services.discovery_service import DiscoveryService
from services.inventory_service import InventoryService
from services.provider_service import ProviderService
from services.scan_lifecycle_service import ScanLifecycleService
from workers.discovery_worker import DiscoveryWorker
from workers.job_recovery import JobRecovery
from workers.job_scheduler import JobScheduler


@dataclass(frozen=True)
class Container:
    database: Database
    identity: IdentityProvider
    providers: ProviderService
    discovery: DiscoveryService
    lifecycle: ScanLifecycleService
    assets: AssetService
    inventory: InventoryService
    worker: DiscoveryWorker
    scheduler: JobScheduler
    recovery: JobRecovery


def build_container(
    *, database: Database, identity: IdentityProvider, secrets: SecretResolver,
    settings: Settings | None = None, queue: TaskQueue | None = None,
    credential_providers: Mapping[CloudProvider, CredentialProvider] | None = None,
    aws_client: Callable[[ScanContext], AwsClient] = Boto3AwsClient,
    azure_client: Callable[[ScanContext], JsonClient] = default_azure_client,
    gcp_client: Callable[[ScanContext], JsonClient] = default_gcp_client,
    heartbeat_seconds: float = 10.0,
) -> Container:
    settings = settings or Settings.from_env()
    queue = queue or InMemoryTaskQueue()
    database.migrate()

    retry = RetryManager(RetryPolicy(settings.retry_max_attempts,
                                     settings.retry_base_delay_seconds,
                                     settings.retry_max_delay_seconds))
    errors = ErrorHandler()
    scans = ScanManager(retry, errors, max_concurrency=settings.max_concurrent_scans)
    register_aws_scanners(scans, retry, aws_client)
    register_azure_scanners(scans, retry, azure_client)
    register_gcp_scanners(scans, retry, gcp_client)

    resources = build_resource_registry()
    accounts = SqlAccountRepository(database)
    jobs = SqlJobRepository(database)
    assets = SqlAssetRepository(database)
    results = DiscoveryRepository(database)
    authorization = AuthorizationService()
    audit = AuditService(DatabaseAuditSink(database))
    credentials = CredentialManager(
        credential_providers if credential_providers is not None else {
            CloudProvider.AWS: AwsCredentialProvider(secrets, Boto3StsClient()),
            CloudProvider.AZURE: AzureCredentialProvider(secrets, IdentityTokenIssuer()),
            CloudProvider.GCP: GcpCredentialProvider(secrets, GoogleAuthTokenIssuer()),
        }, refresh_margin_seconds=settings.credential_refresh_margin_seconds)
    engine = DiscoveryEngine(
        accounts=accounts, jobs=jobs, authorization=authorization,
        scopes=ScopeValidator(resources), grants=GrantValidator(accounts),
        credentials=credentials, errors=errors,
        orchestrator=DiscoveryOrchestrator(
            resources, scans, AssetNormalizer(MetadataCollector()), assets, errors))
    lifecycle = ScanLifecycleService(engine, jobs, results, queue, authorization, audit)
    return Container(
        database, identity,
        ProviderService(accounts, resources, authorization, audit),
        DiscoveryService(engine, lifecycle, results, audit),
        lifecycle,
        AssetService(assets, MetadataRepository(database), authorization),
        InventoryService(assets, authorization),
        DiscoveryWorker(queue, jobs, lifecycle, identity,
                        heartbeat_seconds=heartbeat_seconds),
        JobScheduler(jobs, lifecycle),
        JobRecovery(jobs, lifecycle))
