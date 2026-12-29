# Interface Registry (Batch 1)

## config/provider_config.py
```
class CloudProvider(str, Enum)
  AWS; AZURE; GCP
class ProviderConfig
  provider: CloudProvider; default_regions: tuple[str, ...]; max_concurrency: int=5; page_size: int=100; timeout_seconds: float=120.0
PROVIDER_CONFIGS
get_provider_config(provider: CloudProvider) -> ProviderConfig
```

## config/resource_registry.py
```
class AssetCategory(str, Enum)
  COMPUTE; STORAGE; DATABASE; NETWORK; IDENTITY; OTHER
class ResourceTypeSpec
  key: str; provider: CloudProvider; category: AssetCategory; required_permissions: frozenset[str]; is_global: bool=False
class ResourceRegistry
  __init__(specs: Iterable[ResourceTypeSpec]=()) -> None
  register(spec: ResourceTypeSpec) -> None
  get(key: str) -> ResourceTypeSpec
  list_for(provider: CloudProvider) -> tuple[ResourceTypeSpec, ...]
default_resource_registry() -> ResourceRegistry
```

## config/settings.py
```
class Settings
  environment: str='development'; max_concurrent_scans: int=16; retry_max_attempts: int=4; retry_base_delay_seconds: float=0.5; retry_max_delay_seconds: float=30.0; credential_refresh_margin_seconds: int=300; max_pages_per_listing: int=10000
  @classmethod from_env(env: Mapping[str, str] | None=None) -> Settings
@lru_cache(maxsize=1) get_settings() -> Settings
```

## models/asset.py
```
compute_asset_id(tenant_id: str, provider: CloudProvider, account_id: str, resource_type: str, native_id: str) -> str
class Asset
  tenant_id: str; provider: CloudProvider; account_id: str; resource_type: str; native_id: str; name: str; region: str; metadata: AssetMetadata; first_seen_at: datetime=factory(lambda: datetime.now(timezone.utc)); last_seen_at: datetime=factory(lambda: datetime.now(timezone.utc))
  @property asset_id() -> str
```

## models/asset_metadata.py
```
JsonValue
class AssetMetadata
  source: str; tags: Mapping[str, str]=factory(lambda: MappingProxyType({})); properties: Mapping[str, JsonValue]=factory(lambda: MappingProxyType({})); collected_at: datetime=factory(lambda: datetime.now(timezone.utc))
```

## models/asset_relationship.py
```
class RelationshipType(str, Enum)
  CONTAINS; ATTACHED_TO; MEMBER_OF; DEPENDS_ON
class AssetRelationship
  tenant_id: str; source_asset_id: str; target_asset_id: str; relationship_type: RelationshipType
```

## models/discovery_error.py
```
class ErrorCode(str, Enum)
  INTERNAL; INVALID_REQUEST; CONFIGURATION; NOT_FOUND; TENANT_ISOLATION; AUTHORIZATION; GRANT; SCOPE; CREDENTIAL; PROVIDER; RATE_LIMITED; TIMEOUT; JOB_STATE
class DiscoveryError
  tenant_id: str; code: ErrorCode; message: str; retryable: bool=False; provider: str | None=None; resource_type: str | None=None; region: str | None=None; details: Mapping[str, str]=factory(lambda: MappingProxyType({})); occurred_at: datetime=factory(lambda: datetime.now(timezone.utc))
class DiscoveryException(Exception)
  code: ClassVar[ErrorCode]=ErrorCode.INTERNAL; default_retryable: ClassVar[bool]=False
  __init__(message: str, *, retryable: bool | None=None, details: Mapping[str, str] | None=None) -> None
class InvalidRequestError(DiscoveryException)
  code = ErrorCode.INVALID_REQUEST
class ConfigurationError(DiscoveryException)
  code = ErrorCode.CONFIGURATION
class NotFoundError(DiscoveryException)
  code = ErrorCode.NOT_FOUND
class TenantIsolationError(DiscoveryException)
  code = ErrorCode.TENANT_ISOLATION
class AuthorizationError(DiscoveryException)
  code = ErrorCode.AUTHORIZATION
class GrantError(DiscoveryException)
  code = ErrorCode.GRANT
class ScopeError(DiscoveryException)
  code = ErrorCode.SCOPE
class CredentialError(DiscoveryException)
  code = ErrorCode.CREDENTIAL
class ProviderError(DiscoveryException)
  code = ErrorCode.PROVIDER
class RateLimitError(ProviderError)
  code = ErrorCode.RATE_LIMITED; default_retryable = True
  __init__(message: str, *, retry_after: float | None=None, details: Mapping[str, str] | None=None) -> None
class DiscoveryTimeoutError(DiscoveryException)
  code = ErrorCode.TIMEOUT; default_retryable = True
class JobStateError(DiscoveryException)
  code = ErrorCode.JOB_STATE
```

## models/discovery_job.py
```
class JobStatus(str, Enum)
  PENDING; RUNNING; SUCCEEDED; PARTIAL; FAILED; CANCELLED
class DiscoveryJob
  tenant_id: str; account_id: str; regions: tuple[str, ...]; resource_types: tuple[str, ...]; requested_by: str; job_id: str=factory(lambda: str(uuid4())); idempotency_key: str | None=None; status: JobStatus=JobStatus.PENDING; created_at: datetime=factory(lambda: datetime.now(timezone.utc)); started_at: datetime | None=None; finished_at: datetime | None=None; asset_count: int=0; error_count: int=0
  transition(status: JobStatus, *, asset_count: int | None=None, error_count: int | None=None) -> DiscoveryJob
```

## models/discovery_result.py
```
class DiscoveryResult
  tenant_id: str; job_id: str; assets: tuple[Asset, ...]=(); relationships: tuple[AssetRelationship, ...]=(); errors: tuple[DiscoveryError, ...]=(); succeeded_tasks: int=0; failed_tasks: int=0
```

## models/provider_account.py
```
class ProviderAccount
  tenant_id: str; account_id: str; provider: CloudProvider; external_id: str; display_name: str; credential_ref: str; regions: tuple[str, ...]=(); enabled: bool=True
```

## schemas/asset_schema.py
```
class StrictSchema(BaseModel)
class AssetResponse(StrictSchema)
  asset_id: str; tenant_id: str; provider: CloudProvider; account_id: str; resource_type: str; native_id: str; name: str; region: str; tags: dict[str, str]; properties: dict[str, object]; first_seen_at: datetime; last_seen_at: datetime
  @classmethod from_model(asset: Asset) -> AssetResponse
class AssetRelationshipResponse(StrictSchema)
  source_asset_id: str; target_asset_id: str; relationship_type: RelationshipType
  @classmethod from_model(rel: AssetRelationship) -> AssetRelationshipResponse
class AssetListResponse(StrictSchema)
  items: tuple[AssetResponse, ...]; next_cursor: str | None=None
```

## schemas/discovery_request.py
```
class DiscoveryRequest(StrictSchema)
  account_id: str=Field(min_length=1, max_length=64); regions: tuple[str, ...]=Field(default=(), max_length=100); resource_types: tuple[str, ...]=Field(default=(), max_length=200); idempotency_key: str | None=Field(default=None, min_length=8, max_length=128)
```

## schemas/discovery_response.py
```
class ErrorResponse(StrictSchema)
  code: ErrorCode; message: str; retryable: bool; provider: str | None; resource_type: str | None; region: str | None; details: dict[str, str]; occurred_at: datetime
  @classmethod from_model(error: DiscoveryError) -> ErrorResponse
class DiscoveryResponse(StrictSchema)
  job_id: str; assets: tuple[AssetResponse, ...]; relationships: tuple[AssetRelationshipResponse, ...]; errors: tuple[ErrorResponse, ...]; succeeded_tasks: int; failed_tasks: int
  @classmethod from_model(result: DiscoveryResult) -> DiscoveryResponse
```

## schemas/job_schema.py
```
class JobResponse(StrictSchema)
  job_id: str; account_id: str; status: JobStatus; regions: tuple[str, ...]; resource_types: tuple[str, ...]; created_at: datetime; started_at: datetime | None; finished_at: datetime | None; asset_count: int; error_count: int
  @classmethod from_model(job: DiscoveryJob) -> JobResponse
```

## schemas/provider_schema.py
```
class ProviderAccountCreate(StrictSchema)
  provider: CloudProvider; external_id: str=Field(min_length=1, max_length=128); display_name: str=Field(min_length=1, max_length=128); credential_ref: str=Field(min_length=1, max_length=512, pattern='^[a-z][a-z0-9+.-]*://[A-Za-z0-9_-]+/[A-Za-z0-9_./-]+$'); regions: tuple[str, ...]=Field(default=(), max_length=100)
  to_model(context: TenantContext) -> ProviderAccount
class ProviderAccountResponse(StrictSchema)
  account_id: str; provider: CloudProvider; external_id: str; display_name: str; regions: tuple[str, ...]; enabled: bool
  @classmethod from_model(account: ProviderAccount) -> ProviderAccountResponse
```

## security/authorization.py
```
class Permission(str, Enum)
  DISCOVERY_RUN; DISCOVERY_READ; DISCOVERY_CANCEL
class AuthorizationService
  require(context: TenantContext, permission: Permission, *, tenant_id: str | None=None) -> None
```

## security/credential_manager.py
```
class Credential
  __init__(tenant_id: str, account_id: str, secrets: Mapping[str, str], expires_at: datetime) -> None
  reveal(key: str) -> str
class CredentialProvider(ABC)
  @abstractmethod async fetch(account: ProviderAccount) -> Credential
class CredentialManager
  __init__(providers: Mapping[CloudProvider, CredentialProvider], *, refresh_margin_seconds: int=300) -> None
  async get_credential(context: TenantContext, account: ProviderAccount, grant: AccessGrant) -> Credential
  invalidate(tenant_id: str, account_id: str) -> None
```

## security/grant_validator.py
```
class AccessGrant
  tenant_id: str; account_id: str; permissions: frozenset[str]; expires_at: datetime; revoked: bool=False
class GrantStore(ABC)
  @abstractmethod async get_grant(tenant_id: str, account_id: str) -> AccessGrant | None
class GrantValidator
  __init__(store: GrantStore) -> None
  async validate(context: TenantContext, account: ProviderAccount, required_permissions: frozenset[str]) -> AccessGrant
```

## security/scope_validator.py
```
class ScanScope
  regions: tuple[str, ...]; resource_types: tuple[str, ...]; required_permissions: frozenset[str]
class ScopeValidator
  __init__(registry: ResourceRegistry) -> None
  validate(context: TenantContext, account: ProviderAccount, regions: Sequence[str]=(), resource_types: Sequence[str]=()) -> ScanScope
```

## security/tenant_context.py
```
class TenantContext
  tenant_id: str; principal_id: str; permissions: frozenset[str]=factory(frozenset)
  require_tenant(tenant_id: str) -> None
@contextmanager tenant_scope(context: TenantContext) -> Iterator[TenantContext]
current_tenant() -> TenantContext
```

## core/asset_normalizer.py
```
class RawRelation
  relationship_type: RelationshipType; target_resource_type: str; target_native_id: str
class RawResource
  native_id: str; name: str; region: str; tags: Mapping[str, str]=factory(dict); properties: Mapping[str, object]=factory(dict); relations: tuple[RawRelation, ...]=()
class AssetNormalizer
  __init__(collector: MetadataCollector) -> None
  normalize(raw: RawResource, *, account: ProviderAccount, resource_type: str) -> tuple[Asset, tuple[AssetRelationship, ...]]
```

## core/asset_registry.py
```
class AssetRegistry(ABC)
  @abstractmethod async upsert_assets(tenant_id: str, assets: Sequence[Asset]) -> None
  @abstractmethod async upsert_relationships(tenant_id: str, relationships: Sequence[AssetRelationship]) -> None
  @abstractmethod async get_asset(tenant_id: str, asset_id: str) -> Asset
  @abstractmethod async list_assets(tenant_id: str, *, limit: int=100, cursor: str | None=None) -> Page[Asset]
  @abstractmethod async list_relationships(tenant_id: str, asset_id: str) -> tuple[AssetRelationship, ...]
class InMemoryAssetRegistry(AssetRegistry)
  __init__() -> None
  async upsert_assets(tenant_id: str, assets: Sequence[Asset]) -> None
  async upsert_relationships(tenant_id: str, relationships: Sequence[AssetRelationship]) -> None
  async get_asset(tenant_id: str, asset_id: str) -> Asset
  async list_assets(tenant_id: str, *, limit: int=100, cursor: str | None=None) -> Page[Asset]
  async list_relationships(tenant_id: str, asset_id: str) -> tuple[AssetRelationship, ...]
```

## core/discovery_engine.py
```
class AccountStore(ABC)
  @abstractmethod async get_account(tenant_id: str, account_id: str) -> ProviderAccount | None
class JobStore(ABC)
  @abstractmethod async create(job: DiscoveryJob) -> DiscoveryJob
  @abstractmethod async get(tenant_id: str, job_id: str) -> DiscoveryJob | None
  @abstractmethod async compare_and_set(expected: JobStatus, job: DiscoveryJob) -> bool
class InMemoryJobStore(JobStore)
  __init__() -> None
  async create(job: DiscoveryJob) -> DiscoveryJob
  async get(tenant_id: str, job_id: str) -> DiscoveryJob | None
  async compare_and_set(expected: JobStatus, job: DiscoveryJob) -> bool
class DiscoveryEngine
  __init__(*, accounts: AccountStore, jobs: JobStore, authorization: AuthorizationService, scopes: ScopeValidator, grants: GrantValidator, credentials: CredentialManager, orchestrator: DiscoveryOrchestrator, errors: ErrorHandler) -> None
  async submit(context: TenantContext, account_id: str, *, regions: Sequence[str]=(), resource_types: Sequence[str]=(), idempotency_key: str | None=None) -> DiscoveryJob
  async run(context: TenantContext, job_id: str) -> DiscoveryResult
  async get_job(context: TenantContext, job_id: str) -> DiscoveryJob
  async cancel(context: TenantContext, job_id: str) -> DiscoveryJob
```

## core/discovery_orchestrator.py
```
class DiscoveryOrchestrator
  __init__(resources: ResourceRegistry, scans: ScanManager, normalizer: AssetNormalizer, assets: AssetRegistry, errors: ErrorHandler) -> None
  plan(job: DiscoveryJob, account: ProviderAccount, credential: Credential) -> tuple[ScanContext, ...]
  async execute(context: TenantContext, job: DiscoveryJob, account: ProviderAccount, credential: Credential) -> DiscoveryResult
```

## core/error_handler.py
```
logger
class ErrorHandler
  normalize(exc: Exception, *, tenant_id: str, provider: str | None=None, resource_type: str | None=None, region: str | None=None) -> DiscoveryError
```

## core/metadata_collector.py
```
REDACTED
class MetadataCollector
  __init__(*, max_depth: int=6, max_string_length: int=4096) -> None
  collect(*, source: str, tags: Mapping[str, str], properties: Mapping[str, object]) -> AssetMetadata
```

## core/pagination.py
```
class Page(Generic[T])
  items: tuple[T, ...]; next_token: str | None=None
async paginate(fetch: Callable[[str | None], Awaitable[Page[T]]], *, max_pages: int=10000) -> AsyncIterator[T]
```

## core/retry_manager.py
```
class RetryPolicy
  max_attempts: int=4; base_delay: float=0.5; max_delay: float=30.0
class RetryManager
  __init__(policy: RetryPolicy=RetryPolicy(), sleep: Callable[[float], Awaitable[None]]=asyncio.sleep) -> None
  async execute(operation: Callable[[], Awaitable[T]]) -> T
  is_retryable(exc: Exception) -> bool
  delay_for(attempt: int, exc: Exception) -> float
```

## core/scan_manager.py
```
class ScanContext
  tenant_id: str; job_id: str; account: ProviderAccount; resource_type: str; region: str; credential: Credential; page_size: int
class Scanner(ABC)
  resource_type: str
  @abstractmethod scan(context: ScanContext) -> AsyncIterator[RawResource]
class ScanOutcome
  context: ScanContext; resources: tuple[RawResource, ...]=(); error: DiscoveryError | None=None
class ScanManager
  __init__(retry: RetryManager, errors: ErrorHandler, *, max_concurrency: int=16) -> None
  register(scanner: Scanner) -> None
  async run(contexts: Sequence[ScanContext]) -> tuple[ScanOutcome, ...]
```
