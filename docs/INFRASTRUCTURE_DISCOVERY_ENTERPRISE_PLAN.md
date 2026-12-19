# Infrastructure Discovery — Enterprise Completion Plan

Status: **Step 1 (code and architecture audit) complete; implementation not yet complete.**

Target branch: `work/combined-integration-test`  
Pull request: #23 (draft; must remain unmerged)

## Six-step delivery sequence

1. **Baseline audit** — map provider collectors, API/service boundaries, scope authorization, evidence schema, persistence, tests and known coverage gaps.
2. **Provider integration** — complete customer-authorized, read-only AWS/Azure/GCP collection; server-side identity resolution; exact scope enforcement; pagination, throttling, retries and partial-failure semantics.
3. **Enterprise asset inventory** — canonical resource identity, provider/account/project/subscription context, typed metadata, timestamps, source evidence, deduplication, lifecycle state and inventory history.
4. **Topology and change intelligence** — reliable resource relationships, unresolved references, graph traversal, change detection and blast-radius context. Keep the dependency mapper as a consumer of normalized inventory rather than duplicating it.
5. **Security and tenant hardening** — revalidate authorization immediately before provider calls; tenant-isolated persistence; least-privilege permissions; secrets references; auditability; safe limits; observability; cancellation and failure recovery.
6. **Verification and release gate** — unit/contract tests, pagination and partial-failure tests, tenant-isolation tests, disposable customer-owned cloud-account integration tests, performance/load tests, security review and documented coverage. No merge or deployment without explicit owner approval.

## Step 1 audit findings

### Existing implementation

- `connectors/aws/collector.py`: read-only AWS inventory for EC2 instances, VPCs, subnets, security groups, EBS volumes, RDS, S3 bucket metadata and AWS Backup plans/vaults/recovery-point metadata. It verifies the active AWS identity's account ID and uses paginators for the listed APIs.
- `connectors/azure/collector.py`: read-only Azure Resource Graph inventory, explicit subscription UUID scope, continuation-token handling and basic resource classification.
- `connectors/gcp/collector.py`: read-only Cloud Asset Inventory resource search, explicit project scope and per-project error reporting.
- `backend/app/cloud_scan_service.py` and `backend/app/aws_scan_service.py`: provider dispatch and AWS service adapter.
- `backend/app/mvp_orchestrator.py`: checks the tenant-scoped authorization registry before provider dispatch, normalizes assets and composes dependency, backup and risk analyses.
- `backend/app/main.py`: currently documents/demo-wires scan behavior; the unified orchestration is not yet a fully validated live customer scan product.
- Existing tests cover collector basics, wrong AWS account rejection, scope checks, provider error reporting and mocked orchestration. These are not live-cloud integration tests.

### Material gaps to close

1. **No live-provider evidence:** AWS, Azure and GCP customer-owned test accounts have not been validated. Do not describe any connector as live-tested.
2. **API and persistence integration:** the existing unified orchestration and the scan API/persistence lifecycle need end-to-end review so a real authorized provider result, not synthetic demo inventory, is what is persisted and returned.
3. **Coverage depth:** connectors cover only selected resource families. Build a versioned provider coverage matrix, identify unsupported resource types and permissions, and never interpret missing results as proof of absence.
4. **Scope and authorization:** verify that each provider request is constrained to the exact authorized account, subscription, project and region scope, and re-check expiry/revocation immediately before provider calls.
5. **Reliability:** add bounded retries/backoff for transient throttling, pagination completeness checks, per-service/per-scope error details, cancellation, idempotency and durable scan state.
6. **Canonical inventory:** define stable canonical asset keys and provenance fields across providers; preserve provider-native IDs and avoid fabricated identifiers.
7. **Security and tenancy:** prove tenant isolation for inventory, scan history, exports and background jobs using the real least-privilege PostgreSQL role.
8. **Operational evidence:** add structured logs, metrics, tracing, coverage/permission diagnostics and a documented operational runbook.

## Acceptance rule

A step is complete only when its code, tests and evidence are recorded. Mock tests prove behavior against mocks only. A provider is marked live-validated only after a successful, sanitized integration report from a dedicated customer-owned test account with explicitly approved read-only permissions.

**Safety boundary:** no active probing, exploitation, resource mutation, remediation, destructive action, production-account scan, customer credential handling in chat/source control, merge or deployment is authorized by this plan.

## Step 2 implementation log — in progress

The first provider-integration hardening slice has been committed on the development branch:

- AWS scope validation now checks region-name syntax and rejects duplicate regions before any provider client is used.
- Azure Resource Graph results are checked against the exact normalized authorized subscription set; rows with missing or out-of-scope subscription IDs are excluded and reported.
- Azure continuation-token repetition is detected and terminates pagination with an explicit collection error rather than risking an infinite loop.
- GCP project IDs now follow the documented 6–30 character project-ID shape, including start/end character constraints.
- Focused regression tests were added for the new scope and pagination boundaries.

**Not yet verified:** these changes have not yet been demonstrated by a completed CI run on the new head, and no live AWS/Azure/GCP account has been used. The new checks are code changes with regression tests authored; they are not a claim of test pass or live-provider validation.

**Remaining Step 2 work:** provider SDK retry/timeout policy review; explicit pagination completeness and per-scope diagnostics; provider identity/scope evidence in every inventory record; revalidation of authorization at the worker execution boundary; and end-to-end API-to-PostgreSQL persistence/readback tests.
