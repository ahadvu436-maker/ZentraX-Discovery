# ZentraX Discovery — Architecture Baseline

## Product goal
A modular, authorization-first infrastructure discovery and risk-assessment platform for small businesses, mid-market companies, enterprises, regulated sectors and public-sector environments.

## Architecture principles
1. Read-only collection by default; no exploitation, remediation, deletion, restart or recovery actions.
2. Explicit written customer authorization and resource/account/region scope for every scan.
3. Modular monolith first; split services only when scale or isolation requirements justify it.
4. Connector contract is provider-neutral; normalized assets and evidence are provider-independent.
5. Tenant context is mandatory at every API, job, database and evidence boundary.
6. Findings distinguish confirmed evidence, inferred relationships and unknown/unobserved data.
7. Customer credentials are never stored in source control or accepted in chat.
8. Deployment options can evolve from shared SaaS to dedicated customer environments.

## Logical layers
- Experience: customer dashboard, administrator console, versioned API.
- Identity and policy: OIDC/OAuth2, MFA, RBAC, tenant context, scan authorization and scope validation.
- Application core: scan orchestration, inventory, dependency graph, backup/DR analysis, risk rules, evidence and reports.
- Connector layer: AWS, Azure, GCP, Linux, Windows, VMware, databases and network inventory.
- Processing: queue, workers, scheduler, retries, cancellation and rate limits.
- Data: PostgreSQL metadata, encrypted evidence/object storage, secrets manager and append-oriented audit events.
- Operations: OpenTelemetry, metrics, structured logs, alerting, backups and deployment automation.

## First implementation sequence
1. Harden the existing demo API and establish tenant-aware PostgreSQL data model.
2. Implement and test a strictly read-only AWS connector with explicit account and region scope.
3. Normalize AWS assets and persist evidence provenance.
4. Build dependency mapping and backup configuration discovery.
5. Add deterministic, evidence-linked risk rules.
6. Deliver dashboard, exports and operational controls.
7. Validate in isolated test accounts before customer pilots.

## First connector coverage
Initial AWS read-only scope: EC2 instances, EBS volumes, VPC/subnets/security groups, RDS instances, S3 bucket metadata and AWS Backup metadata. Coverage is intentionally limited; absence from results must never be represented as proof that a resource does not exist.

## Universal customer support
Industry profiles are policy/configuration packs, not separate codebases. Initial profiles: general business, finance, healthcare, government and enterprise. A profile may add checks and reporting language but cannot weaken authorization, tenant isolation or data-handling controls.

## Production gates
No production claim until automated tests, dependency scanning, tenant isolation tests, authorization tests, connector mutation-safety review, backup/restore validation, deployment hardening and independent security review pass.
