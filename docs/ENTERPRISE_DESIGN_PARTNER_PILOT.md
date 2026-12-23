# ZentraX Discovery — Enterprise Design-Partner Pilot

## Commercial positioning

ZentraX Discovery is offered initially as a **time-boxed, customer-authorized infrastructure discovery and resilience-assessment pilot**. It is not offered in this phase as a managed security operations service, autonomous cyber-defense product, guaranteed disaster-recovery service, or production remediation platform.

The pilot is intended to establish whether the customer's approved cloud inventory, dependency visibility, infrastructure risk evidence, and backup/DR posture can be assessed accurately enough to support a later production proposal.

## Pilot scope

### Included
- One named customer organization and one isolated tenant.
- One provider at a time (AWS, Azure, or GCP), with exact account, subscription, or project scope recorded in writing.
- Read-only cloud discovery using customer-approved least-privilege identity.
- Inventory and collection coverage report, including unsupported services and provider errors.
- Dependency mapping from explicit provider resource references; unresolved references remain unresolved.
- Evidence-backed infrastructure risk and backup-posture assessment.
- Tenant-scoped CSV/PDF evidence reports.
- ZX-ASI analysis as an advisory review aid over persisted scan evidence.
- A close-out review covering findings, limitations, and recommended next steps.

### Not included
- Exploitation, penetration testing, endpoint detection, malware scanning, or threat hunting.
- Continuous 24/7 monitoring or guaranteed detection of attacks.
- Autonomous containment, remediation, resource changes, deletion, restart, failover, or restore.
- A guarantee that configured backups can be restored or that any RTO/RPO will be achieved.
- Exhaustive discovery of every cloud service or resource type.
- Production SSO/MFA, high-availability, SLA, or regulatory certification unless separately tested and contracted.

## Customer prerequisites

Before any scan:
1. Signed authorization naming the customer approver, tenant, provider, account/subscription/project, exact resource scope, permitted API operations, test window, and data handling requirements.
2. A dedicated test tenant and customer-approved read-only role.
3. Credentials delivered only through the agreed secret manager/workload identity path. Never send credentials by email, chat, ticket, browser form, or source-control commit.
4. A named technical contact and an approved escalation contact.
5. Agreement on report retention, deletion, and any cross-border/data-residency constraints.

If the observed provider identity or scope differs from the authorization, stop the scan and notify the customer.

## Pilot delivery stages

1. **Kickoff and scope confirmation** — record the signed scope, success criteria, data handling, and contacts.
2. **Access validation** — verify tenant/provider binding and confirm the cloud identity and exact scope.
3. **Read-only discovery** — collect only approved control-plane metadata; record errors and coverage gaps.
4. **Assessment** — generate dependency, risk, and backup-posture evidence.
5. **Review** — validate representative findings with the customer; distinguish observed facts from hypotheses.
6. **Close-out** — deliver reports, limitations, unresolved questions, and a production-readiness gap list.

Any restore or failover exercise is a separate, explicitly approved work package performed only in an isolated recovery environment. It is not implied by this pilot.

## Acceptance criteria

A pilot is accepted only when the customer and ZentraX record evidence for:
- Correct tenant, provider identity, and authorized scope.
- No cloud write operations performed by the discovery workflow.
- Persisted inventory, dependencies, findings, collection errors, and coverage limitations.
- Reports that match persisted tenant-owned evidence.
- Revoked/expired authorization grants preventing new scans.
- Cross-tenant access attempts denied in the test environment.
- Findings reviewed with the customer and false positives/unknowns recorded.
- Data-retention and deletion actions completed as agreed.

A green CI run or successful preflight is not customer acceptance. Real provider, identity-provider, alert-delivery, concurrency, recovery, and independent-security checks must be recorded in the staging acceptance runbook before production promotion.

## Pilot success measures

Agree these before kickoff; do not invent thresholds after seeing results:
- Percentage of in-scope resource types successfully collected.
- Number and type of unsupported resources and collection errors.
- Percentage of sampled dependencies confirmed by the customer.
- Percentage of sampled risk/backup findings accepted, rejected, or requiring clarification.
- Report delivery time and evidence traceability.
- Tenant isolation and authorization test outcomes.

## Commercial terms to complete before sending an offer

The sales owner must fill in:
- Pilot fee and payment schedule.
- Pilot duration and included operator hours.
- Exact cloud scope and any provider/API usage charges.
- Data-processing terms, data location, retention/deletion period, and subprocessors.
- Support hours, response expectations, exclusions, and escalation contacts.
- Customer responsibilities and change-control process.
- Exit criteria and any separately priced production phase.

Do not quote an SLA, compliance certification, guaranteed recovery outcome, or production availability commitment until it is independently validated and contractually approved.

## Release gate

The pilot may be offered only as the limited, read-only, customer-authorized assessment described above, and only after the deployment owner records successful staging evidence for the applicable security, tenant-isolation, worker, backup, and operational checks. If a required gate is blocked, mark it **blocked** and disclose it; do not represent it as passed.
