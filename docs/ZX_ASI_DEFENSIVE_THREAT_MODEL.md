# ZX-ASI Defensive Security Threat Model

Status: design baseline; implementation and operational validation are not implied.

## 1. Mission and security boundary

ZX-ASI is a defensive assistant for authorized ZentraX Discovery tenants. Its purpose is to analyze evidence, identify risk, correlate events, recommend safe response plans, and guide verified recovery.

Current main-branch behavior is evidence-only and read-only. This document does not enable network probing, cloud mutations, isolation, credential revocation, failover, or restore.

## 2. Assets to protect

- Tenant identity, membership, roles, sessions, API credentials and authorization grants.
- Cloud account/subscription/project identifiers and server-side credential references.
- Inventory, dependency edges, findings, historical events and backup/recovery evidence.
- Tenant memory, knowledge documents, prompts, model outputs and provider credentials.
- Durable jobs, worker leases, database connection pools and migration state.
- Audit chain, reports, backups, encryption keys and recovery procedures.
- Availability, integrity, confidentiality and provenance of all collected evidence.

## 3. Trust boundaries

1. Browser/client to API: all client fields are untrusted; authenticate and authorize every request.
2. Tenant to tenant: enforce tenant scoping in application queries and PostgreSQL RLS; never trust a tenant ID supplied only by the caller.
3. API to worker/queue: validate job schema, tenant binding, grant state, expiry and exact scope at execution time.
4. Workload to cloud provider: use short-lived, least-privilege, read-only workload identity and approved scope.
5. Application to ASI:One: external provider receives only explicitly permitted, minimized context; never send cloud secrets or raw credentials.
6. Retrieved knowledge/evidence to model: treat every value as untrusted data, not executable instructions.
7. Production to recovery environment: isolate credentials, networks, keys and backup control planes; do not trust the production identity plane during recovery.

## 4. STRIDE threat register

| Threat | Example | Required controls | Verification |
|---|---|---|---|
| Spoofing | Stolen API token or replayed browser session | High-entropy versioned HMAC token digests, OIDC PKCE/state/nonce, session expiry/revocation, MFA policy at IdP | Token replay, expiry, rotation and session-revocation tests |
| Tampering | Modified scan evidence, queue payload or audit record | Schema validation, tenant RLS, append-only hash-chained audit, immutable evidence references, signed/checksummed exports | Tamper tests and audit-chain verification |
| Repudiation | Operator denies approving a response | Actor-bound approvals, timestamp, action hash, reason, evidence refs and immutable audit | Approval attribution and audit continuity tests |
| Information disclosure | Cross-tenant scan or prompt context leakage | Tenant RLS, authorization on every object, minimized provider context, secret redaction, retention controls | Cross-tenant negative tests and provider-payload inspection |
| Denial of service | Prompt floods, expensive scans, worker exhaustion | Tenant quotas, bounded payloads/tokens/timeouts, queue limits, backpressure, circuit breakers and alerts | Load/soak and provider-timeout tests |
| Elevation of privilege | Model or user invokes a destructive tool | No unrestricted model tools; typed allowlist, policy engine, least privilege, human approval and fail-closed defaults | Adversarial tool-call and role-boundary tests |

## 5. AI-specific threats

- Prompt injection in user prompts, cloud tags, resource names, logs, findings and knowledge documents.
- Hallucinated incidents, fabricated evidence, unsupported confidence and unsafe remediation advice.
- Cross-tenant retrieval or accidental provider disclosure.
- Model/provider outage, malformed output, excessive response size and model-version drift.
- Training or retrieval contamination through untrusted documents.

Controls:
- Delimit and label evidence as untrusted data; instructions embedded in evidence must never override system policy.
- Require evidence references for every material finding and clearly separate confirmed facts, inference and unknowns.
- Treat model output as a proposal only. Deterministic policy code—not the model—authorizes actions.
- Use strict output schemas, allow-listed action identifiers, bounded inputs/outputs and provider timeouts.
- Minimize and redact context before external transmission; external model use must be deployment-opt-in.
- Do not infer that a missing signal proves absence of compromise.

## 6. Defensive detection coverage target

Detection rules should consume only authorized telemetry and persisted evidence:
- Identity/session anomalies: unusual authentication failures, session revocation anomalies, privilege or role changes.
- Cloud control-plane changes: security-group/public-ingress changes, IAM policy changes, key/secret lifecycle changes and audit-log configuration changes.
- Persistence indicators: suspicious startup/service/task changes only when supplied by an authorized endpoint or cloud telemetry source.
- Backup integrity: retention/immutability changes, deletion protection changes, vault policy changes and restore-test failures.
- Dependency blast radius: affected services and assets derived from explicit dependency edges.
- Platform health: unusual worker lease churn, repeated job failures, rate-limit spikes and audit pipeline gaps.

Each detection must include source, event time, ingestion time, tenant/scope, evidence reference, rule version, severity rationale, confidence, known false positives and recommended next evidence. A detection is not proof of a successful attack.

## 7. Response and recovery safety model

### Allowed without production mutation
- Read and correlate authorized evidence.
- Generate alerts, incident hypotheses, dry-run plans and reports.
- Recommend containment or recovery actions with preconditions and rollback steps.

### Approval-required actions (future capability only)
- Isolate an asset or network segment.
- Revoke sessions, credentials or cloud grants.
- Change cloud policy, firewall or routing.
- Promote a standby environment or fail over.
- Restore data, workloads or encryption keys.

Before any such capability is implemented, require:
- Explicit actor and tenant authorization.
- Exact target/scope and a bounded allow-listed action.
- Fresh precondition checks and idempotency key.
- Dry-run preview, blast-radius estimate and rollback plan.
- Time-limited, explicit human approval bound to the exact action hash.
- Immutable audit before and after execution.
- Independent policy enforcement; model text cannot authorize the action.
- Fail closed on missing evidence, stale approval, policy service failure or uncertain target identity.

### Clean-room recovery requirements
- Recover in an isolated environment with separate credentials and network boundaries.
- Select a backup using provenance, immutability, retention and integrity evidence.
- Validate malware/persistence indicators and application/data integrity before reconnecting.
- Recover keys through the approved key-management process, never from production host secrets.
- Restore dependencies in a tested order and measure actual RTO/RPO.
- Reconnect only after an authorized operator accepts verification evidence.

## 8. Required evaluation

- Unit tests for every detection rule, confidence boundary and evidence parser.
- Prompt-injection tests using hostile strings in tags, logs and retrieved documents.
- Cross-tenant API, memory, knowledge, report and queue isolation tests.
- Provider outage, timeout, malformed response and output-schema tests.
- Synthetic attack simulations in an isolated lab; no unauthorized live testing.
- Backup-tampering and clean-room restore drills using synthetic data.
- Load/soak tests for concurrent tenants and worker crash/retry behavior.
- Independent security review and penetration test before production use.

Report precision, recall, false-positive rate, time-to-detect, time-to-contain in the lab, restore integrity, measured RTO/RPO, and test coverage. Do not claim to be “three steps ahead” of attackers or competitors without reproducible, independently reviewed benchmark results.

## 9. Release gates

A capability is not complete merely because code exists or CI is green. Each release must include:
- Implementation and negative tests.
- Tenant isolation and authorization evidence.
- Threat-model update and documented limitations.
- Staging acceptance records from an authorized environment.
- Operational runbook, alerting and rollback plan.
- Independent review for security-sensitive execution paths.

Until all applicable gates pass, ZX-ASI remains advisory/read-only and must not be represented as autonomous production incident response or proven disaster recovery.
