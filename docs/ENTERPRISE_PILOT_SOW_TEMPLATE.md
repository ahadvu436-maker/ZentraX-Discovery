# ZentraX Discovery — Enterprise Pilot Statement of Work (Template)

> Draft template for review by qualified counsel. This is not legal advice and must not be signed until adapted to the contracting entity, customer, jurisdiction, privacy requirements, and negotiated commercial terms.

## 1. Parties

**Provider legal entity:** [USA Parent legal name or Bangladesh subsidiary legal name]  
**Provider address / registration:** [Complete after incorporation]  
**Customer legal entity:** [Customer legal name]  
**Effective date:** [Date]  
**Master agreement:** [MSA title/date, if any]

The signing provider must be legally authorized to contract, invoice, employ delivery personnel, and process relevant customer data for this engagement. Do not use an unincorporated trade name as the contracting party.

## 2. Purpose

Provider will perform a time-boxed, customer-authorized, read-only cloud infrastructure discovery and resilience assessment for the Customer's explicitly approved environment. The purpose is to provide evidence about in-scope assets, observed dependencies, infrastructure risks, and backup configuration posture.

This is an assessment pilot, not a managed security service, penetration test, autonomous defense service, disaster recovery guarantee, or remediation engagement.

## 3. Scope schedule — complete before signature

- Customer tenant identifier: [Non-secret tenant reference]
- Cloud provider: [AWS / Azure / GCP — select one]
- Account / subscription / project: [Exact identifiers]
- Regions / resource groups / projects: [Exact scope]
- Resource types: [Explicit allow-list]
- Excluded accounts, regions, services, and resources: [List]
- Authorized scan window and timezone: [Window]
- Customer approver and contact: [Name / role / business contact]
- Technical escalation contact: [Name / role / contact]
- Provider-side authorization reference: [Customer ticket / approval ID]
- Permitted API operations: [Attach reviewed read-only permissions]
- Provider identity verification method: [Documented method]
- Approved credential delivery: [Secret manager / workload identity; never put secret values in this SOW]

Any change to provider, account, scope, identity, permissions, or test window requires written change approval before execution.

## 4. Deliverables

1. Asset inventory for successfully collected in-scope resource types.
2. Collection coverage, unsupported resource types, and provider errors.
3. Dependency mapping derived from explicit collected references; unresolved links will be marked unresolved.
4. Evidence-backed infrastructure risk assessment with method and limitations.
5. Backup configuration posture and identified gaps. Configuration evidence is not proof of successful restore.
6. Tenant-scoped CSV/PDF report.
7. Findings review meeting and close-out summary.

## 5. Exclusions

Unless a separate signed SOW expressly adds them, the engagement excludes:
- Exploitation, penetration testing, vulnerability exploitation, malware scanning, endpoint detection, or threat hunting.
- Continuous monitoring, 24/7 SOC/MDR, guaranteed attack detection, or guaranteed incident response.
- Cloud resource modification, remediation, deletion, restart, isolation, failover, or restore.
- Guaranteed RTO/RPO, guaranteed recovery, or proof of backup recoverability.
- Exhaustive inventory of every provider service or resource type.
- Compliance certification, audit attestation, SLA, or security warranty.

## 6. Customer responsibilities

Customer will:
- Confirm ownership/control of the approved environment and authority to grant access.
- Provide signed authorization and a dedicated least-privilege read-only identity.
- Deliver credentials only through the agreed secret manager/workload identity path.
- Identify sensitive resources and prohibited data collection.
- Provide accurate scope, contacts, and test windows.
- Review findings and report suspected false positives or missing context.
- Obtain third-party approvals required for the environment.

Provider will stop and notify Customer if observed identity, tenant, provider, or scope differs from signed authorization, or if a required safety control is unavailable.

## 7. Data handling

Complete before signature:
- Data categories collected: [Cloud configuration metadata / resource identifiers / tags / logs if any]
- Data location(s): [Region and hosting location]
- Personnel access locations: [Countries]
- Subprocessors: [List]
- Retention period: [Period]
- Deletion deadline and method: [Method / period]
- Customer export method: [Secure delivery]
- Cross-border access/transfer basis: [Counsel-approved terms]
- Incident notification contact and timing: [Contracted requirement]

Do not collect cloud secret values, private keys, passwords, or unrelated customer content. Access to customer data is limited to authorized personnel and the contracted purpose. Any cross-border data access must be disclosed and approved under the governing agreement and applicable law.

## 8. Security and authorization controls

- Tenant-isolated storage and access control.
- Customer-approved read-only cloud identity.
- Server-side secret-manager/workload identity; no browser or ticket-based secret collection.
- Audit logging for access and administrative operations.
- Written authorization and scope verification before each scan.
- No cloud write operations in this pilot.
- Stop-work process for unexpected scope, permission, or security anomalies.

Customer authorization is limited to the exact environment and operations recorded in the signed scope schedule.

## 9. Timeline and fees

- Start date: [Date]
- End date: [Date]
- Included operator hours: [Hours]
- Pilot fee: [Currency and amount]
- Payment schedule: [Milestones]
- Taxes: [Applicable treatment]
- Customer-side cloud/API charges: [Who pays]
- Out-of-scope work/change order rate: [Rate]
- Cancellation terms: [Terms]

Do not invent a fee, currency, tax rate, response time, or delivery date; complete these fields after commercial and legal review.

## 10. Acceptance

Within [number] business days of delivery, Customer will review:
- Whether the report covers the agreed scope and records collection limitations.
- Whether sample findings are traceable to evidence.
- Whether exports match the tenant's persisted evidence.
- Whether exclusions and unresolved references are clearly stated.
- Whether the close-out meeting has occurred.

Acceptance is not a certification that the customer's environment is secure, that every asset was discovered, or that configured backups can be restored. Any acceptance dispute and correction process must be defined in the MSA.

## 11. Support and escalation

- Provider delivery owner: [Name / role / contact]
- Customer technical owner: [Name / role / contact]
- Security escalation: [Contact]
- Support window/timezone: [Hours]
- Incident notification obligations: [Contract terms]
- Stop-work authority: [Named roles]

Do not promise a 24/7 response or SLA unless separately staffed, tested, and contractually approved.

## 12. Signatures

**Provider authorized signatory**  
Name / title: [ ]  
Signature: [ ]  
Date: [ ]

**Customer authorized signatory**  
Name / title: [ ]  
Signature: [ ]  
Date: [ ]

## Appendix A — Pilot evidence record

For each scan or acceptance test, record: UTC timestamp; environment; software commit; customer tenant reference; provider and approved scope; operator and approver; scan/job reference; expected result; observed result; evidence location and checksum; pass/fail/blocked; defect reference; reviewer. Never record secret values, access tokens, private keys, or unnecessary personal data.
