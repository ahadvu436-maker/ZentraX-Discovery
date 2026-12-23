# ZentraX Discovery — USA + Bangladesh Dual-Market Launch Execution Plan

**Status:** Working launch plan; not a declaration of production readiness.  
**Corporate target:** USA parent with a wholly owned Bangladesh operating subsidiary, subject to legal, tax, banking, and investment review.  
**Market target:** Bangladesh and the United States.  
**Initial offer:** Time-boxed, customer-authorized, read-only cloud infrastructure discovery and resilience assessment.

## 1. Launch principles

1. Sell verified outcomes, not roadmap promises.
2. Start with one paid design-partner pilot per market; do not scale sales volume before delivery is repeatable.
3. Keep each customer in a separate tenant and keep customer data, credentials, reports, and audit records tenant-scoped.
4. Start with one cloud provider and a narrow written scope per pilot. A provider is marketable as live-supported only after its real staging acceptance gate passes.
5. CI success is code-level evidence only, not proof of live cloud integration, customer acceptance, certification, or production readiness.
6. No exploitation, customer-resource changes, autonomous containment, failover, or restore in the initial pilot.
7. Never collect cloud secrets in chat, email, tickets, browser forms, source control, or customer-facing API payloads.

## 2. Corporate workstream

### USA parent — decisions and evidence required

- Select state and entity type with a US corporate attorney and CPA. A Delaware C-corporation may fit a venture-backed plan, but is not an automatic or universal best choice.
- Complete formation documents, founder equity/vesting, board approvals, stock records, EIN, registered agent, banking, and required federal/state filings.
- Approve ownership and funding of the Bangladesh subsidiary.
- Execute founder-to-parent IP assignment for code, product documentation, trademarks, domains, and other company-owned work.
- Establish parent/subsidiary agreements for software/IP licensing, engineering services, cost sharing, support, and intercompany charges.
- Maintain US books, tax filings, annual state obligations, and foreign-affiliate reporting where applicable.

### Bangladesh subsidiary — decisions and evidence required

- Confirm foreign ownership, incorporation, capital remittance, and any BIDA/Bangladesh Bank process with Bangladesh corporate counsel and the receiving bank.
- Complete RJSC name clearance and incorporation; then determine applicable trade licence, E-TIN, VAT/BIN, employer/payroll, and sector-specific registrations.
- Keep local statutory books, payroll, tax returns, bank records, and board/shareholder records.
- Document the subsidiary's real operating functions: engineering, QA, DevOps, local sales, onboarding, and support.
- Document intercompany service fees, IP arrangements, and transfer pricing with written agreements and contemporaneous records.
- Do not move customer data across borders merely because the parent and subsidiary are related. Contract, customer requirements, applicable law, and a documented data-flow assessment govern location and access.

### Corporate launch gate

Do not represent either entity as incorporated, registered, tax-cleared, or bank-ready until the relevant authority/bank has issued evidence. Do not accept customer payments through an unapproved personal account.

## 3. Product offer and scope

### Initial paid pilot includes

- One named customer and one isolated tenant.
- One cloud provider per pilot: AWS, Azure, or GCP only where that provider's live validation gate is recorded as passed.
- Written account/subscription/project and resource scope.
- Customer-approved least-privilege, read-only identity.
- Asset inventory and explicit coverage/unsupported-resource report.
- Dependency mapping based on collected provider references; unresolved links remain unresolved.
- Evidence-backed infrastructure risk and backup-posture analysis.
- Tenant-scoped CSV/PDF reports.
- ZX-ASI advisory analysis over persisted scan evidence.
- Kickoff, findings review, and close-out report.

### Explicit exclusions

- Exploitation, penetration testing, endpoint detection, malware scanning, or threat hunting.
- Continuous 24/7 SOC/MDR or guaranteed attack detection.
- Autonomous containment, remediation, deletion, restart, failover, or restore.
- Guaranteed RTO/RPO or proof of recoverability from backup configuration alone.
- Exhaustive inventory of all services/resources.
- Regulatory certification, compliance attestation, SLA, or high-availability promise unless separately validated and contracted.

## 4. Market entry

### Bangladesh

Initial customer profiles: cloud-using software/SaaS companies; e-commerce and digital businesses; ISPs and telecom technology teams; managed service providers; hospital groups with documented cloud infrastructure.

Buying roles: CTO, CIO, CISO, Head of Infrastructure, Head of Cloud, IT Operations Director.

Entry motion:
1. Founder-led discovery meeting.
2. Qualify cloud provider, business criticality, asset scope, current backup process, procurement process, and data-location requirements.
3. Offer a fixed-scope paid assessment, not a broad platform transformation.
4. Complete legal authorization and technical preflight before credentials are provisioned.
5. Deliver an evidence-backed report and customer review.
6. Request reference/case-study permission separately and in writing.

### United States

Initial customer profiles: mid-market SaaS and cloud-native companies; technology companies with multi-account cloud environments; MSPs and cloud consultancies; organizations preparing for cloud migration or resilience review.

Buying roles: CTO, CISO, VP Engineering, Head of Cloud/Infrastructure, IT Director.

Entry motion:
1. Founder-led design-partner outreach and targeted MSP/channel introductions.
2. Qualify budget owner, cloud estate, security procurement, data residency, vendor onboarding, and insurance requirements.
3. Offer a narrowly scoped paid pilot with clear deliverables and exclusions.
4. Complete vendor security review and customer authorization before access.
5. Deliver results and use validated customer feedback to shape subscription packaging.

### Two-market operating rule

Use the same product security baseline and evidence format in both markets. Use separate customer contracts, tenant data, sales terms, privacy notices, support contacts, and tax treatment. Do not assume a Bangladesh contract or data-processing arrangement automatically satisfies a US customer's requirements, or vice versa.

## 5. Sales and pricing controls

Before any offer, complete:
- Pilot fee, currency, tax treatment, payment milestones, and cancellation terms.
- Pilot duration and included operator hours.
- Exact provider/account/resource scope and exclusions.
- Cloud/API charges and customer-side costs.
- Data location, subprocessors, retention, deletion, and cross-border access.
- Support hours, response expectations, escalation path, and named contacts.
- Acceptance criteria and customer responsibilities.
- Production subscription path, renewal, and separately priced services.

Price by scope and delivery effort: cloud accounts/projects, resource volume, complexity, evidence/report depth, operator hours, and support. Do not publish a universal price until delivery cost and customer willingness-to-pay are validated in both markets.

## 6. Technical release gates

Record each gate in the staging acceptance runbook with commit, environment, scope, evidence location, result, operator, and reviewer.

| Gate | Current repository evidence | Required before a live paid pilot |
|---|---|---|
| CI / automated checks | Main branch checks are green for the inspected commit | Keep required checks green for release commit |
| AWS live discovery | Code and automated tests exist; no live customer-account evidence was inspected | Dedicated staging account, identity/scope match, inventory comparison, partial-error and report validation |
| Azure live discovery | Code path exists; no live-account evidence was inspected | Separate Azure staging acceptance |
| GCP live discovery | Code path exists; no live-account evidence was inspected | Separate GCP staging acceptance |
| Tenant isolation | PostgreSQL/RLS test coverage exists | Two-tenant tests under API and worker concurrency in deployed staging |
| OIDC / MFA | OIDC implementation and automated tests exist | Real IdP round-trip, MFA policy, revocation and lifecycle acceptance |
| Worker resilience | Durable queue and recovery implementation/tests exist | Controlled worker termination, lease recovery, cancellation and duplicate-prevention evidence |
| Monitoring | Prometheus/Alertmanager configuration and CI checks exist | Actual scrape, firing/resolved notification delivery and on-call runbook |
| Backup/restore | Automated backup/restore and encrypted DR checks exist | Isolated deployment restore, key recovery, measured RPO/RTO |
| Independent security | Static analysis and dependency checks exist | Independent security review and remediation of critical/high findings |
| Frontend/API deployment | Amplify URL is known; deployment settings and live API origin were not verified | Verify Amplify build settings, VITE_API_BASE_URL, API TLS/CORS/cookies, health, SSO, and real scan workflow |
| Product completeness | UI explicitly marks Exposure intelligence and Historical exposure as not connected | Keep disabled or clearly marked; do not sell as live capabilities until implemented and validated |

### Frontend deployment verification

The frontend reads VITE_API_BASE_URL at build time and defaults to an empty string. Before Amplify promotion, verify whether the API is intentionally same-origin. If the API is hosted separately, configure the correct HTTPS API origin in the Amplify build environment, then verify CORS, credentialed cookies, allowed origins, health checks, and OIDC redirect URIs. Do not add secrets to frontend build variables; anything exposed to Vite is browser-visible.

The inspected repository did not contain an amplify.yml at its root. Verify the actual Amplify console build specification and artifact base directory instead of assuming the build configuration.

## 7. 90-day execution sequence

### Days 1–15 — foundation
- Select US entity/state and Bangladesh subsidiary path with counsel/CPA.
- Prepare ownership, IP assignment, board approvals, and intercompany agreement drafts.
- Audit current main branch, open pull requests, Amplify build configuration, API origin, and live deployment health.
- Establish a dedicated non-production staging tenant/account and secrets-manager path.
- Keep live customer scanning disabled until authorization and staging gates are met.

### Days 16–30 — pilot readiness
- Execute AWS staging acceptance first.
- Verify PostgreSQL persistence, cross-tenant denial, OIDC, worker recovery, monitoring delivery, and isolated restore.
- Confirm report contents against persisted evidence.
- Prepare market-specific pilot SOW, NDA, data-processing terms, privacy notice, security overview, and sample report.
- Confirm support owner, incident escalation, retention/deletion process, and operator capacity.

### Days 31–45 — controlled outreach
- Build a qualified list of 20 Bangladesh prospects and 30 US prospects as working targets, not a forecast.
- Conduct discovery calls and qualify cloud scope, urgency, budget, procurement, and data constraints.
- Issue only a small number of tailored pilot proposals until delivery capacity is known.
- Keep Azure/GCP offers conditional on their own live validation.

### Days 46–60 — first pilots
- Target one Bangladesh and one US paid design-partner pilot, subject to customer fit and readiness.
- Use signed authorization, dedicated tenant, approved provider scope, and read-only identity.
- Record test evidence and customer feedback.
- Stop immediately on tenant/provider/scope mismatch or unexpected write permissions.

### Days 61–90 — commercial validation
- Complete pilot close-outs and acceptance records.
- Measure collection coverage, error rate, dependency confirmation, finding acceptance, report delivery time, and operator effort.
- Request case-study permission separately.
- Set subscription pricing from measured delivery cost and validated willingness-to-pay.
- Decide whether to scale, narrow scope, or delay a market based on evidence.

## 8. Operating dashboard

Track weekly:
- Corporate: entity formation, tax/bank onboarding, contracts, IP assignment.
- Product: open P0 defects, live provider gates, tenant-isolation results, worker and recovery evidence.
- Security: critical/high findings, secret rotation, audit retention, incident drills.
- Sales: qualified prospects, discovery meetings, proposals, paid pilots, conversion.
- Delivery: pilot cycle time, operator hours, collection coverage, accepted findings, customer satisfaction.
- Finance: runway, cloud spend, gross margin per pilot, receivables, and intercompany charges.

## 9. Go / no-go decision

A market may start limited paid pilots only when:
- The contracting entity is legally able to contract and invoice in that market.
- Customer authorization, privacy/data-processing terms, and data-location requirements are agreed.
- The provider being sold has passed the applicable live staging gate.
- Tenant isolation, access control, audit, report accuracy, worker operations, and incident escalation are evidenced.
- Known limitations are disclosed in writing.
- A named delivery owner and stop procedure exist.

A broader production launch additionally requires independent security review, operational recovery evidence, support capacity, tested customer lifecycle, and explicit release approval. If any applicable gate is blocked, disclose it and do not market it as passed.
