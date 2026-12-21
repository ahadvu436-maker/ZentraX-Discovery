# ZentraX Discovery Frontend Console

## Status

The React + TypeScript + Vite console is an early-access tenant workspace. It connects to the current FastAPI cloud-discovery API; it is no longer limited to the synthetic demo routes. It is not yet a production enterprise portal.

## Current workflow

The connection panel supports:

- A tenant API key, held in component memory only; or
- Enterprise OIDC sign-in through `/auth/oidc/login`, when the API and TLS reverse proxy are configured for the same browser origin.

After authentication, the console can:

- List the current tenant's persisted cloud scans.
- Queue an AWS, Azure or GCP scan using a previously provisioned grant.
- Retrieve the selected scan's persisted asset and finding evidence.
- Request dependency, risk and backup analysis from the tenant-scoped API.
- Export backend-generated CSV and PDF reports.

The scan form accepts only a grant ID and approved account/subscription/project scope. Provider credentials are resolved by the backend worker and are never entered into the browser.

## API integration

The console uses these endpoints:

- `GET /health` and `GET /auth/oidc/session`
- `GET /api/v1/cloud-discovery/scans`
- `POST /api/v1/cloud-discovery`
- `GET /api/v1/cloud-discovery/scans/{scan_id}`
- `GET /api/v1/cloud-discovery/scans/{scan_id}/analysis/{risks|dependencies|backup}`
- `GET /api/v1/cloud-discovery/scans/{scan_id}/report.{csv|pdf}`
- `POST /auth/oidc/logout` for browser-session logout

Grant provisioning and tenant membership administration are not yet exposed as complete self-service UI workflows; grants and memberships must be provisioned through the authorized backend/operator process.

## Known limitations

- Exposure intelligence and historical exposure screens have no live data source and remain explicitly unavailable.
- Dependency analysis now includes an interactive, keyboard-selectable topology view with node details, blast-radius counts, unresolved references and explicit graph limitations. Risk and backup screens show structured summary cards with expandable evidence.
- The console has no complete organization/user administration, invitation, deactivation or MFA policy UI.
- Scan creation queues a job; customer staging must verify real provider execution, progress, retries, cancellation and error visibility.
- The UI is early access and still needs browser security, accessibility, usability and customer acceptance review.

## Local demo and credentials

The legacy `/api/v1/scans` demo workflow creates synthetic records only. It does not contact AWS, Azure, GCP or on-premises systems. Never represent those demo records as live discovery.

The API key is kept in React component memory and is not written to localStorage, sessionStorage, cookies or URLs. This reduces persistence but does not make browser API-key entry suitable for a high-assurance production identity architecture. Prefer configured OIDC sessions for enterprise use.

Do not enter cloud-provider credentials in the UI. Provider credentials must remain server-side in an approved secret manager and use customer-authorized least-privilege roles. Before production, complete CSP/security-header review, trusted-origin and TLS configuration, session and CSRF testing, accessibility review and independent security assessment.
