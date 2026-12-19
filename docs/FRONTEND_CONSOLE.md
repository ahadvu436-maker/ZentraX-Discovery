# ZentraX Discovery Frontend Console

## Status

The initial React + TypeScript + Vite console is an early development interface, not an enterprise-ready production portal. It connects to the existing FastAPI routes and deliberately labels the current scan-creation workflow as synthetic demo data.

## Local development

From the repository root:

```bash
cd frontend
npm install
npm run dev
```

The Vite development server proxies `/api` and `/health` to `http://127.0.0.1:8000` by default. Start the FastAPI backend separately. Override the proxy target with `ZENTRAX_API_PROXY`.

For a production build:

```bash
npm run typecheck
npm run build
npm run preview
```

Set `VITE_API_BASE_URL` to the API origin at build time when using a separately hosted API. Configure TLS, trusted origins, reverse proxying and the backend CORS policy at deployment; do not use permissive wildcard CORS.

## API integration

The console currently calls these existing endpoints:

- `GET /health`
- `GET /api/v1/scans`
- `POST /api/v1/scans` (provider is constrained to `demo`)
- `GET /api/v1/scans/{scan_id}/assets`
- `GET /api/v1/scans/{scan_id}/findings`
- `GET /api/v1/scans/{scan_id}/analysis/risks`
- `GET /api/v1/scans/{scan_id}/analysis/dependencies`
- `GET /api/v1/scans/{scan_id}/analysis/backup`
- `GET /api/v1/scans/{scan_id}/report.csv`
- `GET /api/v1/scans/{scan_id}/report.pdf`
- `GET /api/v1/audit`

Exposure and historical-exposure screens remain explicitly unavailable because there is no live API/data source for those views yet.

## Credential handling

The tenant API key is held in React component memory only. It is not written to localStorage, sessionStorage, cookies, URL parameters, logs or build-time environment variables. It is cleared on disconnect and page reload. This reduces persistence but does not make browser-based API-key entry suitable for a high-assurance enterprise identity architecture. XSS, compromised extensions, browser memory inspection and endpoint security remain relevant risks.

Do not enter cloud-provider credentials in this UI. Provider credentials must remain server-side in an approved secret manager and use customer-authorized least-privilege roles. Before production, replace direct tenant API-key browser authentication with enterprise SSO/OIDC, MFA, short-lived scoped sessions, CSRF protections where applicable, CSP and security-reviewed session handling.

## Known limitations

- No production identity lifecycle, SSO, MFA or user management UI.
- No production database or verified production tenant isolation.
- Current scan creation uses synthetic demo inventory; it does not contact customer infrastructure.
- No live exposure or historical exposure backend integration.
- The dependency/risk/backup result payloads are shown as backend JSON pending stable typed response contracts and richer visualizations.
- No production deployment, browser security review, accessibility audit or independent penetration test has been completed.
