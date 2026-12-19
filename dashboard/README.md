# ZentraX Discovery Dashboard

A separate Next.js dashboard for the Discovery API. It is not connected to the main ZentraX AI application.

## Run locally

```bash
cd dashboard
cp .env.example .env.local
npm install
npm run dev
```

Set `ZENTRAX_API_BASE_URL` in `.env.local` to the HTTPS URL of the Discovery API. The API must already be configured for the intended tenant and role. Open `http://localhost:3000`.

Enter the tenant API key in the dashboard connection form. The key is held only in page memory (not localStorage or cookies) and forwarded by same-origin server routes; it is cleared on refresh. The server routes allow only scan-list and scan-dashboard reads. Use HTTPS outside local development. This is a development dashboard, not a production identity system; API-key auth should be replaced with OIDC/SSO and MFA before customer production use.

## Current scope

- Lists scans visible to the authenticated tenant.
- Displays one scan's asset, dependency and finding totals, severity counts, asset types, providers and evidence-backed findings.
- Shows explicit interpretation limitations.
- Read-only: no scan launch, remediation, deletion, restore or configuration changes.
