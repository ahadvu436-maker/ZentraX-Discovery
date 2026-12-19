# OIDC identity, MFA and browser sessions

## Implemented foundation

- JWT ID-token signature validation is restricted to RS256/ES256 and uses a configured JWKS client.
- Issuer, audience, expiry, issued-at, subject and verified email are required.
- Browser login uses the OIDC Authorization Code flow with PKCE S256, a signed short-lived state cookie, state comparison, nonce validation and a fixed configured redirect URI.
- Provider endpoints, issuer, client ID/secret, JWKS URL and redirect URI are read only from trusted deployment environment variables; they must use HTTPS.
- MFA is required by default through an explicit MFA-related AMR value or a trusted provider-specific boolean claim. Configure the identity provider to emit a reliable MFA claim.
- Tenant membership is resolved by issuer + subject, not email alone; there is no automatic enrollment.
- Application sessions are signed, HttpOnly, SameSite=Lax cookies. Production requires Secure cookies. The database stores tenant-scoped session IDs, expiry and revocation state; logout revokes the server-side session.
- Migration 004 enables RLS on tenant_memberships and makes audit rows append-only. Migration 006 adds RLS-protected browser sessions.

## Required environment configuration

Set `ZENTRAX_OIDC_ISSUER`, `ZENTRAX_OIDC_CLIENT_ID`, `ZENTRAX_OIDC_CLIENT_SECRET`, `ZENTRAX_OIDC_AUTHORIZATION_ENDPOINT`, `ZENTRAX_OIDC_TOKEN_ENDPOINT`, `ZENTRAX_OIDC_JWKS_URL`, `ZENTRAX_OIDC_REDIRECT_URI` and a high-entropy `ZENTRAX_SESSION_SECRET` (at least 32 characters). Keep secrets in a managed secret store, never in source control. MFA is required unless explicitly configured otherwise; production should retain MFA. `ZENTRAX_COOKIE_SECURE` must remain true in production.

Before enabling access, provision the user identity and tenant membership through a trusted administrative process. Login never creates users or memberships from an email claim.

## Current limitations / rollout boundary

- The browser login, session introspection and logout endpoints are implemented, but they are not yet the authentication mechanism for the existing `/api/v1/*` product routes. Those routes still use tenant API keys and configured tenant-role mapping. Do not treat browser login as replacing API-key authentication until route-by-route authorization migration and compatibility tests are complete.
- No refresh-token flow is implemented; browser sessions expire after eight hours and users must authenticate again.
- Live identity-provider integration, provider-specific MFA claim semantics, production cookie/domain configuration, session concurrency/revocation under load and independent identity security review are NOT TESTED.
- Invitations, user lifecycle administration, recovery codes, WebAuthn enrollment and self-service membership management are not implemented.
- Migration 006 must be applied by the trusted migration runner before enabling browser login. PostgreSQL runtime role needs least-privilege access to users, tenant_memberships and user_sessions.

Keep API-key authentication during staged migration. Never accept issuer, token endpoint or JWKS URLs from request parameters. Do not store access or refresh tokens in browser cookies.