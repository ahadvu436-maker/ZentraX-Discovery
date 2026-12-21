# OIDC and session setup

This branch includes an authorization-code + PKCE flow for one operator-configured
OIDC issuer and tenant. Apply migration 010 after migrations 001-009.

Required deployment secrets/config:
- ZENTRAX_OIDC_ISSUER (HTTPS issuer URL)
- ZENTRAX_OIDC_CLIENT_ID
- ZENTRAX_OIDC_REDIRECT_URI (HTTPS callback URL ending in /auth/oidc/callback)
- ZENTRAX_OIDC_TENANT_ID (existing tenant UUID)
- ZENTRAX_OIDC_CLIENT_SECRET only when the provider requires a confidential client

Before enabling login, provision each user in users with identity_provider equal
to the exact issuer and identity_subject equal to the provider's stable sub claim,
then add a tenant_memberships row with an approved role. Login never auto-creates
users or elevates roles. Role changes are database-backed membership changes.

Routes: GET /auth/oidc/login, GET /auth/oidc/callback, GET /auth/oidc/session,
POST /auth/oidc/logout. Sessions are opaque random tokens stored only as SHA-256
hashes in PostgreSQL and delivered in Secure, HttpOnly, SameSite=Lax cookies.
State is single-use, expires after five minutes, and PKCE uses S256.

Important: This module supplies the browser login/session primitives. The existing
API-key protected route dependencies must be explicitly switched to resolve_session
before browser sessions authorize product API calls. Do not treat successful
login alone as proof that every API route uses database-backed RBAC. Deploy only
behind HTTPS; configure a CSRF/origin policy for state-changing browser API calls.
