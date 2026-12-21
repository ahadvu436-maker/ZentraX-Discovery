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

Important: Phase-20 wires browser sessions into the main FastAPI tenant dependency
and the cloud-discovery API. The tenant membership role is loaded from PostgreSQL
for each authenticated request. The OIDC configuration currently supports one
operator-configured issuer and tenant per deployment. Real provider round-trip,
MFA policy, invitation/deactivation lifecycle, CSRF/origin protection for
state-changing browser requests, and all-route authorization acceptance tests
remain required before production use. Deploy only behind HTTPS.

## Tenant membership administration

After a user has been pre-provisioned in `users` and linked to the configured
OIDC issuer/subject, an authenticated owner or admin can call
`GET /auth/oidc/members` to list user IDs and roles, and
`PUT /auth/oidc/members/{user_id}/role` with `{"role":"analyst"}` (or another
supported role) to change a membership. Only an owner may assign the owner
role, and the last owner cannot be demoted. Membership changes are stored in
PostgreSQL and take effect on the next request.
