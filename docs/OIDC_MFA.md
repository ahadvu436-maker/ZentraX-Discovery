# OIDC identity, MFA and tenant membership foundation

- JWT signature validation is restricted to RS256/ES256 and uses a configured JWKS client.
- Issuer, audience, expiry, issued-at, subject and verified email are required.
- MFA is required by default through an explicit MFA-related AMR value or a trusted provider-specific boolean claim.
- Tenant membership is resolved by issuer + subject, not email alone; there is no automatic enrollment.
- Migration 004 enables RLS on tenant_memberships and prevents audit row updates/deletes.

## Integration requirements

Configure issuer, audience and JWKS URL from trusted deployment configuration. Configure the identity provider to emit a reliable MFA claim; the provider-specific boolean claim must be mapped only after verifying its semantics. Keep API-key auth during staged migration; do not enable dual-mode routes until each endpoint has a clear identity and tenant-resolution policy. Provision membership through a separate trusted operator workflow.

## Limitations

This increment adds token validation and membership lookup primitives; it does not yet add browser login redirects, callback/session cookies, logout, invitations, user lifecycle APIs, recovery codes, WebAuthn enrollment, or replace API-key auth on all routes. The migration must be applied through the trusted migration runner. Independent identity-provider configuration review and live IdP integration tests remain mandatory.
