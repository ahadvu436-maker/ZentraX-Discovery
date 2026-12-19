# Trusted customer authorization onboarding

## Purpose and trust boundary

A cloud scan is allowed only when a current, tenant-scoped authorization record
covers the exact provider and requested scope. The onboarding API is a control
plane for trusted operators; it is not a self-service approval form.

Before registering an approval, a ZentraX onboarding operator MUST independently
verify the original customer authorization through the customer's trusted
channel (for example, a signed contract/change approval or an authenticated
customer security contact). Never treat a user-supplied reference, uploaded
filename, hash, or API key as proof of consent by itself.

The API stores a SHA-256 digest and source record metadata, not the original
approval document. Retain the original document in the customer's approved
records system under its own access controls.

## Required configuration

- Run in PostgreSQL mode with migrations applied through `003_authorization_evidence.sql`.
- Configure `ZENTRAX_AUTHORIZATION_ADMIN_TOKEN` as a randomly generated secret
  with at least 32 characters. Store it in a managed secret store; never commit
  it, place it in dashboard JavaScript, or send it to a customer browser.
- Keep the tenant API key and onboarding admin token separate. Both are
  required for the endpoints below.
- Use a dedicated, least-privilege runtime database role with RLS enabled and
  forced on tenant-owned tables.

## Register an approval

`POST /api/v1/admin/authorizations`

Required headers: `X-API-Key` and `X-Authorization-Admin-Token`.

Example body:

```json
{
  "reference": "CHANGE-2026-001",
  "provider": "aws",
  "scope": ["123456789012", "us-east-1"],
  "approved_by": "customer-security-owner",
  "recorded_by": "zentrax-onboarding-operator",
  "valid_from": "2026-12-19T00:00:00Z",
  "valid_until": "2027-01-19T00:00:00Z",
  "approval_channel": "signed-contract",
  "source_record_id": "CUSTOMER-DOC-7788",
  "document_sha256": "64-character-lowercase-or-uppercase-sha256-hex-digest",
  "notes": "Verified with the customer's authorized security contact"
}
```

The digest must be computed from the original approval artifact using a
trusted process. Scope identifiers must be exact, unique and non-wildcard.
Timestamps must include a timezone and define a positive validity window.
The reference must be unique within the tenant. Duplicate registration returns
HTTP 409; malformed scope or evidence returns HTTP 422.

## List and revoke

- `GET /api/v1/admin/authorizations` lists records only inside the authenticated
  tenant's RLS context.
- `POST /api/v1/admin/authorizations/{reference}/revoke` revokes an active
  record. Revocation is tenant-scoped and audited. A revoked record cannot
  authorize a later scan.

## Audit and limitations

Registration and revocation write audit events in the same PostgreSQL
transaction as the authorization change. The record retains the customer
approver, onboarding operator, provider, exact scope, validity window,
approval channel, source record ID and document digest.

This workflow provides a controlled registration mechanism, but does not
cryptographically validate a customer's signature or independently contact
the customer. That source verification remains a mandatory human onboarding
control until a verified customer-signature or approval-provider integration
is implemented. The admin token must be provisioned and rotated securely;
the application does not yet provide an admin-token rotation UI.
