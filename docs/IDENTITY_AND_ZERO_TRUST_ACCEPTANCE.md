# Identity assurance and authorization audit gates

## OIDC MFA enforcement

The OIDC callback rejects a login unless the trusted issuer's signed ID token
contains an `amr` method in the accepted set (`mfa`, `otp`, `hwk`,
`fido2`, `webauthn`) and a valid `auth_time`. The policy defaults to
required; only an explicit `ZENTRAX_OIDC_REQUIRE_MFA=false` disables it.
Configure the identity provider to require MFA and emit trustworthy signed
`amr` and `auth_time` claims. A token claim is only as strong as the issuer
policy and its configuration. Test enrollment, recovery, step-up, session
revocation, deprovisioning and IdP outage in the actual provider tenant before
customer use.

## Authorization audit

Existing scan, report, audit and member-management endpoints use RBAC
permissions. Cloud grant creation/list/revocation and scan submission have
explicit `SECURITY_CONFIGURE` or `SCAN_CREATE` checks. This does not establish
that every future route or every provider SDK operation is authorized.
Maintain a route/operation inventory and negative tests for every route,
role, tenant, grant state, provider and scope. Fail closed on missing identity,
unknown role, expired/revoked grant, and unapproved scope.

## External environment acceptance still required

- Concurrent two-tenant API and worker tests against the production database
  topology, including lease loss, retries, cancellation and process kill.
- Deploy a shared WAF/rate-limit policy at the trusted ingress; local process
  limiters are not a production substitute.
- Validate cloud KMS/secret-manager grants, rotation and rollback using a
  non-production account and managed identity.
- Verify S3 Object Lock compliance-mode retention and external anchor verification
  in a dedicated test bucket; never create or alter customer retention controls
  without approval.
- Run separately authorized AWS/Azure/GCP read-only integration scans.
- Commission independent penetration and load tests with written scope.

No external account tests, production deployment, certification, or independent
security review are implied by these code changes.
