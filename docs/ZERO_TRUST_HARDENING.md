# Zero Trust response-boundary hardening

This change adds defense-in-depth response headers to the FastAPI application.
It does not claim that headers alone implement a Zero Trust architecture.

## Implemented by this change
- Removes `Server` and `X-Powered-By` response headers.
- Applies `nosniff`, strict referrer handling, a restrictive Permissions Policy,
  and clickjacking protection.
- Marks API responses as non-cacheable and applies a restrictive API-only CSP.
- Emits HSTS only when the ASGI request scope itself is HTTPS. It deliberately
  does not trust `X-Forwarded-Proto`; configure trusted proxy handling and TLS
  termination at the deployment edge.

## Zero Trust controls that remain separate acceptance gates
- Enforce MFA and lifecycle controls at the configured identity provider.
- Ensure every sensitive route uses an explicit permission dependency.
- Enforce workload identity and least-privilege cloud roles.
- Validate tenant isolation under concurrent requests and background jobs.
- Use a shared gateway/WAF rate limiter, trusted-proxy allowlist and TLS-only
  ingress; do not use client-supplied forwarding headers as identity.
- Complete managed secret/KMS rotation, immutable external audit anchoring,
  alert-delivery tests, independent penetration testing and load testing.

These response headers are not authentication, authorization, encryption at
rest, a security certification, or proof of production readiness.
