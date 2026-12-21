# AWS WAF deployment

This CloudFormation template creates a Regional AWS WAFv2 Web ACL and
associates it with an existing Application Load Balancer. It enables AWS
managed common, known-bad-input and SQL injection rule groups, plus a
per-source-IP rate-based block rule. WAF request logging redacts Authorization,
Cookie and X-API-Key headers.

## Controlled rollout

1. Provision the ALB and TLS listener first; keep the API target private.
2. Review the default per-IP threshold against expected client traffic and
   NAT/proxy behavior. The default is a starting point, not a universal limit.
3. Deploy to a non-production ALB and inspect sampled metrics/logs.
4. Tune managed-rule exclusions only for documented false positives.
5. Validate 429/blocked behavior, allowlisted health checks, alerting and
   incident rollback before production association.

This template is not deployed by CI and does not create an ALB, TLS certificate,
DNS, private networking, customer identity, or cloud credentials. It is AWS
Regional WAF for an ALB; use an appropriately designed edge policy if the
deployment uses CloudFront or API Gateway. Application-level PostgreSQL
rate limiting remains separate and cross-replica when PostgreSQL mode is on.
