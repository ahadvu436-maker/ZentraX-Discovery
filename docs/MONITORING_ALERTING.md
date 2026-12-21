# Monitoring and alerting

The API exports Prometheus metrics at `/metrics` when the cloud runtime
dependencies are installed. Scrape this endpoint only on a private network or
behind an authenticated metrics gateway; it is not intended for public ingress.

Import `monitoring/alerts.yml` into Prometheus rule_files and configure
Alertmanager receivers, routing, escalation and on-call destinations in the
deployment environment. Receiver URLs and credentials must be injected as
secrets and must not be committed. Alert delivery is performed by Alertmanager,
not by the API process.

Metrics include request totals/status, request latency, rate-limit rejections,
PostgreSQL pool waiters and worker outcomes/duration. Avoid adding tenant IDs,
resource IDs, IP addresses or other high-cardinality/sensitive values as metric
labels.

The enterprise Compose stack includes Prometheus and Alertmanager services with
internal-only ports and persistent data volumes. Configure receiver credentials
through the deployment secret manager and validate firing plus resolved email
notifications in staging. Teams using an external monitoring platform may
instead scrape the private metrics endpoints and import `monitoring/alerts.yml`.
This repository supplies configuration; it does not provide a hosted or
operator-managed monitoring service.
