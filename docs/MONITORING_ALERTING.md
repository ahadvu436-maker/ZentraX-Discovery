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

Prometheus scraping and alert delivery require an external Prometheus and
Alertmanager deployment. This repository provides instrumentation and alert
rules, not a hosted monitoring service.
