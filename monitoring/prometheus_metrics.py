"""Prometheus metrics for API and durable-worker operations."""
from prometheus_client import Counter, Gauge, Histogram, generate_latest, CONTENT_TYPE_LATEST

HTTP_REQUESTS = Counter(
    "zentrax_http_requests_total", "HTTP requests", ["method", "route", "status"]
)
HTTP_DURATION = Histogram(
    "zentrax_http_request_duration_seconds", "HTTP request duration", ["method", "route"]
)
RATE_LIMIT_REJECTIONS = Counter(
    "zentrax_rate_limit_rejections_total", "Requests rejected by the shared rate limiter"
)
DB_POOL_WAITING = Gauge(
    "zentrax_postgres_pool_waiting", "Requests waiting for a PostgreSQL connection"
)
WORKER_JOBS = Counter(
    "zentrax_worker_jobs_total", "Durable worker job outcomes", ["outcome"]
)
WORKER_JOB_DURATION = Histogram(
    "zentrax_worker_job_duration_seconds", "Durable worker execution duration"
)


def prometheus_payload():
    return generate_latest(), CONTENT_TYPE_LATEST
