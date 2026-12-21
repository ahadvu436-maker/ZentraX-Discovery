from backend.app.cloud_discovery_worker import metrics_bind_address


def test_worker_metrics_bind_to_loopback_by_default(monkeypatch):
    monkeypatch.delenv("ZENTRAX_WORKER_METRICS_BIND", raising=False)
    assert metrics_bind_address() == "127.0.0.1"


def test_worker_metrics_bind_can_be_configured_for_private_scraping(monkeypatch):
    monkeypatch.setenv("ZENTRAX_WORKER_METRICS_BIND", "10.20.0.15")
    assert metrics_bind_address() == "10.20.0.15"
