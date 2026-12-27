import json

import pytest
from azure.core.exceptions import ServiceRequestTimeoutError, ServiceResponseTimeoutError
from botocore.exceptions import ConnectTimeoutError, ReadTimeoutError
from google.api_core.exceptions import DeadlineExceeded, RetryError

from backend.app.postgres_scan_repository import PostgresCloudScanRepository
from connectors.provider_timeouts import (
    ProviderTimeoutSettings,
    classify_provider_failure,
)


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (TimeoutError("private response body"), "timeout"),
        (PermissionError("private response body"), "permission_denied"),
        (AttributeError("private response body"), "malformed_response"),
    ],
)
def test_provider_failures_are_classified_without_relying_on_error_messages(error, expected):
    assert classify_provider_failure(error) == expected


def test_http_permission_status_is_classified_separately_from_timeout():
    class ProviderResponseError(Exception):
        status_code = 403

    assert classify_provider_failure(ProviderResponseError("redacted")) == "permission_denied"


@pytest.mark.parametrize(
    "error",
    [
        ConnectTimeoutError(endpoint_url="https://example.invalid"),
        ReadTimeoutError(
            endpoint_url="https://example.invalid",
            error="redacted response",
        ),
        ServiceRequestTimeoutError("redacted response"),
        ServiceResponseTimeoutError("redacted response"),
        DeadlineExceeded("redacted response"),
        RetryError("redacted response", DeadlineExceeded("redacted response")),
    ],
)
def test_provider_sdk_timeout_exceptions_are_classified(error):
    assert classify_provider_failure(error) == "timeout"


@pytest.mark.parametrize(
    "settings",
    [
        ProviderTimeoutSettings(0.1, 600),
        ProviderTimeoutSettings(15, 120),
    ],
)
def test_valid_timeout_settings_accept_per_request_bounds(settings):
    assert settings.connection_timeout_seconds >= 0.1
    assert settings.request_timeout_seconds <= 600


@pytest.mark.parametrize(
    ("connection_seconds", "request_seconds"),
    [
        (0, 1),
        (1, 601),
        (float("inf"), 1),
        (1, float("nan")),
        (True, 1),
    ],
)
def test_invalid_timeout_settings_are_rejected(connection_seconds, request_seconds):
    with pytest.raises(ValueError):
        ProviderTimeoutSettings(connection_seconds, request_seconds)


def test_environment_timeout_settings_are_validated(monkeypatch):
    monkeypatch.setenv("ZENTRAX_CLOUD_CONNECT_TIMEOUT_SECONDS", "4.5")
    monkeypatch.setenv("ZENTRAX_CLOUD_REQUEST_TIMEOUT_SECONDS", "75")
    assert ProviderTimeoutSettings.from_env() == ProviderTimeoutSettings(4.5, 75)

    monkeypatch.setenv("ZENTRAX_CLOUD_REQUEST_TIMEOUT_SECONDS", "nan")
    with pytest.raises(ValueError, match="ZENTRAX_CLOUD_REQUEST_TIMEOUT_SECONDS"):
        ProviderTimeoutSettings.from_env()


class FakeCursor:
    def __init__(self):
        self.statements = []
        self.rowcount = 1

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def execute(self, statement, parameters=()):
        self.statements.append((statement, parameters))

    def fetchone(self):
        return ("running",)


class FakeConnection:
    def __init__(self):
        self.db_cursor = FakeCursor()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def cursor(self):
        return self.db_cursor


def test_partial_scan_persistence_keeps_safe_timeout_classification():
    connection = FakeConnection()
    repository = PostgresCloudScanRepository(
        dsn="mocked",
        connect_factory=lambda _dsn: connection,
    )
    failure = {
        "service": "cloud_asset_inventory",
        "project_id": "tenant-scoped-project",
        "error": "DeadlineExceeded",
        "failure_category": "timeout",
    }

    status = repository.complete_queued_scan(
        tenant_id="11111111-1111-4111-8111-111111111111",
        scan_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        provider="gcp",
        scope={"project_ids": ["tenant-scoped-project"]},
        result={
            "assets": [],
            "collection_errors": [failure],
            "limitations": [],
        },
    )

    assert status == "partial"
    completion = next(
        parameters for statement, parameters in connection.db_cursor.statements
        if "UPDATE scans" in statement and "collection_errors" in statement
    )
    assert completion[0] == "partial"
    assert json.loads(completion[4]) == [failure]
