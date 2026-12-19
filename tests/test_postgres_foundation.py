"""Unit tests for PostgreSQL configuration and tenant identity validation."""
import pytest

from backend.app.persistence.postgres import (
    PostgresConfigurationError,
    get_database_url,
    normalize_tenant_id,
)


def test_database_url_requires_postgresql_scheme(monkeypatch):
    monkeypatch.setenv("ZENTRAX_DATABASE_URL", "sqlite:///demo.db")
    with pytest.raises(PostgresConfigurationError):
        get_database_url()


def test_database_url_fails_when_missing(monkeypatch):
    monkeypatch.delenv("ZENTRAX_DATABASE_URL", raising=False)
    with pytest.raises(PostgresConfigurationError):
        get_database_url()


def test_database_url_accepts_postgresql(monkeypatch):
    monkeypatch.setenv("ZENTRAX_DATABASE_URL", "postgresql://user:pass@localhost/db")
    assert get_database_url() == "postgresql://user:pass@localhost/db"


def test_tenant_id_is_normalized():
    assert normalize_tenant_id("550E8400-E29B-41D4-A716-446655440000") == (
        "550e8400-e29b-41d4-a716-446655440000"
    )


@pytest.mark.parametrize("value", ["", "not-a-uuid", None, "550e8400-e29b-41d4-a716"])
def test_invalid_tenant_id_fails_closed(value):
    with pytest.raises(PostgresConfigurationError):
        normalize_tenant_id(value)
