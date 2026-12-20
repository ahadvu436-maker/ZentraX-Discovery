from urllib.parse import parse_qs, urlsplit

import pytest

from backend.app.auth.oidc_flow import (
    OIDCFlowError,
    build_oidc_authorization_request,
    validate_oidc_authorization_callback,
    validate_oidc_callback_redirect,
)


def test_authorization_request_uses_state_nonce_and_s256_pkce():
    transaction = build_oidc_authorization_request(
        authorization_endpoint="https://idp.example/authorize?tenant=enterprise",
        client_id="zentrax-client",
        redirect_uri="https://app.example/auth/oidc/callback",
    )
    parsed = urlsplit(transaction.authorization_url)
    params = parse_qs(parsed.query)
    assert parsed.scheme == "https"
    assert params["tenant"] == ["enterprise"]
    assert params["client_id"] == ["zentrax-client"]
    assert params["redirect_uri"] == [transaction.redirect_uri]
    assert params["response_type"] == ["code"]
    assert params["code_challenge_method"] == ["S256"]
    assert len(params["code_challenge"][0]) == 43
    assert len(transaction.code_verifier) >= 43
    assert params["state"] == [transaction.state]
    assert params["nonce"] == [transaction.nonce]
    assert transaction.state != transaction.nonce


def test_each_authorization_transaction_gets_fresh_secrets():
    first = build_oidc_authorization_request(
        authorization_endpoint="https://idp.example/authorize",
        client_id="client", redirect_uri="https://app.example/callback",
    )
    second = build_oidc_authorization_request(
        authorization_endpoint="https://idp.example/authorize",
        client_id="client", redirect_uri="https://app.example/callback",
    )
    assert first.state != second.state
    assert first.nonce != second.nonce
    assert first.code_verifier != second.code_verifier


def test_localhost_http_redirect_is_allowed_for_development_only():
    transaction = build_oidc_authorization_request(
        authorization_endpoint="https://idp.example/authorize",
        client_id="client", redirect_uri="http://localhost:8000/callback",
        allow_insecure_loopback_redirect=True,
    )
    assert transaction.redirect_uri.startswith("http://localhost:")


@pytest.mark.parametrize("endpoint", [
    "http://idp.example/authorize",
    "https://user:password@idp.example/authorize",
    "https://idp.example/authorize#fragment",
    "not-a-url",
])
def test_rejects_unsafe_authorization_endpoints(endpoint):
    with pytest.raises(OIDCFlowError):
        build_oidc_authorization_request(
            authorization_endpoint=endpoint,
            client_id="client", redirect_uri="https://app.example/callback",
        )


@pytest.mark.parametrize("redirect_uri", [
    "http://app.example/callback",
    "https://user:password@app.example/callback",
    "https://app.example/callback#fragment",
])
def test_rejects_unsafe_redirect_uris(redirect_uri):
    with pytest.raises(OIDCFlowError):
        build_oidc_authorization_request(
            authorization_endpoint="https://idp.example/authorize",
            client_id="client", redirect_uri=redirect_uri,
        )


def test_rejects_missing_openid_duplicate_scopes_and_reserved_endpoint_params():
    for scopes in [("profile",), ("openid", "openid"), ("openid profile",)]:
        with pytest.raises(OIDCFlowError):
            build_oidc_authorization_request(
                authorization_endpoint="https://idp.example/authorize",
                client_id="client", redirect_uri="https://app.example/callback",
                scopes=scopes,
            )
    with pytest.raises(OIDCFlowError):
        build_oidc_authorization_request(
            authorization_endpoint="https://idp.example/authorize?state=attacker",
            client_id="client", redirect_uri="https://app.example/callback",
        )


def test_callback_returns_code_only_after_state_validation():
    code = validate_oidc_authorization_callback(
        "https://app.example/callback?code=opaque-code&state=expected-state",
        expected_state="expected-state", expected_redirect_uri="https://app.example/callback",
    )
    assert code == "opaque-code"


@pytest.mark.parametrize("callback", [
    "https://app.example/callback?code=opaque-code&state=wrong",
    "https://app.example/callback?code=opaque-code",
    "https://app.example/callback?code=one&code=two&state=expected-state",
    "https://app.example/callback?code=one&state=expected-state&state=expected-state",
    "https://app.example/callback?error=access_denied&state=expected-state",
    "https://app.example/callback?code=one&state=expected-state#fragment",
])
def test_callback_rejects_invalid_state_duplicates_errors_and_fragments(callback):
    with pytest.raises(OIDCFlowError):
        validate_oidc_authorization_callback(
            callback, expected_state="expected-state", expected_redirect_uri="https://app.example/callback",
        )


def test_callback_enforces_issuer_when_configured():
    callback = "https://app.example/callback?code=one&state=s&iss=https%3A%2F%2Fidp.example"
    assert validate_oidc_authorization_callback(
        callback, expected_state="s", expected_redirect_uri="https://app.example/callback", expected_issuer="https://idp.example"
    ) == "one"
    with pytest.raises(OIDCFlowError, match="issuer mismatch"):
        validate_oidc_authorization_callback(
            callback, expected_state="s", expected_redirect_uri="https://app.example/callback", expected_issuer="https://other.example"
        )


def test_callback_rejects_malformed_query_and_missing_code():
    with pytest.raises(OIDCFlowError):
        validate_oidc_authorization_callback(
            "https://app.example/callback?broken", expected_state="s", expected_redirect_uri="https://app.example/callback"
        )
    with pytest.raises(OIDCFlowError):
        validate_oidc_authorization_callback(
            "https://app.example/callback?state=s", expected_state="s", expected_redirect_uri="https://app.example/callback"
        )


@pytest.mark.parametrize("redirect_uri", [
    "http://localhost:8000/callback",
    "http://127.0.0.1/callback",
    "http://[::1]/callback",
])
def test_loopback_http_requires_explicit_development_opt_in(redirect_uri):
    with pytest.raises(OIDCFlowError):
        build_oidc_authorization_request(
            authorization_endpoint="https://idp.example/authorize",
            client_id="client", redirect_uri=redirect_uri,
        )


def test_callback_must_match_registered_redirect_origin_and_path():
    validate_oidc_callback_redirect(
        "https://app.example/auth/callback?code=abc&state=xyz",
        expected_redirect_uri="https://app.example/auth/callback",
    )
    for callback in [
        "https://attacker.example/auth/callback?code=abc&state=xyz",
        "https://app.example/other?code=abc&state=xyz",
        "http://app.example/auth/callback?code=abc&state=xyz",
        "https://user@app.example/auth/callback?code=abc&state=xyz",
    ]:
        with pytest.raises(OIDCFlowError):
            validate_oidc_callback_redirect(
                callback, expected_redirect_uri="https://app.example/auth/callback"
            )


def test_callback_redirect_rejects_non_https_expected_uri():
    with pytest.raises(OIDCFlowError):
        validate_oidc_callback_redirect(
            "http://localhost:8000/callback?state=s",
            expected_redirect_uri="http://localhost:8000/callback",
        )
