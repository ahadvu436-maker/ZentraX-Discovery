from starlette.requests import Request

from backend.app.main import _rate_limit_key


def make_request(headers=(), client=("10.0.0.1", 1234), cookies=b""):
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "scheme": "https",
        "path": "/api/v1/cloud-discovery/scans",
        "raw_path": b"/api/v1/cloud-discovery/scans",
        "query_string": b"",
        "headers": list(headers),
        "client": client,
        "server": ("api.example", 443),
    }
    return Request(scope)


def test_authenticated_api_key_rate_limit_is_independent_of_proxy_ip():
    first = make_request([(b"x-api-key", b"key-one")], client=("10.0.0.1", 1234))
    second = make_request([(b"x-api-key", b"key-one")], client=("10.0.0.2", 1234))
    third = make_request([(b"x-api-key", b"key-two")], client=("10.0.0.1", 1234))
    assert _rate_limit_key(first) == _rate_limit_key(second)
    assert _rate_limit_key(first) != _rate_limit_key(third)


def test_oidc_session_rate_limit_uses_cookie_hash_not_client_ip():
    first = make_request([(b"cookie", b"__Host-zx_session=session-one")],
                         client=("10.0.0.1", 1234))
    second = make_request([(b"cookie", b"__Host-zx_session=session-one")],
                          client=("10.0.0.2", 1234))
    assert _rate_limit_key(first) == _rate_limit_key(second)


def test_anonymous_rate_limit_falls_back_to_client_ip():
    first = make_request(client=("10.0.0.1", 1234))
    second = make_request(client=("10.0.0.2", 1234))
    assert _rate_limit_key(first) != _rate_limit_key(second)
