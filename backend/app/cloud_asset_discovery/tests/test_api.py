from fastapi.testclient import TestClient

from api.routes import create_app
from tests.fakes import App


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_http_flow_and_error_mapping():
    app = App()
    http = TestClient(create_app(app.c))
    body = {"provider": "aws", "external_id": "123456789012", "display_name": "x",
            "credential_ref": "vault://t1/aws"}
    assert http.get("/v1/assets").status_code == 401
    assert http.get("/v1/assets", headers=auth("nope")).status_code == 403
    assert http.post("/v1/providers", json=body, headers=auth("viewer")).status_code == 403
    created = http.post("/v1/providers", json=body, headers=auth("alice"))
    assert created.status_code == 201 and "credential_ref" not in created.json()
    account_id = created.json()["account_id"]
    assert http.put(f"/v1/providers/{account_id}/grant", json={},
                    headers=auth("alice")).status_code == 200
    started = http.post("/v1/discoveries", json={"account_id": account_id},
                        headers=auth("alice"))
    assert started.status_code == 202
    job_id = started.json()["job_id"]
    assert http.get(f"/v1/jobs/{job_id}", headers=auth("alice")).json()["status"] == "pending"
    assert http.get(f"/v1/jobs/{job_id}", headers=auth("bob")).status_code == 404
    assert http.post(f"/v1/jobs/{job_id}/cancel",
                     headers=auth("alice")).json()["status"] == "cancelled"
    assert http.post(f"/v1/jobs/{job_id}/cancel", headers=auth("alice")).status_code == 409


def test_validation_errors_do_not_echo_input():
    http = TestClient(create_app(App().c))
    response = http.post("/v1/providers", headers=auth("alice"),
                         json={"credential_ref": "SUPERSECRET", "tenant_id": "t2"})
    assert response.status_code == 422 and "SUPERSECRET" not in response.text
