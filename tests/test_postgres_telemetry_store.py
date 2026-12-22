from unittest.mock import patch
import pytest
from backend.app.postgres_telemetry_store import PostgresTelemetryStore
TENANT = "12345678-1234-5678-1234-567812345678"
class Cursor:
    def __init__(self, grant=None, inserts=None):
        self.grant=grant; self.inserts=list(inserts or []); self.row=None; self.statements=[]
    def execute(self, sql, params=None):
        self.statements.append((sql,params))
        if "FROM cloud_authorization_grants" in sql: self.row=self.grant
        elif "INSERT INTO asi_security_telemetry_events" in sql: self.row=self.inserts.pop(0) if self.inserts else None
    def fetchone(self): return self.row
    def __enter__(self): return self
    def __exit__(self,*a): return False
class Connection:
    def __init__(self,c): self.c=c
    def cursor(self): return self.c
    def __enter__(self): return self
    def __exit__(self,*a): return False
def event(**kw):
    v={"event_id":"evt-001","event_type":"public_ingress_opened","source":"cloud_control_plane",
       "observed_at":"2026-12-23T10:00:00+00:00","evidence_ref":"cloudtrail:123",
       "scope_id":"123456789012","authorization_reference":"untrusted","authorized_scope":False}
    v.update(kw); return v
def grant(): return ("aws","123456789012",["ap-southeast-2"],[],[],"grant-1")
def test_ingest_checks_server_grant_and_overwrites_client_auth():
    c=Cursor(grant(),[(1,)]); s=PostgresTelemetryStore(connect_factory=lambda _:Connection(c))
    with patch("backend.app.postgres_telemetry_store.append_audit_event") as audit:
        result=s.ingest(tenant_id=TENANT,provider="aws",authorization_reference="approved",events=[event()])
    assert result=={"inserted":1,"duplicates":0,"rejected":0}
    assert c.statements[0][0].startswith("SELECT set_config('app.tenant_id'")
    sql=next(x for x,_ in c.statements if "FROM cloud_authorization_grants" in x)
    assert "allowed_actions @> ARRAY['telemetry.ingest']" in sql
    params=next(p for x,p in c.statements if "INSERT INTO asi_security_telemetry_events" in x)
    assert params[8]=="approved" and '"authorized_scope":true' in params[9]
    audit.assert_called_once()
def test_ingest_fails_closed_without_grant():
    s=PostgresTelemetryStore(connect_factory=lambda _:Connection(Cursor()))
    with pytest.raises(PermissionError,match="No active tenant authorization"):
        s.ingest(tenant_id=TENANT,provider="aws",authorization_reference="none",events=[event()])
def test_ingest_rejects_scope_outside_grant():
    s=PostgresTelemetryStore(connect_factory=lambda _:Connection(Cursor(grant())))
    with pytest.raises(PermissionError,match="outside the approved grant"):
        s.ingest(tenant_id=TENANT,provider="aws",authorization_reference="approved",events=[event(scope_id="other")])
def test_ingest_rejects_source_provider_mismatch():
    s=PostgresTelemetryStore(connect_factory=lambda _:Connection(Cursor(grant())))
    with pytest.raises(ValueError,match="source does not match"):
        s.ingest(tenant_id=TENANT,provider="aws",authorization_reference="approved",events=[event(source="endpoint_security")])
def test_ingest_rejects_timezone_and_empty_batch():
    s=PostgresTelemetryStore(connect_factory=lambda _:Connection(Cursor(grant())))
    with pytest.raises(ValueError,match="timezone"):
        s.ingest(tenant_id=TENANT,provider="aws",authorization_reference="approved",events=[event(observed_at="2026-12-23T10:00:00")])
    with pytest.raises(ValueError,match="between 1 and 5000"):
        s.ingest(tenant_id=TENANT,provider="aws",authorization_reference="approved",events=[])
def test_duplicate_event_is_idempotent():
    s=PostgresTelemetryStore(connect_factory=lambda _:Connection(Cursor(grant(),[None])))
    result=s.ingest(tenant_id=TENANT,provider="aws",authorization_reference="approved",events=[event()])
    assert result["duplicates"]==1 and result["inserted"]==0
