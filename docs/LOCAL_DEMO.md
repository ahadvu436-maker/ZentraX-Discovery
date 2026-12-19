# Local demo

1. Install Python 3.10+ and create/activate a virtual environment.
2. Install dependencies: `pip install -r requirements-aws.txt`.
3. Generate a unique API key and its SHA-256 hash (keep the API key private):

```bash
python -c 'import hashlib; print(hashlib.sha256(b"REPLACE-WITH-YOUR-OWN-SECRET").hexdigest())'
```

4. Set `ZENTRAX_TENANT_API_KEY_HASHES` in your environment to a JSON object mapping that hash to a tenant ID. Example (replace the hash):

```bash
export ZENTRAX_TENANT_API_KEY_HASHES='{"REPLACE_WITH_64_CHAR_SHA256_HASH":"local-demo-tenant"}'
```

5. Assign the local demo tenant a role (Owner is needed to create scans):

```bash
export ZENTRAX_TENANT_ROLES='{"local-demo-tenant":"owner"}'
```

6. Start: `uvicorn backend.app.main:app --reload`.
7. Open `/docs`; authorize with the original API key in header `X-API-Key` (not its hash).
8. Create a scan with a real authorization reference, a non-empty illustrative scope, and provider `demo`.

Example request body:
```json
{
  "authorization_reference": "INTERNAL-DEMO-APPROVAL-001",
  "scope": ["demo-account-001"],
  "provider": "demo"
}
```

Then use the returned scan ID with:
- `GET /api/v1/scans/{scan_id}/assets`
- `GET /api/v1/scans/{scan_id}/dependencies`
- `GET /api/v1/scans/{scan_id}/findings`
- `GET /api/v1/scans/{scan_id}/report`

The API key hash map binds each credential to one tenant. Use a different random API key for every tenant. Missing/invalid configuration fails closed; there is no shared default key. The current SQLite demo is not yet a production-grade multi-tenant deployment.

The demo collector generates synthetic records only. It does not connect to AWS, Azure, GCP or on-premises environments. Do not enter real customer secrets or credentials in this demo.

For the security controls and limitations, read [SECURITY_CORE.md](SECURITY_CORE.md). The local API limiter is per-process; do not rely on it for a multi-instance deployment.
