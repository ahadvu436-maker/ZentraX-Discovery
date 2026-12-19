# Local demo

1. Install Python 3.10+.
2. Create and activate a virtual environment.
3. Install dependencies: `pip install -r requirements.txt`.
4. Copy `.env.example` to `.env` and set a unique local API key. Do not commit `.env`.
5. Start: `uvicorn backend.app.main:app --reload`.
6. Open `/docs`; authorize with header `X-API-Key`.
7. Create a scan with a real authorization reference, a non-empty illustrative scope, and provider `demo`.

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

The demo collector generates synthetic records only. It does not connect to AWS, Azure, GCP or on-premises environments. Do not enter real customer secrets or credentials in this demo.
