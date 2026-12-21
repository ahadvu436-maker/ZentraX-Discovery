"""One-shot tenant-scoped immutable audit anchor worker.

Schedule this command with an external scheduler after configuring the S3 Object
Lock bucket and AWS workload identity. It does not enumerate tenants.
"""
import json
import os
import sys

from backend.app.audit_anchor import AuditAnchorError, anchor_latest_audit_head


def main() -> int:
    tenant_id = os.getenv("ZENTRAX_WORKER_TENANT_ID")
    if not tenant_id:
        print("ZENTRAX_WORKER_TENANT_ID is required.", file=sys.stderr)
        return 2
    try:
        result = anchor_latest_audit_head(tenant_id=tenant_id)
    except (AuditAnchorError, ValueError) as exc:
        print(json.dumps({"status": "error", "message": str(exc)}), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
