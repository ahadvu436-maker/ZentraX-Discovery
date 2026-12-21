# Managed key and secret rotation preflight

Run `python scripts/managed_key_rotation_preflight.py` in the deployment
environment using the intended workload identity. It checks that the configured
KMS key is enabled, customer-managed, symmetric, usable for encryption/decryption,
and has automatic rotation enabled. It checks that each configured AWS Secrets
Manager secret has automatic rotation enabled.

The script uses metadata APIs only and never calls GetSecretValue. It does not
create rotation Lambda functions, enable rotation, change KMS policies, or
rotate credentials. Each secret must have a separately configured and tested
rotation schedule/Lambda with a rollback plan. Azure Key Vault and GCP Secret
Manager rotation are not covered by this AWS-specific preflight.
