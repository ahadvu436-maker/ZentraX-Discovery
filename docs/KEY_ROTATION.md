# Managed secrets and field-key rotation foundation

This increment adds:
- A Secrets Manager read adapter that uses the AWS SDK credential chain and reads only the current staged secret version.
- A versioned Fernet envelope containing a non-secret key ID.
- Decryption with retained historical keys and explicit re-encryption under the configured active key.
- Fail-closed handling for unknown versions, invalid envelopes and authentication failures.

## Secret format

The managed secret is JSON with an active key ID and a map of key IDs to Fernet keys. Store it in AWS Secrets Manager under a restricted secret path. Grant the workload identity only GetSecretValue for that exact secret ARN. Never place key values in environment variables, request bodies, logs, source control or scan job payloads.

## Rotation procedure

1. Create a new Fernet key in the approved secret-management process.
2. Publish a new secret version containing both old and new keys, with the new ID active.
3. Deploy/reload the application using that secret version.
4. Re-encrypt stored values using VersionedFernetKeyring.rotate and verify the new values can be decrypted.
5. Retain the old key until all backups and stored ciphertext have passed the agreed retention window; only then remove it in a separately approved change.

This helper does not automatically mutate a database, rotate provider credentials, configure AWS IAM, enable automatic secret rotation, or prove recoverability. Those operations require deployment-specific integration and independent tests. Field encryption is not a replacement for database/storage encryption at rest.
