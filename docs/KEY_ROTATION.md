# Managed secrets and field-key rotation foundation

This helper provides:

- An AWS Secrets Manager adapter using the workload credential chain and the current `AWSCURRENT` secret version.
- A versioned Fernet ciphertext envelope containing a non-secret key ID.
- Decryption with retained historical keys and explicit re-encryption under the configured active key.
- Fail-closed handling for unknown versions, malformed envelopes, invalid key material and authentication failures.

## Secret format

Store JSON in AWS Secrets Manager with an `active_key_id` and a `keys` map of key IDs to Fernet key values. Grant the workload identity only `GetSecretValue` for the exact required secret ARN/path. Never place key values in environment variables, request bodies, logs, source control or scan-job payloads.

## Rotation procedure

1. Generate a new Fernet key through the approved secret-management process.
2. Publish a new secret version containing both old and new keys, with the new ID active.
3. Deploy or reload the application using that secret version.
4. Re-encrypt stored values using `VersionedFernetKeyring.rotate` and verify the new values can be decrypted.
5. Retain the old key until all stored ciphertext and backups pass the agreed retention window; remove it only in a separately approved change.

This helper does not automatically mutate a database, rotate provider credentials, configure IAM, enable automatic secret rotation, or prove recoverability. Those operations require deployment-specific integration and independent tests. Field encryption is not a replacement for database/storage encryption at rest.
