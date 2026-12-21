# KMS envelope encryption and rotation

`backend.app.security.kms_envelope.KmsEnvelopeCipher` provides tenant-bound
AES-256-GCM envelope encryption. Each field uses a fresh KMS-generated data
key; only the KMS-encrypted data key is persisted with the ciphertext. Tenant
UUID and purpose are bound as the KMS EncryptionContext and AEAD associated
data, preventing cross-tenant ciphertext substitution.

## AWS deployment requirements

- Use a dedicated symmetric customer-managed KMS key in the same approved
  security boundary.
- Grant the API workload identity only `kms:GenerateDataKey` and
  `kms:Decrypt` on that exact key; do not distribute key material.
- Enable automatic KMS key rotation and monitor rotation status. KMS key
  rotation preserves the key ID and transparently decrypts old ciphertext.
- Back up ciphertext and key policy/configuration under controlled recovery.
- Test restore/decrypt after a rotation in a non-production account.

This module is an additive primitive; it does not automatically re-encrypt
existing Fernet fields or change database schema. Migrate sensitive columns
only with a separately reviewed data migration and rollback plan. It does not
configure KMS automatic rotation itself, and it must not be enabled until the
workload identity and key policy have been validated.
