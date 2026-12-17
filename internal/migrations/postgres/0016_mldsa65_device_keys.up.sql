-- Owner decision (2026-12-17): Cut over AuthKit device keys from Ed25519 (32 bytes)
-- to pure post-quantum NIST FIPS 204 ML-DSA-65 (1952 bytes), dropping legacy Ed25519
-- device-key compatibility (cl-1388).

ALTER TABLE user_device_keys
  DROP CONSTRAINT IF EXISTS user_device_keys_public_key_length_chk;

ALTER TABLE user_device_keys
  ADD CONSTRAINT user_device_keys_public_key_length_chk
  CHECK (octet_length(public_key) = 1952) NOT VALID;

COMMENT ON TABLE user_device_keys IS
  'ML-DSA-65 public keys (FIPS 204, 1952 bytes) for native clients. Revoked rows remain tombstones and cannot be re-enrolled.';
