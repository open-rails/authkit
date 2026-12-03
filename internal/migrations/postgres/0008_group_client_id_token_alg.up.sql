-- A group OAuth client's id_token_signed_response_alg (OIDC Registration):
-- the JWS alg of its ID and logout tokens.
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '300s';

ALTER TABLE group_oauth_clients ADD COLUMN id_token_signed_response_alg text
  CONSTRAINT goc_id_token_alg_chk CHECK (id_token_signed_response_alg <> '');
COMMENT ON COLUMN group_oauth_clients.id_token_signed_response_alg IS
  'The JWS alg of the client''s ID and logout tokens; NULL follows the deployment: RS256 when a signing key has it, else the first signing key''s.';
