# Adopt a v1.50 account inbox

AuthKit v1.58 introduced a new account schema baseline. Build the destination account directory through the separately reviewed account rebuild, keeping its tenant and recipient UUIDs. The inbox command copies only the released v1.50 notification tables. The rehearsal creates those tables with the released library and uses a fresh directory with the same synthetic IDs.

Use a stopped-writer snapshot for the inbox copy. Restore the old inbox schema into the same database as the rebuilt directory. Preserve its legacy migration ledger and scope binding in the snapshot. Take a backup and resolve the app UUID-to-issuer map from trusted configuration. Each origin previously admitted to the old app view can be classified explicitly. Use the original OpenRails merchant ID when classifying its unclassified receipts as tenant-wide.

The manifest holds one tenant and names the account schema in the legacy binding. This example uses synthetic identities and issuer URLs.

```json
{
  "legacy_inbox_schema": "account_notifications",
  "legacy_account_schema": "profiles",
  "destination_account_schema": "profiles_next",
  "tenant_id": "00000000-0000-4000-8000-000000000101",
  "apps": [
    {
      "legacy_app_id": "00000000-0000-4000-8000-000000000102",
      "issuer": "https://site-a.example",
      "legacy_origins": [{"system": "contentkit", "scope": "site-a"}]
    },
    {
      "legacy_app_id": "00000000-0000-4000-8000-000000000103",
      "issuer": "https://site-b.example",
      "legacy_origins": [{"system": "contentkit", "scope": "site-b"}]
    }
  ],
  "shared_legacy_origins": [
    {"system": "openrails", "scope": "00000000-0000-4000-8000-000000000401"}
  ]
}
```

Supply the target database URL in `AUTHKIT_INBOX_ADOPT_DATABASE_URL`. Run the preview first, inspect its receipt and fence counts, and review each remaining unclassified origin with the deployment owner. Remaining unclassified receipts stay hidden in AuthKit app views. An unmapped app UUID, a missing rebuilt recipient, an incompatible producer hash, or any divergent target row blocks the transaction.

```sh
go run ./internal/cmd/inbox-adopt -manifest inbox-map.json
go run ./internal/cmd/inbox-adopt -manifest inbox-map.json -apply
```

The preview rolls back the same transaction the apply would commit. It takes locks on the old and new inbox tables. An identical rerun preserves receipt IDs, read timestamps, dismissals, workflow state and revisions. A rerun against a target whose writers have advanced the inbox fails. Keep the source snapshot and verify application views before switching writers.

Keep existing source River work in its original River schema and let the current worker consume it through the configured destination. Each destination must use the new binding and valid credentials. The hosted rehearsal tests that handoff on a synthetic v1.50 job. It does not qualify an account restore, a production database, or an app deployment.
