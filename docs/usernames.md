# Usernames

A local username is stored and shown as typed, trimmed: one field, with no separate display name. Names are compared by their key, `naming.Key` (`github.com/open-rails/authkit/naming`), for uniqueness, sign-in, lookups, availability, the user directory's search (`ListUsers`) and former and deleted names; `UserInfo().Search` keeps its contract, a match in any case. Two names with one key are one name: `DarkAngel`, `darkangel` and `DarkAngeI` (a capital i) cannot belong to two accounts. External providers' separate display names are unchanged.

The key trims the name, lowers ASCII letters, then folds the lookalikes Unicode TR39 lists for the username alphabet (`0→O`, `1→l`, `I→l`, `m→rn`). `I` is also `i` in another case, so `i` folds to `l` as well:

| In the name | In the key |
|---|---|
| `0`, `o`, `O` | `o` |
| `1`, `i`, `I`, `l`, `L` | `l` |
| `m`, `M` | `rn` |

A host comparing usernames itself, as for mentions or its own caches, uses `naming.Key`; tokens carry the spelling (`preferred_username`). A rename that keeps the key (a change of case, or of one lookalike for another) is a respelling: shown at once, with no former-name reservation and no cooldown. An import keeps the host's spelling and matches an existing account or an earlier row by key.

Migration 0005 rekeys the stored names. Two accounts whose names now share a key refuse it, and the error names them: rename all but one of each first. Before upgrading, this finds them in the AuthKit schema:

```sql
SELECT tenant_id, replace(translate(name, '01i', 'oll'), 'm', 'rn') AS key, array_agg(name) AS names
FROM name_claims WHERE canonical GROUP BY 1, 2 HAVING count(*) > 1;
```

Usernames, aliases and reserved names are unique per tenant: apps that share a
tenant share one namespace, and every rule below (blocking, forwarding,
reservation) applies within that tenant only.

A username is 4 to 30 characters, 64 (hyphens allowed) for a host import. Configure an app-owned list for automatic usernames:

```go
Usernames: []string{"naruto", "sakura", "kakashi"},
```

The YAML field is `usernames`. Each entry is an ASCII letter, then ASCII letters, digits and underscores, 1 to 27 characters, so a generated name fits. Empty, malformed, and entries sharing a key are rejected at startup; a generated name keeps its base's spelling. Nil uses `user`; an explicit empty list is invalid.

`Client.GenerateUsername(ctx)` and `GET /usernames/generate` choose a base and
exactly three decimal digits with cryptographic randomness. For example,
`naruto007`. They validate availability and name admission, retry collisions,
and return an error if the bounded search cannot find a name. They do not
reserve it. Automatic passwordless, provider, wallet, and system account
creation retry a database username collision with a fresh generated candidate;
user-chosen registration and rename conflicts are reported without replacing
the user's choice. No automatic name is derived from an email, phone number,
provider username, or display name.

`GET /usernames/availability?username=...` validates syntax before checking
claims, and returns the same unavailable answer for current names, aliases,
and purged accounts' reserved names. These public endpoints share the registration
availability rate limit. Registration availability additionally checks whether
new registration is enabled; the username-only check supports renames on a
site whose registration is closed. Neither says whether an email address or
phone number has an account.

The browser SDK exposes `generateUsername`, `checkUsername`, and
`validateUsername(value, capabilities.username)`. Client syntax checks are
immediate feedback; the server remains authoritative. A successful availability
check is not a guarantee against a concurrent claim before submission.

A sign-up waiting for its code holds its name from the moment `/register` accepts it: a second sign-up, a new account or a rename to that name (or a lookalike) is refused with `username_in_use` at once, and an import's row for it is `username_unavailable`. The hold lasts as long as the pending sign-up, renewed when its code is re-sent; confirming it gives the name to the new account, and abandoning or replacing it frees the name.

Claims lock their own names, so claims of different names never wait on each other. `ImportUsers` instead takes all of its tenant's names for each chunk it writes: the tenant's other claims wait for that chunk to commit, and other tenants and schemas in the database never do. A transaction holds one lock per name it claims until it ends, so create accounts in bulk with `ImportUsers`, not many `CreateUser` calls in one host transaction.

## Former and deleted names

One fixed policy applies, exported for hosts as `github.com/open-rails/authkit/naming` (tenant names share its former-name reservation):

- A user renames at most once per `naming.RenameCooldown` (72 hours).
- A name its owner renamed away from forwards to the owner and blocks other claims for `naming.FormerNameReservation` (90 days).
- A deleted account's name stays reserved for `naming.DeletedNameReservation` (90 days) from its deletion: the account keeps it through the 30-day recovery window, and once the account is purged the name resolves to no one and blocks every claim for the remaining 60 days. A purge that ends the window early does not move the date. The account's former names keep their own expiry.

A reused name belongs to a new account; nothing tied to the old account's ID moves with it, so a host keys its own records by account ID, not username. `GET /capabilities` (`username.former_names`) and the account profile (`naming.policy`) report the policy in seconds. Migration 0010 dates the names earlier releases kept for good after a purge: 90 days after the account's recorded deletion, or after the upgrade where none is recorded.
