# Stability

AuthKit has two contracts, versioned apart:

- **The Go module** `github.com/open-rails/authkit`, by semantic version. v1 starts at v1.0.2; v1.0.0 and v1.0.1 are retracted.
- **The HTTP API**, by its path version, `v1`, released with the module: auth-ui and the host update together.

A patch release (v1.x.y) never breaks what this page covers. A minor release (v1.x) may, while AuthKit's consumers are its own apps: its release notes list every break under **Breaking**, with what a host changes. A security fix may change behavior when that behavior was the vulnerability.

## Go module

The covered API is every exported identifier of the packages below, with its documented behavior. [`api/go.txt`](../api/go.txt) lists it, one line per constant, variable, function, type, struct field (with its tag) and method. `TestGoAPISurface` fails when the packages and the list differ; `go generate ./internal/httpapi` rewrites the list, and the diff is reviewed like code.

| Package | Holds |
|---|---|
| `authkit` | `New`, `*Client`, `Config` and `Deps` with their sub-configs, the role builder, the `Option`s |
| `iam` | the shared types: credential state, refs, typed RBAC names, domain and wire types, events, `Error` and the `Err*` sentinels |
| `verify` | token verification without a database, `Claims`, the middleware |
| `keys` | signing keys: `Source`, `Signer`, `Watch`, JWK and JWKS |
| `provider` | social sign-in providers |
| `devicekey` | the device-key client, its signing domains and capabilities |
| `adapters/gin` | mounting on Gin, and the middleware |
| `adapters/captcha`, `adapters/logsender` | the bot challenge (Turnstile, hCaptcha), and the development sender that logs messages |
| `auth`, `userinfo` | provider-neutral authentication and user-directory contracts; standard library only |
| `auth/authtest`, `userinfo/userinfotest` | conformance checks for custom host implementations |
| `authtest` | test helpers for hosts |

`internal/…`, `cmd/…` and `examples/…` are not covered. Some internal types are re-exported by alias (`authkit.Config`, `authkit.Deps`, `verify.IssuerKeyStatus`, …): the aliases and their members are covered, and `TestGoAPISurface` fails when the covered API reaches an internal type any other way.

Additive, in any release:

- new packages, and new exported identifiers in covered ones;
- new struct fields whose zero value keeps the old behavior (write keyed struct literals);
- new `Option`s, enum values (`iam.EventKind`, `iam.MessageKind`, …) and `Err*` sentinels;
- new methods on interfaces only AuthKit implements (`iam.Error`, `provider.Provider`).

Breaking, only in a minor release and listed in its notes:

- removing or renaming anything in `api/go.txt`, or changing a signature, a field's type or tag, or a constant's value;
- adding a method to an interface a host implements: `keys.Source`, `keys.Signer`, `provider.Secret`, the `verify` interfaces, the adapters' `Surface`;
- changing documented behavior;
- moving to a new major version of a module whose types the API exposes: pgx v5, go-redis v9, Gin, `github.com/open-rails/helpers`, and any release of River (`github.com/riverqueue/river`, v0) that changes `*river.Client`.

## HTTP API

[`api/openapi.json`](../api/openapi.json) is the contract: every route's method, path, auth tier and permission, its request and response schemas and success statuses, and the error codes with their statuses and typed `metadata` (`x-authkit-error-codes`). It is generated from the route catalog, and CI fails when it is stale. These conventions hold on every route, and the route-catalog tests enforce them:

- **Paths.** The JSON API is `/auth/v1/…` for an issuer at its origin's root, `{path}/v1/…` beneath an issuer's path; AuthKit owns the version segment. Browser OIDC (`/oidc/{provider}/…`) and JWKS (`/.well-known/jwks.json`) are unversioned protocol paths. A group is `/groups/{group_id}`, with `root` for the site.
- **JSON.** snake_case members and lower snake_case enum values. Ids are opaque strings: a resource's own is `id`, a reference is `<thing>_id`. Roles and permissions are qualified text (`channel:moderator`, `channel:posts:edit`).
- **Values.** Times are RFC 3339 in UTC. Durations are integer `*_seconds`; `TokenSet.expires_in` follows OAuth 2.0. Every documented member is always present: `null` when unset, `[]` when empty. Clients ignore members and enum values they don't know.
- **Requests.** A body is `application/json` (415 otherwise) of at most 1 MiB, and unknown members are refused (400). GET and DELETE take no body.
- **Statuses.** 200 is a result, 201 a creation (with any secret, shown only then), 202 accepted and 204 done, both without a body. DELETE is idempotent. Sign-in answers 200 with an `AuthResult` whose `status` names the next step.
- **Lists.** `{data, next_cursor}`, paged by `?cursor=&limit=`: the limit is 1–500, 50 by default, and cursors are opaque.
- **Errors.** `{error: {type, code, message, param, metadata}}`. The `code` is stable; the `message` is not contract. Every 5xx is `internal_error`, and 429 is `rate_limited` with `Retry-After`.
- **Credentials.** `Authorization: DPoP` carries a sender-bound JWT, every session's, with its proof in `DPoP`; `Authorization: Bearer` an unbound JWT or an API key (`<prefix>_st_<lookup id>_<secret>`). The refresh cookie is `__Host-authkit_rt_<hash>` (`authkit_rt_<hash>` over plain HTTP), one per issuer and tenant; cookie mounts refuse cross-site requests with 403 `origin_not_allowed`.

Additive: new routes, optional request members, response members, error codes and enum values, and new kinds in `/groups/{group_id}/members/{kind}/{id}` (only `users` today). Breaking (minor releases only): removing or renaming a route, member, code or value; making a request member required; changing a type, status or meaning.

## Tokens

Other services verify AuthKit's JWTs, so these are covered: each token's `typ` header, its claim names and meanings, the signature algorithms (ML-DSA-44/65/87, RS256/384/512, PS256/384/512, ES256/384/512, EdDSA), and JWKS at the issuer plus `/.well-known/jwks.json`.

| `typ` | Minted by | Claims |
|---|---|---|
| `access+jwt` | AuthKit, for a user | `iss sub aud iat exp`; `sid` or `device_key_id`; `jti auth_time amr acr mfa_enrolled`; `provider` after an identity-provider sign-in; `root_role` (display only); `entitlements`; `2fa_enrollment` on an enrollment-only token; `group_id` on a host's group-bound mint (`iam.AccessTokenOptions.Group`), which has no `sid`; the host's claims (`iam.AccessTokenOptions.Claims`), which may not reuse a name on this page |
| `at+jwt` (RFC 9068) | the authorization server, for a registered resource server | `iss sub aud client_id iat nbf exp jti scope permissions roles sid auth_time acr amr`; `email email_verified` with the `email` scope; `cnf` (`jkt`) when DPoP-bound; `authorization_details` (RFC 9396) and `act` (RFC 8693: the decided invoker after jwt-bearer; token exchange without an `actor_token` carries none) when granted; `group_id` on a token exchanged for one group; a jwt-bearer grant authorizer's claims, each named by an absolute URI. `aud` is the resource (or the issuer, for userinfo); `permissions` is the user's grants within the resource's ceiling; a jwt-bearer token carries `device_key_id` (its capability's key) and no `scope`, `sid`, `auth_time`, `acr` or `amr`; `roles` is informational |

New claims may be added, so verifiers ignore claims they don't know; `verify` also reads `email`, `email_verified` and `username` when an issuer sets them. Refresh tokens and API-key secrets are opaque.

## Configuration and files

- `Config` and `Deps` are Go values without serialization tags, and AuthKit reads no config file or environment variable. Their field names, types and documented defaults are part of the Go API.
- Rate-limit bucket names (`x-authkit-rate-limit` in the OpenAPI) are covered. Their values are not.
- The bootstrap manifest's YAML and JSON keys (`iam.BootstrapManifest`, `ParseBootstrapManifestYAML`) are covered. An unknown key is a warning, never an error.
- The key directory `keys.Watch` serves holds `keys.json` (`signing_keys` and `verify_keys`, each a list of `kid`, `alg` and a PEM, and `development`) and `totp.key` (with its `development:` prefix). Both formats are covered; see [keys](keys.md).

## Database

AuthKit owns its schema (`Config.Database.Schema`), and only `New` changes it: it creates or upgrades AuthKit's and River's tables through `Deps.Postgres`, whose role owns and uses them. From v1.58.0 its migrations start from one baseline and never change once released: a `New` upgrades a database of any release from v1.58.0 on, replicas booting together migrate it once, and an earlier build still boots on a database a later one migrated, so two apps sharing one account store upgrade one at a time. A database that ran a migration whose file differs from this build's, as every database built before v1.58.0 did, is refused before anything is applied (`migratekit.ErrMigrationEdited`, and `ErrMigrationsRequired` with `SkipMigrations`): rebuild it.

One thing in the schema is contract: host tables may reference `<schema>.users(id)` with a foreign key, `ON DELETE CASCADE` or `SET NULL`. The row outlives the account's recovery window and goes when AuthKit purges the account (30 days after deletion, or `Client.PurgeUsers`), once every `Deps.OnPurge` has succeeded. Every other table, column, index and function is private: don't read, write or reference it.

The only application data AuthKit keeps about an account is its public metadata, a JSON object. Only the host writes it (`Client.PatchPublicMetadata`, `ImportUsers`, the bootstrap manifest); no HTTP route does. Anyone may read it: `GET /me`, `GET /users` and every `iam.PublicUser` carry it as `public_metadata`. Keep any other per-account data, private data especially, in your own tables keyed by that foreign key.

## Events and hooks

- `Client.ListEvents` returns committed `iam.Event` records in scoped order. Event IDs, scope boundaries, cursor/retention behavior and versioned payloads are covered. Readers own their progress; unknown additive fields and kinds may be ignored.
- The other hooks in `Deps` (`OnPurge`, `NameAdmission`, `OAuthGrants`, `Entitlements`, `EntitlementHolders`, `ClientIP`, `Wrap`) and the senders keep their signatures and documented call semantics. The senders are `helpers/message.Sender`s, versioned with Helpers; they may receive messages of new `iam.MessageKind` categories, and AuthKit's wording may change in any release.

## Roles

[RBAC](rbac.md) describes the model and what happens when a host changes its role catalog. The model and the built-in permissions listed there are covered; new built-in permissions may be added.

## auth-ui

`@openrails/auth-ui` is published to npm at each release's version: pair it with the AuthKit of the same version. Its generated wire types and route table follow the HTTP contract. Its components, hooks and styles are not covered, so pin the exact version.

## Not covered

- `internal/…`, `cmd/…` and `examples/…`.
- Log lines, error `message` text, rate-limit values, and the order of `Client.Routes()`.
