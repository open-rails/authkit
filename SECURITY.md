# Security

## Reporting a vulnerability

Report it privately. Don't open a public issue, pull request or discussion.

Email the contact address on the [Open Rails GitHub organization](https://github.com/open-rails). Include the version or commit, what an attacker can do, and a reproduction if you have one. We'll confirm we got it, ship the fix in a release, and agree a disclosure date with you.

## Supported versions

Only the latest v1 release gets security fixes. Upgrades within v1 are additive ([stability](docs/stability.md)).

## Security contracts and regression coverage

The critical suite uses real PostgreSQL, Redis, HTTP servers and public clients. Its named scenarios and initial scope are described in [critical/README.md](critical/README.md). CI rejects skipped or missing selected scenarios and retains govulncheck and Trivy. The table distinguishes implemented regression coverage from expansion work; it is not a claim that every input or optional protocol has been tested.

| Contract | Critical regression coverage |
|---|---|
| Host operations such as bootstrap/import are trusted embedded capabilities. A fabricated identity does not gain request authority; unverified imported contacts cannot be adopted for privileged provisioning. | AK-J02, AK-J15 |
| Sign-up, the availability check and contact changes do not reveal whether an email address or phone number has an account while verification is required; only the owner is told of the attempt. | AK-J03-C06 |
| An account a host operation created (an import, `CreateUser`, SCIM, the setup link) signs in by its password with its email or phone unproven, and the sign-in proves neither. | `TestCriticalUnprovenPasswordSignIn` |
| Public identity projections exclude private contact and credential data. Tenant-bound lookups retain the selected directory and do not reidentify an actor. A tenant view reads, deletes and purges only its own tenant's groups. | AK-J02-C01/C05/C07 |
| Permissions come from live authority, not role claims supplied by the caller. Group and personal credentials stay within their issuer, scope and permission ceiling. | AK-J15, AK-J16, AK-J17 |
| Asymmetric JWT verification rejects wrong keys, algorithms, token profiles, issuer, audience and expired/future time bounds; each key verifies only its own algorithm, and `none`, HMAC and critical headers are refused. DPoP binds proofs to key, request and token, with replay protection. | AK-J13, AK-J14, AK-J55 |
| Stateless `Verify` and `verify.Required` can admit an unexpired token after logout. Live session/permission gates and `Client.Authenticator()` refuse it. Refresh concurrency returns one successor; password changes, ban, deletion and revocation retire authority. | AK-J05; AK-J31-C01/C02 |
| Cookie refresh transport keeps refresh tokens out of JSON. Cookies are HttpOnly, Secure on HTTPS, SameSite=Lax, scoped by issuer/tenant; origin and fetch-site checks reject cross-site mutations. The issuer and frontend must be https, plain http only on loopback. | AK-J01-C06; AK-J31-C05 and the browser suite |
| Wrong passwords are limited per client address (an IPv6 /64) only: no budget counts an account's failures, so nobody can lock an account out by guessing at it. | AK-J04-C10 |
| Route budgets apply before authentication. Exactly one client-address posture is declared, and forwarded client-address headers are trusted only from configured proxies. While the replay store fails, single-use proofs are refused rather than kept in one process. | AK-J04-C10; AK-J14-C06; AK-J31-C06/C09 |
| Password, contact, device and MFA proofs do not issue authority for the wrong account, scope, expired proof or replay. Required MFA cannot be satisfied by email-only elevation. Sensitive mutations, tenant creation and renaming included, require recent proof tied to the active session. | AK-J03, AK-J04, AK-J06, AK-J07, AK-J08, AK-J33, AK-J37-C07 |
| Group-owned API keys survive their creator's departure or deletion. Revocation, expiry, role deletion and group lifecycle retire them. User-owned personal tokens remain limited by their owner's live authority and never become an interactive account session. | AK-J16, AK-J17 |
| Account deletion remains recoverable only within its allowed lifecycle. Due cleanup retries failures, fences restoration while purging, catches up on restart and preserves live credentials during maintenance. | AK-J25, AK-J32 |
| The retained event log contains committed events, supports independent readers and explicit cursor expiry, and enforces current scoped read authority. | AK-J26 |
| Every HTTP answer is `no-store` except the successful answers of public metadata (JWKS, capabilities, authorization server metadata). | AK-J31-C08 |
| Signing and TOTP key files another account can write refuse to load; a hot reload to one keeps the last good keys. | AK-J01-C05 |
| Malformed/oversized JSON and unsupported body media types fail without changing the account. Real store outages remain distinct from known-invalid credentials; external sender/provider failure does not issue a session. | AK-J31-C04/C06 |

Password sign-in does not hide every account. One whose stored hash cannot be checked (imported as `iam.HashLegacyResetRequired`, or with an unknown algorithm or an invalid hash) answers `password_reset_required` to any password, without a password check. A banned account, or one staff or the system deleted, answers `user_banned` (with the ban's end) or `account_disabled` once its password is right. A wrong password for any other account, banned and passwordless ones included, answers `invalid_credentials` as slowly as for a missing one (AK-J04-C08/C09).

Optional provider, passkey, device-key, OAuth federation/consent and directory synchronization have selected admission probes in the initial suite; their full successful protocol journeys are expansion work. Password hashing/storage algorithms and memory-budget protection remain runtime contracts of `internal/password`, `internal/apikey` and `internal/engine`; the initial suite does not claim complete load, cryptographic implementation or log-redaction auditing.

## Your part

- Serve AuthKit over HTTPS.
- Declare exactly what sits in front of it, once: its proxies (`HTTPConfig.TrustedProxies`, with `CloudflareProxies` where Cloudflare fronts it), `DirectPeerIP` for none, or your own `Deps.ClientIP`. A wrong answer puts every client in one rate-limit budget, or lets clients choose their own address.
- Running more than one replica, set `Deps.Redis`. Otherwise, and while Redis is down, each process keeps its own rate-limit budgets.
- Keep the key directory (`KeysConfig.Path`: `keys.json` and `totp.key`) readable only by your server. See [keys](docs/keys.md).
