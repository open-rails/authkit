# SCIM provisioning and user info

AuthKit is the directory: other services learn who a user is from it, four ways. It also keeps a [directory](#directory) of the users other issuers push to it.

| Way | For |
|---|---|
| [Push](#push) | a service that keeps its own copy: AuthKit sends every account, or those the host selects, to its SCIM 2.0 endpoint, such as another AuthKit's [directory](#directory) |
| [Pull](#pull) | a service that reads on demand: AuthKit's read-only SCIM 2.0 endpoint |
| [In process](#in-process) | a library embedded in the same binary: `Client.UserInfo()` is a `authkit/userinfo.Lookup`, `Client.Contacts()` a `helpers/message.Contacts` |
| [Token claims](#token-claims) | a resource server that meets a user on the user's first request |

What push, pull and in process show of an account: its id, its username (also the name; AuthKit keeps no other), its email **only once verified** (an unproven address may be someone else's), and whether it is active (neither deleted nor banned).

## Push

```go
cfg.Provisioning = []authkit.ProvisioningTarget{{
	Name:        "partner",
	URL:         "https://auth.partner.example/directory/scim/v2",
	BearerToken: os.Getenv("PARTNER_DIRECTORY_KEY"),
}}
```

- A target is a SCIM base `URL`, or without one an in-process service provider, `Deps.SCIMHandlers[Name]`. It authenticates with a static `BearerToken` (another AuthKit's [directory](#directory): an API key bound to your remote application there) or `ClientID` and `ClientSecret`: the client-credentials grant for `URL` as the resource (RFC 8707), its token endpoint and scopes discovered from `URL`'s protected-resource metadata (RFC 9728) and its authorization server's metadata (RFC 8414).
- Every change to what a SCIM User shows (creation, email or its verification, username, ban, deletion, restore, purge) records the account for each target in the change's own transaction, whichever code or SQL makes it: triggers on `users` write the outbox and `NOTIFY authkit_provisioning`.
- On that notification each app's listener (from `Start` to `Close`, on a connection of its own) queues the target's River job, which sends each pending account's latest state, one operation per account, in `POST /Bulk` requests within the target's advertised `maxOperations` and `maxPayloadSize` (`/ServiceProviderConfig`). A target without bulk gets the same operations as single requests. A change reaches the target within a second or so. The listener catches up every target when it (re)connects, so a change made while it was down is sent then. A target has at most one run waiting: with nothing pending, nothing runs.
- An account the target does not hold yet is `POST /Users` with `externalId` = the account id; afterwards `PUT /Users/{the target's id}`. Every resource carries `meta.lastModified`, when what it shows last changed, so a target keeps the newest of what it hears. A purged account is `DELETE`d. Deletion within its 30 days and bans push `active: false`; a temporary ban's end pushes `active: true`.
- Only what the target accepted leaves the outbox. An unreachable target, or one refusing a whole request, is retried from a second doubling up to an hour; a refused account waits its own backoff while the rest go on. Each retry, a temporary ban's end and a run that stopped at its 4-minute budget is scheduled at the instant it is due. A create the target answers 409 is matched to its user by `externalId` and replaced.
- A new target first gets every account (the initial sync, in bulk too). Nothing lists a target's users on a schedule: work follows changes, and a failed push stays pending until its retry is due.
- A `Selected` target gets only the accounts the host selects for it with `Client.ProvisionUsers(ctx, name, ids)`, such as a customer when their billing relationship begins, so a billing service never holds the rest. `Client.DeprovisionUsers` ends a selection, and the target is sent `DELETE`; a purged account leaves its selections the same way. `Selected` is fixed under the target's name: changing it refuses `New` until the target is renamed (a new target, synced afresh). The old name is then a removed target (below), so nothing is deleted at the receiver: turning an every-account target into a `Selected` one leaves every account it already pushed there, and the receiver's operator removes those (another AuthKit's directory: delete the remote application's users, or the application).
- Status: `Client.ProvisioningTargets` and `GET /auth/v1/admin/provisioning/targets` (`root:users:read`) give each target's `last_success_at`, `failing_since`, `last_error` and `backlog` (accounts waiting).
- A target removed from the configuration is forgotten, with its outbox, when its app's River fleet starts. AuthKit sends it no `DELETE`: what it holds stays there until its operator removes it. Apps sharing one account store each push to their own targets; every app's changes reach every target.

## Pull

With the [authorization server](authorization-server.md) on, AuthKit serves a read-only SCIM 2.0 service provider beneath the issuer: `{issuer}/scim/v2`.

| Route | Answers |
|---|---|
| `GET /scim/v2/Users/{id}` | one account, `id` its AuthKit id |
| `GET /scim/v2/Users` | every account by id, `startIndex` and `count` (at most 200); `filter` takes `id eq`, `userName eq` and `emails.value eq` terms joined by `or` |
| `GET /scim/v2/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` | discovery |
| `POST /scim/v2/Users`, `PUT`, `PATCH`, `DELETE /scim/v2/Users/{id}`, `POST /scim/v2/Bulk` | 501 |

It takes a client-credentials access token from this issuer for the resource `{issuer}/scim/v2` with scope `scim:read` (DPoP-bound or bearer). AuthKit declares that resource itself; a client lists it:

```go
cfg.AuthorizationServer.Clients = append(cfg.AuthorizationServer.Clients, authkit.OAuthClientConfig{
	ID:           "directory-sync",
	SecretSHA256: directorySyncSecretSHA256,
	GrantTypes:   []authkit.OAuthGrantType{authkit.GrantClientCredentials},
	Resources:    []string{issuer + "/scim/v2"},
})
```

Errors are SCIM's (`application/scim+json`): 401 and 403 with a `WWW-Authenticate` challenge, 400 `invalidFilter`, 404.

## In process

`Client.UserInfo()` returns a `userinfo.Lookup` (`github.com/open-rails/authkit/userinfo`): its `Get(ctx, ids)` returns the live accounts among ids, and `Search(ctx, query, limit)` those whose verified email or username contains query. Each read is current; nothing is copied. An embedded OpenRails takes `Deps.UserInfo: auth.UserInfo()`.

`Client.Contacts()` returns a `message.Contacts` (`github.com/open-rails/helpers/message`), where a sender reaches a person: User Intelligence's inbox and OpenRails' built-in notifier take it. `Recipients(ctx, scope, ids)` answers the host's own accounts (`scope.Issuer` empty) with their verified email, verified phone and username as the name, and an issuer's users (`scope.Issuer` set) from the [directory](#directory) of the group whose id is `scope.Tenant`, as `RemoteUserInfo` reads it. So a customer an application pushed reads like a native one.

## Token claims

A user access token for a resource carries `email` with `email_verified` only with the `email` scope (as OIDC has it: keep the address only when verified). `verify.Claims` reads them as `Email` and `EmailVerified`.

## Directory

A group whose persona has `RemoteApplications` keeps a directory of its remote applications' users, a SCIM 2.0 service provider (RFC 7643, RFC 7644) beneath the issuer at `{issuer}/directory/scim/v2`. Another AuthKit's [push](#push), Okta or Microsoft Entra ID provisions it, and a library reads it with `Client.RemoteUserInfo`.

**Tenant.** The credential names the directory (RFC 7644 §6.1): one issuer's users in one group. A user is its issuer and subject together (OpenID Connect Core §2, §5.7), so two issuers' users never mix, and another group's credential sees none of them (404).

- An API key bound to a remote application of its group: `iam.NewAPIKey.ProvisionsFor`, or `provisions_for` on `POST /auth/v1/groups/{group_id}/api-keys`. It is sent as `Authorization: Bearer` (RFC 6750 §2.1): a push target's `BearerToken`, or Okta's and Entra's secret token. It is deleted with the application.
- The remote application's own access token (client credentials, `sub` equal to `client_id`) for `Config.Resource.ID` ([resource server](resource-server.md)), carrying `<persona>:directory:manage` (or `:read`) within the application's role.

A credential with no application, or whose application is disabled, is refused 403. Reads need `<persona>:directory:read` in the group, writes `<persona>:directory:manage`.

```go
merchant := roles.Persona("merchant", authkit.APIKeys, authkit.RemoteApplications)
provisioner := merchant.Role("provisioner", merchant.Directory.All())
// For each pushing application, registered in its merchant's group:
key, err := ak.CreateAPIKey(ctx, iam.SystemIdentity(), group, iam.NewAPIKey{
	Name: "directory", Role: provisioner, ProvisionsFor: app.ID,
})
```

| Route | Answers |
|---|---|
| `GET /Users/{id}`, `GET /Users` | the users the tenant provisioned, by `startIndex` and `count` (at most 200); `filter` takes `externalId`, `userName`, `id` and `emails.value` `eq` terms joined by `or` (§3.4.2) |
| `POST /Users` | create (§3.3): 201 with `Location`; 409 `uniqueness` when the `externalId` or `userName` is taken |
| `PUT /Users/{id}` | replace (§3.5.1): what the body omits is cleared |
| `PATCH /Users/{id}` | `add`, `replace`, `remove` (§3.5.2), all or none |
| `DELETE /Users/{id}` | delete (§3.6): the user is deleted, not deactivated |
| `POST /Bulk` | up to 1000 operations or 1 MiB (§3.7), each on its own; `failOnErrors` stops early |
| `GET /ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` | discovery (§4); no credential needed |

- **User.** `externalId` is the user's subject at its issuer (an access token's `sub`) and is required; `userName` is required and unique among the issuer's users in the group. AuthKit keeps `displayName`, `name` (`formatted`, `givenName`, `familyName`), one address (the primary, else the first, with its `type`) and `active` (default `true`). Other attributes, another schema's included, are accepted and ignored (§3.3). A client's `meta` is ignored (RFC 7643 §3.1); the last write wins.
- **PATCH** takes Okta's and Entra's shapes: operations without a path, `op` in any case, a value filter on `emails` (`emails[type eq "work"].value`: one equality on `value`, `type` or `primary`), and `"True"`/`"False"` for `active`. One address is kept, so every `emails` path addresses it; an `add` whose filter matches nothing adds it with the filter's `type`, a `replace` is 400 `noTarget`.
- **Errors** are RFC 7644 §3.12 bodies as `application/scim+json`: 400 with a `scimType`, 401 with RFC 6750 §3's `WWW-Authenticate`, 403, 404, 409 `uniqueness`, 413.
- **Verified addresses.** SCIM's User has no verification flag (RFC 7643 §4.1.2), so an address pushed is one the issuer asserts; AuthKit's own push sends an address only once verified. Point only such a directory at it.

**Token claims.** With `Config.Resource`, a trusted issuer's user token carrying contact claims (`email` with `email_verified`, `name`, `preferred_username`, `updated_at`; OIDC Core §5.1) records them in its group's directory as it is verified, the newer of a token's claims and a push winning. A failure to record never refuses the request.

`Client.RemoteUserInfo(ref, issuer)` is the group's users of issuer as a `authkit/userinfo.Lookup`, keyed by subject: the email, the name (`displayName`, else `name.formatted`, else the given and family names) and the username. An inactive user (`active: false`) is absent. A library reads a customer's contact through it by the issuer and subject of the customer's token.

Retention: a SCIM `DELETE` deletes the user, and deleting the group deletes its directory.
