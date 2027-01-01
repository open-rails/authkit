# Subject, Invoker, Credential

Every request AuthKit verifies has three parts, and its authkit/auth `Identity` (`verify.Claims.Identity`) names each one:

- **Subject**: the account, native to `Issuer`, whose authority and money the request uses. It is a `user` or an `application`.
- **Invoker**: who actually acts. It is always set. It equals the subject (`{Issuer, Subject}`) unless someone acts on the subject's behalf: the actor an RFC 8693 `act` claim names (delegation), such as a workload acting for a user.
- **Credential**: how the request was proven: `session`, `device_key`, `api_key`, `personal_access_token` or `access_token`, with its own id. A credential is never the subject, so rotating keys or signing in on another device never changes who the subject is.

Authorization is the subject's grants, narrowed by what the credential carries (a token's permissions within its resource's ceiling). Limits and budgets are per invoker within the subject. Audit records all three.

| Request | Subject | SubjectKind | Invoker | Credential |
|---|---|---|---|---|
| a user signed in (browser) | the user | user | the subject | `session` |
| a user's device key | the owning user | user | the subject | `device_key` |
| a group API key | the group's account (its id) | application | the subject | `api_key` |
| a personal access token | its owning user | user | the subject | `personal_access_token` |
| an OAuth client's client-credentials token | the client | application | the subject | `access_token` |
| an OAuth client's token for a user (`at+jwt`) | the user | user | the subject; the `act` actor when it names one | `access_token` |

A group API key belongs to its group's account: every key of a group has the group's id as its subject, and the key is the credential. A personal token is a separate, optional user credential with a live permission ceiling; it carries no interactive sign-in or MFA assurance.

`Identity.SelfInvoked` reports whether the subject acts for itself. Only RFC 8693's actor claim (`act.sub`) names another invoker; the client a token was issued to (`client_id`) is the user's agent, not an invoker. Token exchange without an `actor_token` is impersonation (RFC 8693 §1.1) and carries no `act`; a jwt-bearer workload is named in `act` when the host's grant decision sets `Invoker`; with an empty `Invoker` the token carries no `act`.

## Authority comes from the credential's state

Every operation that depends on who acts (`Client.Can`, `SetGroupRole`, `Ban`, …) takes an `auth.Identity`, and reads its authority only from the credential's state (`Credential.State`): an `iam.CredentialState` that only AuthKit builds. It records the account the credential acts as, the sign-in it must stay signed in with, the ceilings a token carries and the group it is pinned to. Narrowing (`iam.Within`, `iam.PinnedTo`, `iam.InSession`) only shrinks it.

- verify's gates attach it to the identity of a request they verified.
- Your own code builds one with `iam.SystemIdentity()` (your code, with host authority), `iam.UserIdentity(id)`, `iam.APIKeyIdentity(id)` or `iam.ApplicationIdentity(id)` (checked at account level, with no sign-in), and never from request input.
- An `Identity` built as a literal, decoded from JSON, or stored by `verify.SetClaims` has no state and is refused, `Credential.Kind` `"system"` included, as is the zero `Identity`. Editing an identity's exported fields changes nothing it may do.

## Reading it

Behind a gate (`verify.Required`, `RequireSession`, `RequirePermission`, `Sensitive` and their adapters), `verify.VerifiedIdentity(ctx, client)` is the request's identity. It reads only what a gate over that authenticator verified: claims a host stored with `verify.SetClaims`, or a gate over another authenticator, prove nothing. `verify.IdentityFromContext` is the identity of whatever claims the context holds.

A library that guards its own routes takes `client.Authenticator()` instead ([RBAC](rbac.md#a-library-that-guards-its-own-routes)): its `Authenticate(r)` returns the request's `Verified`, whose `Identity()` this is. Native session access tokens carry no contact details, so it reads a local user's email and username from the account when the user is the subject, acts for itself, and the token carries neither. An OAuth client's access token may already carry the email, with the `email` scope.

Events (`Client.ListEvents`) record who made a change the same way: `subject_kind` and `subject_id`, `invoker_issuer` and `invoker_id`, `credential_kind` and `credential_id`.

## Registration

`Config.Registration` is `open` (the default), `invite_only` or `closed`. A sign-up proves its email or phone before the account exists: it stays pending until its code is confirmed. Unless `closed`, a contact proven by passwordless sign-in (`iam.RoutePasswordless`) creates its account, once invited when `invite_only`.

An invitation's code, an invite link's or an email invitation's, is the credential that admits a sign-up (under `invite_only` too) and lands the invitation's role in the same transaction, once. A code that is not live refuses the sign-up: `invitation_not_found` (unknown or used), `invitation_revoked` or `invitation_expired`. Two sign-ups with an invitation skip the code:

- An emailed invitation registered at the address it went to: its code reached that mailbox alone (the inviter never sees it), so the address is proven.
- Any invitation where the address's channel cannot deliver (no email sender, or none for SMS): the account is created at once and its contact stays unproven, as for the setup link's owner. Without that code step, an invitation's holder learns whether an address already has an account (`email_in_use`).

The host operations (`CreateUser`, bootstrap, imports, SCIM) work in every mode, and the accounts they create sign in by password with an unproven contact, as does an invitation's account where no code could be sent. Such an account stays unproven: no code is sent for it, normal sign-in checks (2FA, restoring a deleted account) still apply, and so do proof-dependent restrictions, including adding sign-in methods.

A sign-up waiting on its code answers 202 `{"challenge": "…"}`, and `POST /verify/confirm` takes `{"challenge", "code"}` (or the emailed link's `{"token"}`). A resend, or anyone's `POST /verify/request` for the address, sends another code under its own challenge and leaves the first good, so nobody can spend someone else's sign-up code; see [HTTP](http.md#client-addresses-and-rate-limits).

## Network accounts

A network account, such as a shopper's at openrails.app, is an ordinary user who proved an email or phone and accepted the network's agreements. The id merchants see is its `sub`, the user id: public (OIDC Core §8), stable, never reassigned.

**Agreements.** `Config.Agreements` declares documents (`key`, `version`, `url`); every sign-up accepts those marked `sign_up`. A sign-up by password (`agreements` on `POST /register`), code (`agreements` on `POST /passwordless/confirm`; the code stays good for the retry) or identity provider (`agreements` on the JSON start) without them is `agreement_required` (409), whose metadata names each one with its version and URL. Each acceptance is kept, append-only, with its channel (`registration`, `account` or `host`), address and user agent. A signed-in user accepts with `POST /me/agreements`; a completed sign-in's `agreements_due` lists what is due now: a `sign_up` document the account has not accepted at its current version. An OAuth client's `Agreements`, and for a group's client those marked `group_clients`, must be accepted before its approval. Hosts read acceptances with `Client.UserAgreements` and gate their own features on a document's current version; `Client.AcceptAgreements` records one accepted in the host's own flow. Each newly accepted version is a `user.agreement_accepted` event (`agreement`, the version as `current`).

**How it signed in** (`amr`, RFC 8176): `email` for a code sent to a proven email, `sms` for one sent to a proven phone, `swk` with `mfa` for a passkey (user-verified), `swk` alone for a Solana wallet, `pwd` for a password, `oauth` for an identity provider, `device_key` with `email`, `otp` and `mfa` for a device-key sign-in; a second factor adds its method with `otp` and `mfa`.

**One account per contact.** An email or phone is tied to one account at a time within a tenant, by a unique constraint, whether proven or not. Uniqueness is per tenant: apps that share a tenant share accounts, while the same address in two tenants is two separate accounts. Proving one an account holds (a code sign-in) signs into that account, never into a second one, and registering with it answers like a free address (so the answer reveals no account) while its owner is notified instead. Changing to another contact (`PUT /me/email`, `PUT /me/phone`, once the new one is proven) releases the old one at once: another account may then sign up with it or move to it by proving it. Of two accounts moving to one contact at once, exactly one gets it. A number its carrier gives someone else stays its account's until the account changes it, as a mailbox would: whoever proves it signs into that account.

**Phone-only accounts.** An account whose only proven contact is a phone, and that holds no passkey, proves the phone again on every new device: a password or provider sign-in there is `device_verification_required` with a code by SMS, whatever the new-device limit says; an SMS code or passkey sign-in already is that proof. A device it proved is recognized for 30 days. Adding a proven email or a passkey makes it an ordinary account.

**Devices in iframes.** On HTTPS the device cookie is issued twice: `SameSite=Lax`, and `SameSite=None; Partitioned` (CHIPS). Inside a third-party iframe only the partitioned one comes back, keyed to the top-level site, so a device signs in there once and is recognized there again.

**Passkeys in iframes.** A passkey belongs to the relying party (`Config.FrontendURL`'s host), not to the site that frames it, so one created while buying at one merchant signs the person in inside the same iframe at another. A ceremony inside a cross-origin iframe of the frontend's origin (client data `crossOrigin: true`) passes only with `Deps.PasskeyTopOrigin`: when the client data names the framing page (`topOrigin`, Chrome and Firefox), the hook must admit it; when it names none (Safari), the ceremony passes on its own origin (WebAuthn L3 §7.1, §7.2). Without the hook every such ceremony is refused. The embedding page grants `allow="publickey-credentials-get; publickey-credentials-create"` on the iframe. Safari never creates a passkey in a cross-origin iframe: auth-ui then offers "Continue in a new window", which opens `GET /passkeys/window` (served by the mount, so it must share the frame's origin, the frontend's). The frame begins and finishes the ceremony with its own session; the window, which trusts only its opener on its own origin, runs `navigator.credentials.create` on a click and posts the credential back (`client.registerPasskeyInWindow`).

**Messages.** `Deps.Email` and `Deps.SMS` are Helpers' `message.Sender`: `message/email` (SMTP) and `message/twilio` send directly, and a host may pass its own sender, such as a queue that records what it sends. AuthKit writes each message's words (English, or Spanish for `es`), calling the site by `Config.FrontendURL`'s host, and addresses it to one email address or one number, the account's in `To.UserID` when there is one. Its `Category` is `authkit.` and its `iam.MessageKind`. A message carrying a code or a link is `Sensitive`, since every link AuthKit sends grants access: a sender sends it at once and never stores it. A notice (`contact_changed`, `device_key_enrolled`, `mfa_reset`, `welcome` and the account notices) is not.

A host that renders its own words switches on `Category` and reads the facts by key (`Message.Value(key)`); the link is `Message.Link`. `code` is the shown `FieldCode`; every other field is `FieldData`, which the direct senders do not show. Times are RFC 3339 UTC; `username` is present when the account has one.

| Category | Link | Fields |
|---|---|---|
| `authkit.verification` | yes, except `two_factor_setup` and `device_key_enrollment` | `code`, `purpose` (`signup`, `contact_verify`, `contact_change`, `passwordless_login`, `two_factor_setup`, `device_key_enrollment`), `expires_at`, `username` |
| `authkit.login_code` | no | `code`, `expires_at`, `username` |
| `authkit.new_device_code` | no | `code`, `expires_at`, `username` |
| `authkit.password_reset` | yes | `expires_at`, `username` |
| `authkit.account_exists` | yes, a reset link | `expires_at`, `username` |
| `authkit.invite` | yes | `expires_at` |
| `authkit.welcome` | no | `username` |
| `authkit.contact_changed` | no | `contact` (`email`, `phone`), `old_address`, `new_address` (absent when it was removed), `username` |
| `authkit.device_key_enrolled` | no | `device_label` (when the key has one), `enrolled_at`, `username` |
| `authkit.mfa_reset` | no | `username` |
| `authkit.password_changed` | no | `username` |
| `authkit.two_factor_disabled` | no | `username` |
| `authkit.new_sign_in` | no | `signed_in_at`, `ip` and `user_agent` (when known), `username` |
| `authkit.deletion_requested` | no | `purge_at`, `sign_in_restores` (`true`, `false`), `username` |

**Text messages.** `SMSCountries` (ISO 3166-1 alpha-2, by the number's real region: `+1 876` is Jamaica, not the US) refuses any other number with `phone_country_not_allowed`, and a number no person texts from (premium-rate, shared-cost, toll-free, personal, UAN, pager or voicemail ranges, by libphonenumber) is `phone_number_not_allowed` with that type as `metadata.reason`, both before anything is looked up or sent. Every message also spends the `sms_number`, `sms_account`, `sms_address` and `sms_country` rate-limit buckets (Redis when configured), whatever route sends it, with two exceptions: a `contact_changed` notice to a number the account just replaced is never withheld, and a headless Client (no HTTP surface) applies no send limits. A code that proves a number someone typed (a code sign-in, sign-up, contact change or SMS second-factor setup) also spends `sms_range` and `sms_client`: `sms_range` counts such texts per block of 10,000 numbers (the number without its last four digits) and `sms_client` per client `Deps.RequestClient` names (on a network, the merchant whose checkout a request comes from); a code sign-in that proves the number gives its text back to both, so they count only traffic that never converts, as Twilio's Fraud Guard does. A code start past `sms_number` or `sms_account` answers as one that sent and sends nothing; any other text past a limit is `rate_limited`. A number `Deps.SMS` refuses (`message.Refuse`) is `phone_number_not_allowed` too, with the refusal's reason, never a delivery failure, and never closes text messages: Helpers' `message/twilio` refuses this way for its account's Geo Permissions (21408), SMS Pumping Protection (30450, 30453), opted-out recipients (21610) and numbers it cannot reach or that are not mobile (21211, 21612, 21614, 30005, 30006); enable Geo Permissions for your countries and SMS Pumping Protection in the Twilio console. Set its `Domain` to `Config.FrontendURL`'s host: a texted code then ends with the origin-bound line `@<domain> #<code>` (WICG origin-bound one-time codes).

**Account notices.** Once a change commits, AuthKit tells the account through `Deps.Email`, or `Deps.SMS` when the account has no email: `password_changed` (changed, reset, or set with `UpdateUser`), `two_factor_disabled` (`DELETE /me/2fa`, or removing the last factor), `new_sign_in` (when, IP address and user agent) and `deletion_requested` (the purge date, and whether signing in restores the account); their fields are in the table above. `contact_changed` goes to the email or phone replaced or removed, on its own channel, whoever changed it. A new browser is a device cookie the account has not signed in from for 30 days; the account's first device in 30 days, a client without the cookie, a device-key sign-in and a device proved with a `new_device_code` send nothing. No notice carries a code or link, and a failed or refused send is logged while the change stands.

**Bots.** With `Deps.Captcha` (`adapters/captcha`: Cloudflare Turnstile or hCaptcha, checked through the provider's siteverify API), `/passwordless/start` and `/register`, the two starts that text or email a code to any address the caller names, need `captcha_token`, the widget's answer: a missing, refused or off-site token (`captcha.Config.Hostnames`) is `captcha_failed`, and a provider that cannot tell is `captcha_unavailable` (AuthKit fails closed). `GET /capabilities` names the widget (`captcha: {provider, site_key}`); auth-ui's `ContactSignIn` and `RegisterForm` render it, invisible unless the provider needs the person, and a custom form mounts `<Captcha />`. Allow the provider's script and frame in your CSP.

**Deletion.** `DELETE /me` is recoverable deletion: 30 days, then `Deps.OnPurge` on every account issuer, then the purge. Deadlines live in the account database. Each issuer has one `authkit_account_delete_due` batch job, scheduled at the earliest `purge_at` of the deletions it receives: the transaction that deletes an account (or `PurgeUsers`, which moves `purge_at` to now) schedules every account issuer's batch in that issuer's own queue and fleet. A batch reads due records in batches of 100, performs that issuer's pending required cleanup, and snoozes until the next `purge_at`; with no deletion pending there is no job. `Start` schedules the batch for deletions an earlier release recorded. A restore before `purge_at` leaves that run nothing to do. A failed or offline issuer leaves its receipt pending, preventing hard deletion. The final completed cleanup purges the account, with its sign-in history (IP addresses and user agents) in the same transaction; a failed cleanup or purge is retried after as long as it has been overdue, from a minute up to a day. Accounts are never purged before their deadline, and each failed account is isolated from the rest of the batch. Permanent deletion begins within seconds of the recovery window closing. `Deps.DeletionCheck` runs first and may refuse with `iam.RefuseDeletion(reason)`, such as while the user's cards still pay subscriptions: `deletion_refused` (409) with `metadata.reason`. It is never asked about a staff or host deletion. A network host revokes what the account linked (merchant links, wallet cards) in `OnPurge`, idempotently on the deletion's `ID`.

**Restoring.** Someone who deleted their own account comes back by signing in, inside the 30 days. Every sign-in ends at `status: account_recovery_required` once its proof is complete: a code to the account's contact, a passkey, a provider or a wallet, plus any second factor. A password alone is not a proof here, so it gets the code step first (`verification_required`), the same answer a pending sign-up gets; nothing about the deletion shows before that proof.

`recovery.token` is opaque and is no session. It works once, only at `POST /account/recovery/confirm`, and lasts 10 minutes or until `purge_at`. Confirming restores the account and answers the rest of the sign-in as an `AuthResult`, which is `complete` unless a step such as a new-device code is due. `204` means the account is back but this answer signed nobody in: the client signs in again. Not confirming leaves the account deleted. auth-ui's sign-in steps do all of this.

`POST /device-keys/enroll/finish` refuses with `account_recovery_required` (409), its metadata the same `token`, `expires_at` and `purge_at`. No key is enrolled, and the ceremony stays live: confirm the token (`204`), then repeat the same finish.

An account deleted by staff or the system, or banned, gets `account_disabled` or `user_banned` once its sign-in's proof is right (a wrong password answers `invalid_credentials`, as for any account; `user_banned` carries the ban's end as `metadata.until`, null for one without an end), and only `RestoreUsers` brings the first back. An account whose stored password hash cannot be checked answers `password_reset_required` to any password; [SECURITY](../SECURITY.md) lists what a sign-in shows. Past `purge_at`, sign-in answers `account_recovery_expired` and queues the issuer's batch now, so once it has purged the account its address signs up fresh.

**Imported deletions.** `ImportUsers` deletes an account as the system would have at the row's `DeletedAt`, a new one or, with `ImportMerge`, a live one: the window runs from that instant, so a deletion older than 30 days is purged by the issuer's next batch, after `Deps.OnPurge`. A `DeletedAt` in the future or before the account's creation (on a merge, the creation the merge leaves) is `invalid_deleted_at`, and the account stays as it was.

**Imported bans.** A ban another system imposed keeps the start it recorded, or none. An `ImportUsers` row's `Ban.At`, or `Ban`'s `At` for a host's later sync, keeps a known start; a nil `At`, or `Ban`'s `StartUnknown`, stores a ban of unknown start (`ban.at: null`), never the import's time. Only the system identity (`iam.SystemIdentity()`) states a start through `Ban`: an administrator's ban, and every ban through the HTTP API, begins now. A start in the future or before the account's creation (on a merge, the creation the merge leaves) is refused: `invalid_ban` on an import row, `invalid_request` from `Ban`. A ban is in force from when it is recorded until its `Until`; its `user.banned` is dated at its start, or when it was recorded if that is unknown.

## Host provider reconciliation

`Client.LinkProvider` adds an external sign-in identity as trusted host code.
`Client.ReconcileProvider` conditionally adds, removes or replaces one issuer's
identity, for example when synchronizing identities from a source system:

```go
err := client.ReconcileProvider(ctx, userID, oldSubject, iam.ProviderLink{
    Issuer: issuer, Subject: newSubject, Provider: slug, Email: email,
})
```

An empty `oldSubject` expects no link; an empty `newSubject` removes the link.
Issuer and subject values are trimmed as in `LinkProvider`. If the desired
subject already matches (including no link), the operation succeeds without
writes, even with a stale expectation. Metadata is left alone on that no-op. Otherwise, the current subject must equal the expected subject:
`iam.ErrProviderSubjectMismatch` (`provider_subject_mismatch`, 409) refuses a
stale change. Hosts should keep their imported subject as the expectation;
this operation does not establish source provenance or authorize an overwrite
of a different subject.

Replacement commits atomically under the account lock. Other issuers are
untouched. An issuer/subject held by another account is
`iam.ErrProviderAlreadyLinked`; a missing, deleted or other-tenant account is
`iam.ErrUserNotFound`. Removing a verified link refuses
`iam.ErrCannotUnlinkLastLoginMethod` when no sign-in method would remain,
using the same rules as self-service unlink: configured verified providers,
a password, a passkey, an enabled device key, or a passwordless contact with its
sender configured. An unverified imported claim is removable. A replacement can
replace the sole sign-in method, provided the resulting account can still sign
in. Include the configured provider name when linking or replacing.

Like `LinkProvider`, this is a trusted tenant Client operation, takes no
operation options, and has no HTTP route. Hosts must never expose it directly
to untrusted request input. Browser linking and unlinking keep their existing
session and recent-sign-in requirements.

Provider reconciliation emits no events, matching self-service link and unlink.
