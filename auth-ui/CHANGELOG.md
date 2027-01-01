# Changelog

## Unreleased

- A banned member reads when the ban ends, in their language and local time (`errors.user_banned_until`), where the server states it (`user_banned`'s `metadata.until`); a host that words only `errors.user_banned` keeps its text.
- `AccountProfile` fits a phone: the name takes its own line and wraps when long, with the name action and "Log out" below it. They ran out of the card.
- `LoginForm` asks for a username, email or phone number (`fields.usernameEmailOrPhone`, `validation.usernameEmailOrPhoneRequired`). `ForgotPasswordForm` says that a username does not work there (`resetPassword.emailOnly`, `emailOrPhoneOnly`), and asks for an email address alone where the server sends no text messages (`resetPassword.requestEmailDescription`). A `rate_limited` refusal says how long to wait (`errors.rate_limited_in`); a host that words only `errors.rate_limited` keeps its text. `RegisterForm` shows `password_compromised` at the password, and drops a refusal once its field changes.
- A browser whose session is bound to another key, or to none, settles signed out. `/token` refuses it `sender_proof_required`, which `AuthClient` took for an outage: it stayed `loading`, so `ready()` and every `authFetch` waited forever. A refused proof is now sent once more, fresh and with the key another tab's sign-in may have stored since; refused again, the session ends and its hint is forgotten.
- **Breaking:** `AuthClient.listEvents` takes `types` (sent as a repeated `type`), not `kind`; `AuthKitEvent` has no `kind`. The error code `subject_mfa_required` and its messages are gone; `event_kind_removed` is new.
- **Breaking:** the account inbox moves to User Intelligence's `@openrails/user-intelligence-ui`, which takes the host's authenticating `fetch`. Removed: `NotificationBell`, `NotificationInbox` and their props types; `useNotifications`, `useNotificationInbox`, `useNotificationUnread` and `NotificationInboxOptions`; `AuthClient.notifications` and `NotificationListOptions`; the wire types `NotificationItem`, `NotificationPage`, `NotificationMutation`, `NotificationMutations`, `NotificationOrigin` and `NotificationRecipient`; `Capabilities.notifications`; the error code `notification_conflict`; and the `notifications` messages of every locale.

- A users overview: `UsersAdmin` shows registrations today, daily and monthly active users and stickiness, with a daily chart over 7, 30, 90 or 365 days and a table view, at `basePath/overview`; each figure's info icon defines it. `UsersOverviewTiles`, `UsersOverviewChart` and `UsersOverview` place the same pieces on a host's own page, outside the console's router, and `AdminClient.userMetrics` reads `GET /admin/metrics/users`. Chart columns take the host's `--chart-1` under the inherited theme.
- With `tenantId`, a person whose only role is in root (`root:admin`) can open `UsersAdmin`: the empty `persona` that `GET /me/permissions` answers for a group they hold nothing in is no longer a `tenant_scope_mismatch`. That error now reads in plain words, has no "Try again" button, and logs the expected and received ids to the browser console.
- A browser whose clock is wrong signs in and stays signed in. Every DPoP proof carries the server nonce its origin last sent, and a `use_dpop_nonce` refusal is sent once more with the new one (`AuthClient` and its resource tokens, which share its nonces, and `IssuerClient`), so AuthKit judges the proofs by its own clock. `authFetch` no longer takes a host API's `use_dpop_nonce` for an expired token.
- `IssuerClient` counts an ID token's lifetime (`exp - iat`) from its receipt, as it does an access token's: a clock ten minutes fast no longer refuses a fresh ID token at sign-in, nor makes `getIDToken()` answer null.
- `IssuerClient` without `persist` refreshes a DPoP-bound session bound at once: it lost the binding between refreshes, so each refresh first went out unbound and was refused.

- **Breaking:** `AuthClient.stop` and `IssuerClient.stop` are gone: `start()` is counted and returns its own stop, and a client runs until its last start stops. Two `AuthProvider`s on one client no longer stop each other's refreshes.
- **Breaking:** the notification widgets no longer poll. `NotificationBell`'s `unreadRefreshInterval`, `NotificationInbox`'s `refreshInterval` and the hooks' `refreshInterval` option are removed. The unread indicator reads when the bell opens, when the page is shown, focused or back online, and after a change, each read only its own; "Show more" reads the next page alone, and a reload reads the shown items in one request instead of one per page.
- Token refresh is planned from the token's `expires_in` counted from its receipt (`session.expiresAt` is that local-clock instant), so a fast clock no longer refreshes in a loop. A refresh comes at most half the lifetime early and never within 30 s of the last; failures back off from 5 s to 5 minutes, and a refresh due while the page is hidden waits until it is shown. `IssuerClient` uses the same scheduler and keeps refreshing while hidden.
- A browser with nothing to restore (no session key, no hint) settles signed out at once, so `ready()` and every `authFetch` stop waiting a round trip for the restore. The restore still goes out, since its answer issues the sign-in device cookie. An anonymous GET (`getCapabilities`, availability checks) carries no DPoP proof, so reading capabilities makes no key, and a closed `SignInDialog` reads nothing.
- The stylesheet installs when the first auth-ui surface mounts (a dialog's when it opens), not when the package is imported, and is bundled once however many entries a host imports; `sideEffects` lists only the CSS. A host that imports only helpers or hooks from the root entry no longer carries the 145 KB sheet. Computed styles of dialogs and popovers are unchanged.
- The admin components load another language's words when first shown in it, instead of bundling all six. The TOTP QR encoder loads with an enrollment.
- Resend countdowns re-render once a second instead of four times.

- **Breaking:** a user's `created_at` is `string | null`: null when unknown, for an imported account whose source recorded none. The admin pages show it as "Unknown".
- **Breaking:** a ban's `at` (`BanState`) is `string | null`: null when its start is unknown, for a ban another system imposed and recorded no start of. No admin page shows a ban's start.
- A username keeps its case: `register`, `checkAvailability`, `checkUsername`, `completeSetup`, `updateProfile`, `generateUsername`, `getUserByUsername` and the session hint send and keep the spelling, `RegisterForm` no longer lowercases what is typed, and `AccountProfile` shows the name as spelled. The server compares names by key ([usernames](../docs/usernames.md)).
- **Breaking:** `readInvitation` answers `{ code, kind: "email" | "link" }` (`InvitationLink`, was `{ code, registers }`), which `AcceptInvitation`'s `invitation` takes. Either kind's code signs its holder up.
- `AcceptInvitation` signs the visitor up with either kind of invitation; a sign-up the server answers at once (no email, or an emailed invitation registered at its own address) has no code step, and the page says when the new address is unverified. `MembersAdmin` says a link not sent by email is handed over privately: whoever uses it first gets the role.
- `OwnerSetup` is the first administrator's page (`/setup` beneath AuthKit's `FrontendURL`): it spends the setup link the server logged (`readSetupToken(location.hash)`, `AuthClient.completeSetup`) on the owner account, then finishes the second-factor enrollment the owner role needs in place.
- `AcceptInvitation` is the invitation landing page (`/invite`, `readInvitation(location.hash)`, reading an invite link's `#link_code=` or an email invitation's `#invite_code=`): signed out, it signs in, or up with an emailed invitation, which then holds its role; signed in, it accepts the invitation (`redeemInvitation`).
- `MembersAdmin`'s invite form says when email is unavailable and shows an email invitation's link to share; `AuthAdmin` leaves out sections whose routes the server does not serve (`/capabilities` `route_groups`).
- **Breaking:** a typed code is confirmed with the challenge its start answered. `startPasswordless`, `requestVerification`, `changeEmail` and `changePhone` resolve to `{ challenge }`, and `register` to a `SignInResult` or `{ challenge }` instead of `null`. `confirmPasswordless` and `confirmVerification` take `{ challenge, code }` (or a link's `{ token }`); an `identifier` beside them must be the code's address. A `verification_required` result carries `verification.challenge`. `useLogin`'s `code` and `signup_agreements` steps, `useRegister`'s `verify` step and `useContactVerification`'s `code_sent` step hold the current challenge, and a resend replaces it. `useLogin().sendCode` refused as too soon moves on to the code step only when this client already holds a challenge for that address; otherwise the refusal is its error.
- The restore step says when an account goes for good, as "in 19 days, on Nov 24" in the page's language, and Restore signs the person in whichever way they signed in. `confirmAccountRecovery` now answers a `SignInResult`, or `null` when the account is back but the person must sign in again. `useLogin` no longer keeps the password.
- `PasswordlessLink` lands AuthKit's emailed sign-in link (`Frontend.PasswordlessPath`) and finishes every later step in place, restoring a deleted account or a second factor included. `useLogin` gains `confirmLink`.
- The delete panel no longer calls deletion irreversible: it states the 30 days to restore.

- Native `createAuthClient` accepts `sessionKeyName` for independent DPoP keys when several account directories share one API URL. Use a distinct `sessionHint.key` too; the default storage names remain unchanged.

- Admin dates and language names follow the admin root's `language` instead of the browser locale, and entitlements read as titles ("Premium"), the way roles do.

- Native account notification inbox and bell components, plus the shared inbox hook, use the AuthKit notification client directly. Cursor pagination, keyboard handling, read/archive state, unseen withdrawal and account-switch invalidation are covered by the real-service browser suite. The existing notification-page hook retains its awaited refresh contract.

- `readStepUpRequired` (and so `useStepUpGuard`) also recognizes another API client's step-up error: status 401, code `step_up_required` and valid `step_up_methods` metadata, as OpenRails billing-ui throws. Re-authenticating retries the original write.

- Required enrollment offers platform passkeys and FIDO2 security keys with PIN/biometric user verification. Passkey sign-in requires no redundant OTP. Passkey-only account settings expose backup-code generation; recovery-only login challenges use a text code field and the backup-proof protocol.

- A refused cold-start refresh no longer invalidates an independent sign-in
  already in flight. Explicit sign-out and account switches still invalidate
  stale authentication results.

- Account password changes authenticate before showing a single new-password
  field, preserving browser password-manager metadata and provider step-up.
- Shared account profile and compact security panels, link-only social/wallet
  sign-in dialogs, and a single "Sign out everywhere else" session action.
- Session restore survives temporary backend outages; refresh cookies are
  isolated by issuer while compatible legacy cookies migrate safely.
- Server-generated usernames use app-owned name pools with three random digits;
  validation and profile display use consistent lowercase usernames.

- `UsersAdmin` and `UserAccountSummary` (AuthKit #453): the user directory
  (search, status, root-role and entitlement filters, sort and a total in the
  URL, cursor pages) and each account's page: status, role and entitlement
  badges, details with copy, profile edit, ban with a reason and an end,
  unban, delete and restore by typed confirmation, live sessions and sign out
  everywhere, sign-in history by kind, the root role, and root invitations.
  `userPanels(user)` and `confirmWarnings(user, action)` take the host's
  panels and warnings; `useUsersAdminAccess` hides the tab. Client:
  `listUsers`, `getUser`, `updateUser`, `deleteUser`, `restoreUser`,
  `banUser`, `unbanUser`, `listUserSessions`, `revokeUserSessions`,
  `listUserSessionEvents`, `setRootRole`, `removeRootRole`. Admin words for
  `account_authority_escalation`, `cannot_target_self` and `last_owner` in
  six languages.

- Admin foundations (AuthKit #453): the `@openrails/auth-ui/admin` entry with
  `createAdminClient` (AuthKit's group routes and `GET /me/permissions`, over
  any `authFetch`; `ADMIN_ROUTES` held to the route catalog),
  `useGroupAdminAccess`, `useHistoryNavigation` and the admin message bundles
  in six languages. A build test keeps admin code out of the customer
  entries.

- Group admins (AuthKit #453): `MembersAdmin` (members, role changes, the
  `?role=` filter, invitations by email or link), `RolesAdmin` (declared and
  custom roles, an editor that grants only what the editor holds,
  `permissionHelp`), `ApiKeysAdmin` (mint with a role, secret shown once,
  revoke) and `OAuthClientsAdmin` (register, edit, disable, rotate the secret,
  delete), each taking `auth`, `group`, `basePath`, `navigation`, `guard`,
  `appearance`, `language` and `messages`.

- `RemoteApplicationsAdmin` (AuthKit #453): a backend's signing keys for its
  RFC 7523 assertions (register a JWKS URL or a PEM key, disable, delete) and
  the assertion to sign; client `listRemoteApplications`,
  `createRemoteApplication`, `updateRemoteApplication`,
  `deleteRemoteApplication`.

- Step-up resume: `guard(action, { resume: { kind, data } })` keeps the action
  across a provider step-up, and `guard.onResume(kind, resumer)` replays it
  once on return, after checking the person, the nonce and a 15-minute
  lifetime.

- Resource tokens bound to a group (AuthKit #451): `ResourceRequest.group`
  sends `group_id` in the token exchange, so `getResourceToken` and
  `resourceFetch` get a token for one group, such as a merchant. Each group's
  token is cached apart. A DPoP-bound session is exchanged with its own key,
  which AuthKit requires, and its resource tokens are bound to that key.

- Group OAuth clients (AuthKit #450): `OAuthAuthorize` shows the consent
  screen a group's client needs (who asks, through which group, what each
  scope allows, where the browser returns) and approves with consent; with
  `prompt=none` it declines `consent_required`. `ConnectedAppsPanel` (and the
  `connectedApps` section of `AccountSecurity`) lists the apps a user signed
  in to and disconnects one. Client: `approveOAuthAuthorization(id, {
consent })`, `getOAuthConsents`, `revokeOAuthConsent`.

- Network accounts (AuthKit #449): `ContactSignIn`, contact-first sign-in by
  an emailed or texted code, with passkey autofill (conditional mediation),
  the sign-up's agreements, and a passkey offer after a code sign-up.
  `useLogin` gains the `code`, `signup_agreements`, `agreements` and
  `passkey_offer` steps. `RegisterForm`, provider sign-up and
  `OAuthAuthorize` carry the agreements AuthKit requires. Client:
  `confirmPasswordless({ agreements })`, `register({ agreements })`,
  `getAgreements`, `acceptAgreements`, `signInWithPasskey({ conditional,
signal })`; the wire types gain `agreements_due`, `agreements` and
  `sms.countries`.

- AuthKit answers `step_up_required` with 401 and RFC 9470's challenge
  (`error="insufficient_user_authentication"` with `max_age`), as OpenRails
  does. `readStepUpRequired` and `useStepUp` read the code, so they are
  unchanged; `authFetch` and the issuer client's `authFetch` no longer
  refresh the token on a step-up 401.

- The wire types gain `authorization_details` on token responses (a
  jwt-bearer grant's).

- External issuers: `createIssuerClient` signs users in at an OIDC issuer
  (code + PKCE + `resource` + DPoP) and calls APIs with its tokens. The
  DPoP-bound refresh token is kept in IndexedDB, so reloads restore without
  a redirect. It offers redirect or popup sign-in, `stepUp` (`max_age=0`),
  and `signOut` through the issuer's `end_session_endpoint`. React:
  `IssuerAuthProvider` and `useIssuerAuth`.
- `OAuthAuthorize`: the authorization server's authorize page (sign-in,
  step-up, approval). New client methods: `getOAuthAuthorization`,
  `approveOAuthAuthorization`, `declineOAuthAuthorization`.

- Resource tokens for other services' APIs: `createAuthClient({
resourceTokens: { clientId } })` adds `getResourceToken({ resource, scope })`
  (RFC 8693 token exchange of the session, DPoP-bound) and `resourceFetch`.
  The DPoP key is a non-extractable P-256 key in IndexedDB; proofs answer
  server nonces. New in the client entry: `loadDPoPKey`, `deleteDPoPKey`,
  `dpopFetch`, `OAuthError`.

- Sign-in follows AuthKit's registration policy (`/capabilities`
  `registration.mode`). `SignInDialog` and `SignInPanel` offer the
  "Create account" tab only when registration is `open`, or `invite_only`
  with an `inviteCode`; otherwise they show sign-in alone, titled "Sign in".
  Nothing is offered until capabilities answer, and an unknown mode counts as
  closed. A host-placed `RegisterForm` explains that registration is disabled
  instead of showing fields. New: `useRegistration(inviteCode?)` in
  `@openrails/auth-ui/react` (`mode`, `available`, `loading`) for the host's
  own sign-up links, and `registrationMode` / `registrationAvailable` in the
  client entry. Locales gain `signIn.descriptionSignIn`.

- Authenticated requests refuse a refresh or contact-proof retry after the
  session is replaced, instead of repeating the old account's action under the
  new account. Same-session token rotation continues to work.

- Sign-in limits (AuthKit `Config.SignIn`). A new device past the account's
  daily limit answers `device_verification_required` with its
  `device_verification` step: a code went to the owner's email or phone.
  New: `confirmDeviceVerification` and `sendDeviceVerification` on the client,
  `confirmNewDevice` and `sendNewDeviceCode` (and the `new_device` state) on
  `useLogin`, and `NewDeviceVerification`, which the sign-in forms show. The
  errors `too_many_accounts` and `too_many_devices` have copy in every locale.
- `User`, `UserEntry` and `UserProfile` carry `expired_ban`: the stored ban
  once its `until` has passed and no unban cleared it. `ban` still means a ban
  in force; at most one of the two is set.
- `Capabilities.invitations.enabled` is false when the host turns invitations
  off (`Config.Invitations.Disabled`); issuing or redeeming one is then
  `invitations_disabled`.
- Users carry `public_metadata`, the JSON object the host writes and anyone
  may read; `avatar_url` is gone from `User`, `PublicUser` and
  `updateProfile`, and `PublicUser.metadata` is `public_metadata`. New:
  `avatarURL(user, key = "avatar")` reads the host's picture from it.
- `confirmVerification` sends the parked password sign-in's
  `verification.password_proof` with its code, so an imported or unproven
  account keeps its password when it proves its address.
- Step-up by every way an account signs in. `step_up_methods` may name
  `email`, `sms`, `passkey` and `solana`; with a second factor it is `2fa`,
  plus `passkey` when the account holds one. New: `sendContactStepUpCode`,
  `stepUpWithContactCode`, `stepUpWithPasskey` and `stepUpWithSolana` on the
  client; `sendContactCode`, `withContactCode`, `withPasskey` and `withSolana`
  (and the `contact_code_sent` state) on `useStepUp`;
  `createSolanaAuth(client).stepUp(signer)`. `StepUpDialog` offers each; pass
  `acquireSolanaSigner` to `StepUpProvider` or `AccountSecurity` for the
  wallet.
- Passkey sign-in: `signInWithPasskey()` on the client and `useLogin`, and a
  "Sign in with a passkey" button in the sign-in forms when `/capabilities`
  turns passkeys on.
- `useSignInKeys().addPasskey` runs through the guard: a new passkey needs a
  recent sign-in.
- A second factor is one `TwoFactorFactor` everywhere, addressed by its `id`.
  `StepUpChallenge` is `{ methods, maxAgeSeconds, factors }`; `mfaRequired`,
  `twoFactor` and `stepUpDestination` are gone (with a second factor,
  `methods` is `["2fa"]`). `sendStepUpCode`, `stepUpWithTwoFactor` and
  `useStepUp`'s `sendCode`/`withTwoFactor` take a `factorId`, and `code_sent`
  carries it.
- `getTwoFactor` is gone: `getSecurity()` lists the factors in `two_factor`,
  which `useTwoFactorSettings` reads.
- `changePassword({ newPassword })` sends only the new password; the guard
  steps up first.

## 1.0.2

Speaks AuthKit's v1 routes (#407); breaking for every host.

- One sign-in result. Every sign-in call (password, 2FA, passwordless,
  verification, registration, wallet, OIDC, refresh) returns the wire
  `AuthResult`, narrowed by `status` as `SignInResult`: `complete` (the client
  has committed `token_set`), `second_factor_required`, `enrollment_required`,
  `verification_required` or `account_recovery_required`, each with its step
  (`second_factor`, `enrollment`, `verification`, `recovery`). Nothing is read
  from a 403/409 envelope any more. `LoginContinuation`, `AuthOutcome`,
  `continuationFrom`, `continuationFromParams` and `readContinuation` are
  gone; `session.continuation` and `SignInDialog`'s `continuation` are a
  `PendingSignIn`.
- `register` answers `null` when a code went to the identifier;
  `confirmVerification` answers `null` for a signed-in proof (204).
- OIDC results carry a one-time code, never a token: `signInWithPopup`,
  `completeRedirect()` (now async, `{ kind: "sign_in", result }`) and the new
  `completeStepUp()` trade it at `POST /oidc/exchange`. The step-up return is
  `#code=` on its page (`readStepUpReturn` is gone; `StepUpProvider` handles it).
  `oidcLoginStart` posts to `{api}/oidc/{provider}/login/start`.
- `accountInviteToken` is `inviteCode` everywhere (client, `useRegister`,
  `SignInDialog`/`SignInPanel`/forms).
- Self routes live under `/me`. Client changes: `updateProfile` replaces
  `updateUsername`/`updatePreferredLanguage`; `changeEmail`, `changePhone`,
  `removePhone` do contact changes (`requestVerification` only proves an
  address); `revokeOtherSessions` replaces `revokeAllSessions` (this session
  stays); `deleteAccount()` and `unlinkProvider(p)` take no password (step up
  first); `getSecurity`, `listSessionEvents` and `redeemInvitation` are new.
- 2FA is a factor resource: `setupTwoFactor` + `addTwoFactorFactor` (its
  `auth` is the finished sign-in with an enrollment token),
  `setDefaultTwoFactorFactor`, `removeTwoFactorFactor`, `disableTwoFactor()`.
  `enableTwoFactor`, `TwoFactorEnrollResult` and the removed-roles answer are
  gone. `useTwoFactorSettings` has `remove(id)`, `setDefault(id)`, `disable()`.
- Step-up: `sendStepUpCode` sends the email/SMS code; `stepUpWithPassword` and
  `stepUpWithTwoFactor({ code })` return `FreshAuth`. `useStepUp`'s
  `code_sent` state carries `destination`.
- Sign-in keys: `listSignInKeys`, `renameSignInKey`, `revokeSignInKey`,
  `registerPasskey`, `useSignInKeys` and `SignInKeysPanel` (in
  `AccountSecurity`, section `signInKeys`) manage passkeys and device keys.
- `useSessions` has `revokeOthers()` and `signOutEverywhere()` for `revokeAll()`.
  `ContactPanel` removes a phone number.
- `/me` is reshaped (`providers`, `solana_wallet`, `root_role`; no `security`:
  see `getSecurity`). Solana links with `PUT /me/solana-wallet`.
- `getPermissions` answers the `PermissionSet` (`role`, expanded
  `permissions`); `hasPermission` is set membership and `permMatches` is gone.
  `usePermissions` adds `role`.
- Error metadata is typed per code: `errorMetadata(err, code)`,
  `AuthErrorMetadata`. `SessionTokens`, `AccountRecovery` and the client's
  `ActionAvailability` copy are replaced by the generated wire types.
- `getUsers(ids)` and `getUserByUsername(name)` read public profiles
  (`GET /users`, no sign-in needed); `PublicUser` carries `created_at`.

## 0.133.0

- Moved into the AuthKit repo (`sdk/auth-ui`). Versions now follow AuthKit
  tags; install from `https://github.com/open-rails/authkit/releases/download/vX.Y.Z/openrails-auth-ui-X.Y.Z.tgz`.
- `AUTHKIT_VERSION` is removed: the package version is the AuthKit version.

## 0.3.2

- `SolanaSignInButton` (and `useSolanaAuth`) take `acquireSigner` for hosts
  that load their wallet stack on demand, like `SolanaLinkRow`. The wallet
  outcome feeds `renderSolana`'s `onOutcome`, so 2FA, account recovery and
  verification continue in the dialog. Rejecting with
  `SolanaWalletError("rejected")` (picker dismissed) ends the attempt quietly.

## 0.3.1

Requires AuthKit v0.132.0 or newer.

- "Send a new code" becomes the primary action on AuthKit's
  `2fa_code_expired` (5th miss, expired or used code) for login, step-up and
  enrollment codes. The client-side miss counter and 10-minute timer are gone.
- Contact-change codes get no spent signal from AuthKit, so they stay
  retryable with resend as a secondary action.
- `errors.2fa_code_expired` in all locales.

## 0.3.0

Requires AuthKit v0.131.0 or newer.

- A wrong email/SMS 2FA code no longer ends the attempt: the code input stays
  and resend is a secondary action. Sending a new code becomes the primary
  action only once AuthKit has invalidated the code (the 5th wrong guess, or
  10 minutes). Applies to login, step-up, enrollment and contact codes.
- Enabling a factor keeps the session signed in: the enroll response's
  `token_set` is adopted and the session is 2FA-verified, so the next refresh
  needs no continuation. `enabled` results carry `freshAuth`.
- Email 2FA enrollment sends a setup code and confirms it, like SMS.
- `ResetPasswordForm` and `PasswordPanel` validate against the `/capabilities`
  password policy instead of a fixed 8-character minimum.

## 0.2.2

- `SignInDialog` takes `modal={false}` while a host overlay such as a wallet
  picker is open above it, so the overlay stays clickable and outside clicks
  do not dismiss the dialog mid-sign-in.
- `SignInDialog` / `SignInPanel` take `continuation` to open on a pending
  step, e.g. `session.continuation` when a refresh now needs 2FA.

## 0.2.1

- `useVerifyLink`/`VerifyLink` confirm a link token once per client, across
  remounts. The confirm signs the user in, and a host that remounts its tree
  per session used to resend the single-use token and show "link expired".
- Built one file per module, and `@openrails/auth-ui/provider` exports
  `AuthUiProvider` alone: a host that lazy-loads the styled components keeps
  them out of its entry chunk.
- Solana sign-in and linking send `account.publicKey` beside the address (the
  full SIWS output shape).

## 0.2.0

- Sign-out race: requests that can set the refresh cookie wait for the
  logout response, which clears it. A sign-in answered first used to lose its
  cookie, so the next reload or refresh signed the user out.
- `VerifyLink` (and headless `useVerifyLink`) for the AuthKit verification
  link landing route: confirms the link token once and finishes any
  continuation in place.
- `SolanaLinkRow` takes `acquireSigner` instead of `wallet` for hosts that
  load their wallet stack only when Link is pressed.

## 0.1.0

First release: `client`, `react`, `solana`, styled sign-in and account security components, locales (en de es ja ko zh), tested against AuthKit v0.130.1.

- Styled account security: `AccountSecurity` and standalone `ContactPanel`,
  `PasswordPanel`, `LinkedProvidersPanel`, `TwoFactorPanel` (TOTP QR enrollment,
  email/SMS factors, default factor, backup codes), `SessionsPanel` (batch
  sign-out) and `DeleteAccountPanel`, sharing one `StepUpProvider` /
  `StepUpDialog`. A burned email/SMS code offers a new one. `solana` adds
  `SolanaLinkRow`. `useDeleteAccount` takes `onDeleted`.
- Styled sign-in: `SignInDialog`, `SignInPanel`, `LoginForm`, `RegisterForm`,
  `ForgotPasswordForm`, `ResetPasswordForm`, `TwoFactorChallenge`,
  `TwoFactorEnrollment`, `BackupCodes`, `TotpSetup` and `AuthCallback`;
  `SolanaSignInButton` in `./solana`. `onSignedIn` fires only after newly
  issued backup codes are acknowledged.
- AuthKit pin v0.130.1: `Capabilities` types the advertised `username` and
  `password` policy, `RegisterForm` validates and hints against it, and the new
  `password_too_long`, `password_too_common`, `password_requirements_unmet` and
  `password_contains_identifier` codes have messages in every locale.

## 0.1.0-alpha.1

Pre-release: `client`, `react`, `solana`, UI foundation and locales. Styled sign-in and account components follow in 0.1.0.

- UI primitives import `cn` from the [`cn`](https://github.com/shadcn-ui/cn)
  package (pinned `0.4.0`), replacing `clsx` and `tailwind-merge`.
- `react`: headless React bindings. `AuthProvider` (with `onSessionChange` for
  host cache resets), `useSession`, `useUser` (shared `/me`, refetched per
  session generation), `usePermissions`, `useCapabilities`, and flow state
  machines `useLogin` (every login continuation, popup sign-in),
  `useRegister`, `usePasswordReset`, `useChangePassword`, `useStepUp` (with a
  `guard` that steps up and retries a sensitive action), `useTwoFactorSettings`,
  `useContactVerification`, `useLinkedProviders`, `useSessions`,
  `useDeleteAccount` and `useOidcCallback`. Hook errors are `AuthKitError`s.
- `solana`: `createSolanaAuth(client)` with `signIn`, `link` and `unlink` over
  AuthKit's SIWS endpoints for any `{ publicKey, signMessage }` signer. Sign-in
  goes through `completeSignIn`, so 2FA and recovery continuations and
  session-change guards match password login; `link` refuses a wallet change
  before prompting and never links to an account that changed mid-signature.
  `useSolanaAuth` adapts wallet-adapter's `useWallet()` and resumes the action
  once a wallet connects. The wallet adapter is an optional peer that is never
  imported; the subpath is a separate bundle.
- Renamed the package to `@openrails/auth-ui`. Releases attach the packed
  `.tgz` to the GitHub release instead of publishing to npm.
- `client`: `createAuthClient`, a framework-free AuthKit browser client merged
  from two host apps' SDKs. It keeps the access token in memory with a
  session-generation guard, single-flights cookie refresh, and refreshes ahead
  of expiry with Retry-After backoff and a visibility catch-up. It also provides
  `authFetch`, typed methods for every browser flow, login-continuation
  parsing, the OIDC popup and redirect helpers, `readStepUpRequired`, and
  `permMatches`.
- Initial package scaffold and `client` error decoding.
