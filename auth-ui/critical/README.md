# AuthKit critical browser/client replacement

`pnpm test` builds the current package once, typechecks the browser harness, starts disposable PostgreSQL and actual AuthKit runtimes, runs Chromium, then checks the structured report. The three fixtures use required verification, real low rate limits, and optional verification with invitations disabled, beside a first-run deployment and one that sends no email or text; captured email/SMS are external delivery boundaries. Runtime authentication, authorization, persistence and queues are real.

The suite has 36 real-service tests: nine required J29 scenario IDs (C04 has two independently named callback variants), plus thin public-client contract journeys. All 89 selected callable client methods must execute in passing tests. `methods.tsv` records the semantic assertion owner; invocation alone is not proof. The transparent fixture proxy only records method names, preserves real methods/results, and never substitutes API responses. Native component calls are observed through the same public client.

Each executable case has a required AK-UI ID in coverage.json. The gate checks that exact set as well as the logical scenarios and method bindings, so removing a case cannot be hidden by another case invoking the same methods. No skipped/expected-failure/empty run passes the result check. For local development only, run focused cases with `pnpm exec playwright test --grep ...`; this does not claim full qualification. Required CI calls `pnpm test` without a focus filter.

`getSnapshot()` intentionally includes the access token; refresh secrets and private keys must not leak into it. GET/me deliberately permits a stateless self/tombstone read; PATCH/me requires a current live session. Actual HTTP cache and client retry backoff are respected, not interpreted as failures. The contact-proof replacement-sign-in scenario preserves the generation fence and requires a new explicit mutation.

The old mocked/unit/browser corpus, visual snapshots, unused stub helpers and jsdom/Vitest dependencies are removed. Build/type/lint/generation/artifact checks remain. This child branch merges into the parent AuthKit replacement candidate; public Go test-support APIs remain compatible.

The native notification widgets use AuthKit directly. AK-UI-18 exercises cursor pagination, shared bell invalidation, keyboard popover handling, read/archive persistence, unseen withdrawal/stale replay, later reopen and identity switching. No ContentKit client or provider is present.

AK-UI-19 and AK-UI-20 exercise the native group and account offboarding reminders against real membership writes. They check cancellation, promotion versus demotion, unchanged service-key access, and the optional review destination.

AK-UI-21 checks the invitation feature flag in the existing authority suite: native Users and Members show the disabled explanation without calling invitation routes, while an enabled application still creates a single-use link.

AK-UI-22 and AK-UI-23 cover a standalone deployment's administration: a fourth runtime that nobody administers logs its setup link at Start, and `OwnerSetup` spends it on the root owner, enrolling TOTP before any session; the Team page (`MembersAdmin` on root) invites by email, `AcceptInvitation` signs the invitee up into the role, and the inviter changes the role, removes the member and revokes a link the invitee is then refused.

AK-UI-24 runs on a fifth runtime that sends no email or text: `MembersAdmin` answers an email invitation with its link and says to hand it over privately, `AcceptInvitation` signs the invitee up with no code step and says the address is unverified, and the spent link signs nobody else up (`invitation_not_found`).

AK-UI-25 to AK-UI-31 pin what the client spends. A browser with nothing to restore is signed out at once while its restore is still out (25). A token's expiry counts from its receipt, so a clock 45 s fast plans no early refresh, and a client keeps running until its last start stops (26). A refresh that falls due while the page is hidden waits until it is shown (27). Notification views read on sign-in, a page at a time, on return to the page and on the bell's opening, each only its own, and nothing on a timer; a change reads every view again, the shown items in one read (28). The admin downloads only the words of the language it is shown in (29). A failed issuer refresh retries only from a started client (30). The stylesheet installs when the first surface shows, not on import (31).

AK-UI-32 to AK-UI-35 run with the browser clock ten minutes fast and ten minutes slow. The native client (32, 33) signs in, refreshes, reads `/me` and calls a host API behind `verify.Required`; the issuer client (34, 35) signs in through a popup, refreshes and reads userinfo. Every proof carries the wrong clock's `iat`: AuthKit refuses the first with `use_dpop_nonce` (401, or 400 at the token endpoint) and a `DPoP-Nonce`, and each client sends that nonce in every later proof, so it is refused once.

AK-UI-36 reads `GET /admin/metrics/users` as an MFA-proven operator, then finds the same figures in `UsersAdmin`'s overview tiles, a focused chart column's tooltip and the table view over seven days, and in `UsersOverviewTiles` and `UsersOverviewChart` on a page with no console or router. Each tile's info icon defines its figure.
