# Live verification status

## Deployment guidance — v0.12.5 (2026-12-31)

Explain how to inject the master password at launch and protect process environments, legacy files and backups. Recommend trusted certificates and verified TLS for remote connections.

Documentation review only. The examples describe deployment choices. They do not change defaults, enforce access controls or establish new live verification. Runtime and governance code are unchanged.

References include [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html).

## Response integrity — v0.12.4 (2026-12-29)

Reject empty, null or undecodable JSON reads with an explicit API error. Keep legitimate empty write acknowledgements. Route malformed nonempty write responses through the existing uncertain-outcome path.

Local regressions in `tests/test_response_integrity.py` exercise HTTPX response decoding with a mock transport. No new live deployment verification is claimed. These checks cover the tested paths and do not validate every upstream response schema.

References include [HTTP 204 semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.5), [JSON syntax](https://www.rfc-editor.org/rfc/rfc8259.html#section-2). The decision to require data for a JSON read is a client contract.

This document records what has and has not been validated against real identity
providers, so the maturity claim is auditable rather than a vibe.

## Already live-verified ✅ — Keycloak 26.0 and authentik 2024.10 (2026-07-20)

- `doctor` against a live server: OIDC token exchange, then a user-count probe.
- **The auth model is confirmed to be service-account based**: the tool exchanges a
  confidential client's `client_id` + secret via `grant_type=client_credentials`.
  It is *not* a username/password login — a user credential fails with a 401 whose
  message names the client_id/secret as the thing to check, which is correct.
  The verified setup was a confidential client with service accounts enabled and
  the realm `admin` role granted.
- Reads: `overview`, `users list`, `clients list`.
- All four analyses ran clean against the live realm: `login_failure_rca`,
  `stale_access_audit`, `client_misconfig_audit`, `mfa_coverage_analysis`.
- Governance loop end-to-end: `disable_user` really disabled the account on the
  live server (`enabled: false` confirmed via the admin API), captured
  `{"enabled": true}` as `priorState`, and `undo_apply` re-enabled it — with all
  three calls (`disable_user`, `enable_user`, `undo_apply`) audited.

## Not yet live-verified ⚠️

- **authentik is now verified too** — `doctor`, the reads, all four analyses, and
  the governance loop (`disable_user` → `undo_apply`) against a live server. That
  run produced the self-lockout finding: disabling the account whose token the tool
  holds succeeded, then the undo failed 403. `disable_user` now refuses that, with
  the tool's own identity resolved from the Keycloak token's `sub` claim or
  authentik's `/core/users/me/`. Both paths verified live.
- ~~**Session-management writes**, non-master realms, TLS-secured Keycloak.~~
  **Closed 2026-08-10 against a live Keycloak 26.0 serving HTTPS with its own
  certificate, in a non-master realm (`labrealm`) holding three real users, four
  real sessions and thirty real failed logins.**
  - **TLS is really enforced**: with `verify_ssl: true` against the self-signed
    certificate the token exchange fails with `CERTIFICATE_VERIFY_FAILED` and
    `doctor` exits non-zero; with verification off the same target connects.
    Every read and write below ran over HTTPS against `realm: labrealm`, so the
    non-master path is exercised throughout, not asserted.
  - `revoke-sessions`: alice's **three** real sessions matched the admin API
    exactly (same ids, same client) before the call and were **0** after, while
    bob's session was untouched — the blast radius is what the payload claimed.
    Both the dry-run and the real call landed audit rows, and **no undo token was
    recorded**, which is correct for an irreversible operation.
  - `require-reset`: the flag reached the server, and it *bit* — bob could no
    longer complete a password grant ("Account is not fully set up"). `undo apply`
    cleared it and bob could sign in again. Full round trip, both ends confirmed
    on the server.
  - `rotate-secret`: refused for the tool's own client (self-lockout guard), and
    on a different client it really rotated — the server's secret changed to a
    32-character value matching the returned mask. Audited `review`; no undo,
    which is correct because the old secret is gone.
  - The refusals audited as `error` and the successes as `ok`: audit fidelity was
    right in every case. What was **wrong was the exit code** — see below.
- **Realistic analysis inputs**: `login_failure_rca` now has a real population
  (12 same-IP failures for one account, 5 for another, 3 for a nonexistent user)
  and classified the first as `stale-stored-credential` — an automation retrying
  a rotated password — which is the correct reading. `stale_access_audit`
  correctly declined to flag a never-logged-in account that was minutes old
  (`created < cutoff` guard); that is deliberate, not a miss. Still unproven at
  fleet scale: a realm with hundreds of users and a real MFA-less population.

## Fixed by the 2026-08-10 run

- **CLI governed writes exited 0 on failure.** The self-lockout refusal of
  `rotate-secret` printed its reason and exited **0**, as did a write against a
  nonexistent user — while the dry-run path already exited 1, so the preview was
  stricter than the real call. Everything downstream of a `&&`, and every CI job,
  read a refused write as a successful one. Now routed through `checked()`.
- **Timestamps were raw and platform-dependent.** `created`, `lastLogin`,
  `started`, `lastAccess` and the event `time` were emitted exactly as the IdP
  sent them: Keycloak epoch-**milliseconds** rendered as a string of digits
  (`"1786335328000"`), authentik ISO-8601. The same field name therefore carried
  two incompatible formats depending on the target, and on Keycloak it was not a
  timestamp a consumer could subtract from `now` at all — in a tool whose whole
  premise is spanning a mixed estate. All eleven now render ISO-8601 UTC, and
  absent stays `null`.

## Governance hardening — local synthetic verification (2026-10-30)

The shared governance tests exercise a durable `pending` row before a write, refusal when the audit DB cannot persist that row, a visible pending row after finalization failure, explicit reconciliation to `unknown`, async/preview parity, result minimization, and metadata-only telemetry with `AIOPS_WORKFLOW_ID`. The tests use a temporary SQLite DB and synthetic tools; they do not claim a new live upstream write was performed. Existing audit rows and rotated archives from earlier releases are not automatically scrubbed. A pending intent from another process is never auto-reconciled. On POSIX the rotation/intent lock spans processes; on Windows it currently protects only threads in this process.


## MCP execution outcome consistency — 2026-12-27

The shared adapter now executes the SDK tool callable once without result
conversion, waits for the original governed value to complete audit/undo,
then uses SDK metadata conversion and projects explicit execution errors or
outcomeUnknown into isError=true. Ordinary business lists or strings are not
classified by searching their content. Legacy list/text failures have internal
carriers; JSON shapes are retained. Unknown list failures add outcomeUnknown
and the existing verify-before-retry note to their error item. Audit keeps
summary-only error/unknown metadata and does not record false failure undo.
This corrects implementation of the existing outcome contract; no authorization
switch, approval gate, audit bypass or automatic retry was introduced.

The new test_mcp_execution_outcomes.py regressions fail against this repository's
pre-fix HEAD. They cover explicit unknown without an error field, null and
nested item-error successes, raw value compatibility and real stdio sessions.
A synthetic mutation checks durable pending intent before its one execution,
final audit status and no undo on failure. Synthetic failures use this tool's
own existing exception classification; no production requests or faults are
involved. Read-only previews have no uncertain-exception handler and skip that
specific case while still testing explicit unknown result projection. These
are local protocol tests, not newly claimed live platform acceptance.

Release validation for 0.12.2: 407 passed in 168.74s (0:02:48). Ruff, Bandit (zero Medium+)
and all five root gates passed. Fresh outside-checkout wheel installation with
site-packages imports and the resolved MCP SDK passed the outcome suite;
additional declared-return-schema regressions passed in source and installed
environments. This is local protocol evidence, not new live platform testing.


## CLI input and current documentation — 2026-12-29

The new `test_cli_secure_inputs.py` contract covers encrypted stdin storage,
hidden-prompt compatibility, legacy argv warnings on stderr, whitespace and
line-ending handling, bounded reads, and failure before password resolution
or storage for invalid inputs. These use synthetic credentials and isolated
stores; they add no live platform acceptance or production fault evidence.
The original credential path failed the new regressions before the correction.

Current installation examples and capability claims were reviewed separately
from historical verification records. Vendored governance source, platform
operations, authorization, risk levels, budgets and undo design are unchanged.
Full release validation and actual channel acceptance are recorded separately.

Release-candidate validation after the 0.12.3 bump: the locked full
suite passed (451 collected cases), Ruff passed, and Bandit reported zero
Medium-or-higher findings. A fresh outside-checkout installation of the built
wheel matched all Python source hashes and passed the MCP outcome tests.
All 35 tool suites and all five handbook gates passed for this batch.
