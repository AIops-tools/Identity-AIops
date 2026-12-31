# Changelog

## v0.12.5 — 2026-12-31

- Explain how to inject the master password at launch and protect process environments, legacy files and backups. Recommend trusted certificates and verified TLS for remote connections.
- Documentation and release metadata only. Runtime behavior and governance are unchanged.

## v0.12.4 — 2026-12-29

- Reject empty, null or undecodable JSON reads with an explicit API error. Keep legitimate empty write acknowledgements.
- Route malformed nonempty write responses through the existing uncertain-outcome path.

## v0.12.3 — 2026-12-29

- Add bounded `secret set --stdin` input, retain hidden prompts and legacy `--value` compatibility, and warn about command-line exposure on stderr. Reject invalid or conflicting stdin before unlocking the credential store.
- Default current setup examples to TLS certificate verification and clarify encrypted-store scope and legacy plaintext cleanup.
- Clarify current audit persistence boundaries and retain historical verification evidence.

- Add layered PR/push CI, weekly full/compatibility runs, and full release checks with verified wheel artifacts.

## v0.12.2 — 2026-12-27

- Fixed execution failures and unknown outcomes being returned with a successful MCP envelope. Governance completes on the original result before one SDK conversion; the operation executes once.
- Explicit legacy list/text failure carriers preserve JSON shapes while recording truthful error/unknown audit summaries and avoiding false undo records. Ordinary business lists, nested item errors and literal text remain successful.
- Added direct and actual stdio regressions for outcome flags, audit results, a single durable intent, one execution, success boundaries and raw value compatibility. Authorization, durable-intent enforcement, budgets and undo policy are unchanged.

## v0.12.1 — 2026-11-06

- Clarified the searchable display name to identify the supported products. Install IDs and API behavior are unchanged.

## v0.12.0 — 2026-10-30

### Security and observability (BREAKING)
- **BREAKING:** Writes now require a durable audit intent before contacting the upstream platform. If the audit database cannot accept the intent, the write fails closed; a failed final audit update leaves an unresolved `pending` intent.
- Real writes now commit a durable `pending` audit intent before the upstream call. If audit storage is unavailable, the write does not start; a failed final update leaves a visible pending intent and blocks further writes in that process.
- Audit rows retain outcome metadata instead of full business responses. `AIOPS_WORKFLOW_ID` links calls across a workflow; optional `AIOPS_TELEMETRY=1` emits metadata-only JSON events and `AuditEngine.health()` reports audit failures and pending intents.


## v0.11.0 — 2026-10-15

### Fixed
- `client_misconfig_audit` on authentik: providers have no implicit-flow or
  password-grant toggle, and the missing fields were read as `false`, so the
  audit reported two security checks it never ran as passed. Client rows now
  carry `null` for settings the IdP does not report (`implicitFlow`,
  `directAccessGrants`, `serviceAccounts`, and on authentik `secretConfigured` — on
  Keycloak a missing secret still means none), and the audit
  adds `checksNotEvaluated` with the number of clients each skipped check
  applies to.

## v0.10.0 — 2026-10-15

### Fixed
- The MCP server moved from a top-level `mcp_server` package to
  `identity_aiops.mcp_server`. Every AIops tool used to ship its own top-level
  `mcp_server`, so installing two of them into one environment merged the two
  into one package: `identity-aiops-mcp` could start another tool's server, and
  `identity-aiops undo` wrote audit and undo rows into the other tool's home
  directory. Installs through `uvx`, the Claude Code plugin or the OpenClaw
  bundle were isolated and unaffected. The `identity-aiops-mcp` command is
  unchanged; only code that imported `mcp_server` directly must now import
  `identity_aiops.mcp_server`.

## v0.9.0 — 2026-10-15

### Added
- MCP tool annotations derived from each tool's governance `risk_level`, so
  clients can gate approval from `tools/list` alone. `low` tools advertise
  `readOnlyHint: true`; every other tool advertises `readOnlyHint: false` and
  `destructiveHint: true`. The `medium` tier includes deletes and hard
  power-offs, so a tool is never advertised as non-destructive on the strength
  of its tier. `idempotentHint` only repeats an explicit declaration. The exact
  level is published in `_meta` under `io.github.AIops-tools/riskLevel`. These
  are hints for the client; audit and undo are unchanged.

## v0.8.5 — 2026-09-17

### Fixed
- Four listings claimed a completeness nobody had measured. `user_sessions`,
  `user_credentials`, `client_session_stats` and `list_identity_providers` returned a
  hardcoded `truncated: false` with no `limit` key and without asking the IdP for one
  row more than requested. `user_sessions` is the read a revocation decision is taken
  on — "is this account signed in anywhere else?" — so a clipped list read as an
  all-clear. `user_sessions` and `list_identity_providers` now measure, the same way
  `list_users` already did, and take `max_results`. The other two send no bound, so
  they report `truncated: null` with a note rather than an unmeasured `false`.
  The existing test asserted the old behaviour as the contract, reasoning that
  "this list is complete" is what lets a caller revoke on it — which is the harm, not
  the justification; it has been rewritten.
- `agent-guardrails.md` extended `client_misconfig_audit`'s real guarantee — it does rank
  by `riskScore`, which is in the payload together with the `severityWeights` that make it
  recomputable — to `login_failure_rca`, whose findings carry neither a `rank` nor a
  `severity`. Its sort key also falls back from `failures` to `distinctUsers`, so a
  lockout-storm finding is ranked by a user count against another finding's failure count:
  the order is not on one comparable quantity. The claim sat in the table headed "what the
  tool enforces — do not waste prompt budget on these". Corrected, the per-finding counts
  `login_failure_rca` does carry are stated, and the copyable system prompt gained a line
  about not reading priority off list position.

## v0.8.4 — 2026-09-16

### Fixed
- Connections opened by the CLI were never closed at exit. `cli/_common.get_connection` builds
  a connection manager, returns only the connection and drops the manager, and the registry the
  atexit hook reads held managers weakly — so the manager was collected and the hook found
  nothing to close. Nothing server-side leaked, because closing a local socket is all this
  tool's teardown does, but the hook could not tell "nothing to close" from "everything was
  collected", and a teardown that ever does more would have been skipped just as silently. The
  registry now holds a strong reference, pinned by a test that drops the manager the way the
  CLI does.

## v0.8.3 — 2026-09-15

### Fixed
- CLI commands that read the engine without calling an MCP tool now write an
  audit row, as every MCP call does: they run through the same `@governed_tool`
  harness, budget and runaway guard included. Before, an operator's CLI reads
  left no trace in `audit.db`, contrary to the documented guarantee that MCP
  and CLI are audited alike. A test fails if any engine command escapes it.

## v0.8.2 — 2026-09-12

### Changed
- **The ClawHub bundle plugin moved from `@aiops-tools/identity-aiops` to
  `@zw008/identity-aiops`**, matching the publisher the skill has always been under.
  ClawHub cannot move a package between scopes — the scope is the publisher
  identity — so this is a republish under the new name; the old name is
  withdrawn. Install with:
  `openclaw plugins install clawhub:@zw008/identity-aiops`. Nothing about the Python
  package, the CLI, the MCP server or the Claude Code plugin changes.

## v0.8.1 — 2026-09-12

### Added
- **The OpenClaw install path is documented.** The ClawHub bundle channel went
  live but neither the README nor this skill said how to install from it:
  `openclaw plugins install clawhub:@aiops-tools/identity-aiops`. States the `uvx`
  prerequisite (without it the skill installs but reports `Visible to model:
  no`) and that the MCP server is pinned to this exact release.
- **Where an exported master password lives** is now stated next to the
  instruction to export it: readable by every process the shell starts, and
  kept in shell history.

## v0.8.0 — 2026-09-12

### Added
- **Installable as a Claude Code plugin.** `.claude-plugin/plugin.json` plus a
  root `.mcp.json` make this repo a plugin, so `/plugin install identity-aiops@aiops-tools`
  delivers the skill and registers the MCP server in one step. The server is
  pinned to the exact package version the manifest declares, so an audit row
  stays traceable to the code that produced it. Nothing about the tool itself
  changed — the CLI and the standalone MCP server work exactly as before.
- **Installable from ClawHub as an OpenClaw bundle plugin** (`@aiops-tools/identity-aiops`): one install delivers the skill *and* its MCP
  server, pinned to this exact release. `clawhub.ai/plugins`.

### Fixed
- **The skill was invisible to the model in OpenClaw.** Its metadata
  declared `requires.config` (OpenClaw reads that as config *keys*, not file
  paths, so it can never be satisfied), `requires.env` and `requires.bins`
  naming our own CLI — which a plugin user never has on PATH — plus a
  `primaryEnv` that turned a config path into an API-key prompt. Measured on
  OpenClaw 2026.6.35: `Visible to model: no`. It now requires
  `anyBins: [identity-aiops, uvx]` — either one suffices — with every variable kept
  in `optional.env` (still declared, no longer a load gate), which the same
  command reports as `Visible to model: yes`.
## v0.7.0 — 2026-08-10

### Fixed
- **An undetermined outcome no longer exits as a plain failure.** A write whose response was lost carries *both* `error` and `outcomeUnknown`, and the harness deliberately judges unknown first when writing the audit row — the change may have taken effect, so a blind retry could apply it twice. The CLI guard judged `error` first, so the audit said "may have taken effect" while the exit status told a script it had not happened. The two layers now agree (exit 2, not 1), and a test pins the ordering so it cannot silently flip back.
- **Timestamp rendering cannot crash a listing.** `fromtimestamp` raises for values outside the platform's time range, so one absurd epoch from the server would have taken down a whole users/sessions/events read instead of leaving that single field unknown; and a bool is not a timestamp (`bool` subclasses `int`, so `True` rendered as one second past the epoch). Both are now `null`.
- **The CLI reported a refused or failed write as a success.** Every governed write printed the twin's payload and exited **0** whatever it said, so the self-lockout refusal of `rotate-secret` — and a write against a user that does not exist — were indistinguishable from a landed change to a `&&` chain or a CI job. The dry-run path already exited 1, which made it worse: the preview was stricter than the write it previews. All seven call sites now route through a `checked()` helper that exits 1 on `{"error": ...}` and 2 on an undetermined outcome. Caught on a live Keycloak 26.0; an invariant test now fails if any future CLI command prints a governed result unchecked.
- **Timestamps render as ISO-8601 UTC on both platforms.** `created`, `lastLogin`, session `started` / `lastAccess` and event `time` were passed through exactly as the identity provider sent them — Keycloak epoch-**milliseconds** as a string of digits (`"1786335328000"`), authentik ISO-8601 — so one field name carried two incompatible formats depending on the target, and on Keycloak it was not something a consumer could subtract from `now` without knowing both the platform and the unit. This tool exists to span a mixed estate, so the read surface now normalises; a missing value stays `null` rather than becoming the epoch. Found on a live Keycloak 26.0 realm.

## v0.6.0 — 2026-08-03

### Fixed
- **`undo apply` replays against the target the original write ran on.** It dispatched the inverse against whatever target the *caller* named — in practice the config's first entry — while the write's own target sat unused in the undo record. On a multi-target config the inverse therefore ran against the wrong host; it only looks harmless because the resource usually is not there, but two hosts holding the same name and the inverse **succeeds on the wrong one, silently**. An explicitly named target still wins. Line-wide: all 24 copies had the identical defect. Caught live in container-host-aiops, where a stop recorded against a Podman target replayed against a Portainer one.

## v0.5.0 — 2026-08-02

### Changed (BREAKING)
- **Requires MCP SDK 2.0** (`mcp[cli]>=2.0,<3.0`). `mcp.server.fastmcp` no longer exists in 2.0; the server is now built with `MCPServer` and reports its package version in the stdio handshake.

### Fixed
- **`undo apply` works from the CLI.** Every write tool is imported lazily inside its own CLI command, so a CLI-driven undo ran in a process where the inverse tool was never registered and failed with "inverse tool is not registered" — for every write tool. Only the MCP entry point, which imports the whole server, worked. Found while live-verifying against a real cluster.
- **An undetermined outcome is audited `unknown`, not `ok`.** The harness only classified a result as undetermined when the payload *also* carried an `error` key, so a write that looked successful but had not been confirmed was recorded as a success.


## v0.4.0 — 2026-07-21

### Changed (BREAKING)
- **Removed the authorization layer** — read-only mode, the approver gate, and rules.yaml deny are gone. The skill no longer decides read vs write; that is the agent's judgement or the connecting account's permissions. `<PREFIX>_READ_ONLY` now has no effect (a startup warning is logged); `<PREFIX>_AUDIT_APPROVED_BY`/`_RATIONALE` are optional audit annotations.
- The retained guarantee is **unbypassable audit over MCP and CLI alike** — no unaudited entry point. Harness = audit + runaway safety guard + undo + sanitize; `risk_level` is a descriptive audit label, not a gate.

See RELEASE_NOTES.md for tool-specific changes.


## v0.3.0 — 2026-07-20

### Fixed
- **`rotate_client_secret` can no longer rotate the client this tool authenticates as.** Keycloak auth here is `client_credentials` using the configured client id and secret, so rotating that client invalidated the stored credential on the spot — and this operation is irreversible by design, so there was not even a failed undo to notice.
- `disable_user`'s existing guard now also runs on the `dry_run` path, where it was being skipped entirely..
- Harness: a write whose response is lost is audited `status=unknown`, not `error` — it may have taken effect. Undo tokens gain `effectVerified` (undo.db migrated in place).
- Harness: a dry-run no longer records an undo token, and no longer requires a named approver. Guards now run on the preview path.
- Truncated strings end in an ellipsis instead of being cut silently; error messages are capped at 800 chars, not 300.

See RELEASE_NOTES.md for the full detail.

## v0.1.1 — 2026-07-17

### Fixed
- Added the MCP Registry ownership marker (mcp-name) to the README so the server publishes to the MCP Registry.

## v0.1.0 — 2026-07-17

Initial preview release.

- **27 MCP tools** (21 read incl. 4 flagship analyses, 6 governed writes) across
  **Keycloak** (admin REST API, client-credentials grant with refresh-on-401)
  and **authentik** (API v3, Bearer token), selected per target by a
  name-keyed platform registry.
- **Flagship analyses**: `login_failure_rca` (password spray / targeted
  brute-force / stale stored credential / misconfigured client /
  expired-credential storm / lockout storm), `stale_access_audit` (idle users,
  never-logged-in accounts, interactive service accounts, orphaned sessions),
  `client_misconfig_audit` (wildcard/http redirect URIs, public clients with
  secrets, implicit flow, missing PKCE, password grant — ranked riskScore),
  `mfa_coverage_analysis` (overall + per-group coverage %, gap list).
- **Governed writes** with dry-run previews, fetched prior state, and undo where
  reversible: `disable_user` / `enable_user` (undo pair),
  `revoke_user_sessions` (priorState session count, no undo),
  `require_password_reset` (undo clears the flag via `clear=True`),
  `update_client_redirect_uris` (undo replays the prior list),
  `rotate_client_secret` (masked priorState, no undo).
- **Secure by default**: with no `rules.yaml`, high-risk writes require a named
  approver (`IDENTITY_AUDIT_APPROVED_BY`); `init` seeds a dual-control starter
  rules file (never clobbers an operator-authored one).
- **Encrypted secret store** (`secrets.enc`, Fernet + scrypt); TLS verification
  defaults ON; central percent-encoding of every URL path segment.
- Vendored governance harness (audit / budget / risk tiers / undo / sanitize) —
  zero external skill-family dependencies.
- Preview / mock-only: modelled on the public Keycloak and authentik APIs,
  validated against mocked responses; `identity-aiops doctor` (token
  acquisition + user-count probe) is the fastest live check.
