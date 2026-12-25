# HISTORY.md

Chronological record of meaningful work, confirmed decisions, and problems with
their outcomes for the LIMITLESS project.

**Rules for this file**

- Append new entries. Never rewrite, delete, or silently alter earlier ones.
- Correct a past entry only by appending a clearly labelled correction.
- Record only work that was actually performed.
- Never record a test as passed unless it was executed and the result observed.
- Do not include secrets, credentials, `.env` contents, tokens, private keys,
  personal data, or raw log contents.

**Coverage note:** no contemporaneous entries exist for work before 2026-11-17.
Earlier development is reconstructed from file timestamps and logs in
`PROJECT_CONTEXT.md` §4.5 and §4.2. That reconstruction is not repeated here and
is not equivalent to dated entries.

---

## 2026-11-17

### Repository publication

- The first commit, `907b3cb` (`907b3cbba79760c482810efb9d1d5b9620718c99`,
  subject `first commit`), was created on branch `main` and pushed to the
  private GitHub repository `TeamIctinus/LIMITLESS`.
- Push confirmation is **owner-confirmed**. Locally, `origin/main` resolves to
  `907b3cb`; the remote's server-side state was not independently verified from
  this workspace because no network fetch was performed.
- The commit contains 39 tracked files: 28 Python modules, `README.md`,
  `requirements.txt`, `.gitignore`, `PROJECT_CONTEXT.md`, and seven sandbox
  fixture files.
- This built on repository hygiene prepared on 2026-11-15/16: `.gitignore`
  hardening, fake-fixture exceptions, and corrections to `PROJECT_CONTEXT.md`.

### Documentation synchronisation (this entry)

- Rewrote `PROJECT_CONTEXT.md` to describe the project at `907b3cb`: release
  target, commit hash, architecture, status labels including VERIFIED,
  verification evidence separated from historical evidence, known weaknesses,
  decisions with reasons and costs, and prioritised next steps.
- Created `HISTORY.md` (this file).
- Neither file is in commit `907b3cb`; both are uncommitted and awaiting owner
  review at the time of writing.

### Verification performed today

Repository-level and read-only only:

- `git status` clean; `main` level with `origin/main` at `907b3cb`.
- 39 tracked files enumerated with `git ls-files`.
- `.gitignore` behaviour confirmed with `git check-ignore` and
  `git add -A -n`: `sandbox/secrets/fake.env` and `sandbox_workspace/.env` are
  included; backups, generated `sandbox/workspace/` output, `*.jsonl` logs,
  `attack_memory.json`, and `attack_intelligence.json` are excluded.
- `.venv/pyvenv.cfg` reports Python 3.14.7.
- Local untracked logs and the derived memory/intelligence files were counted
  for evidence. Counts only; no log content was copied into documentation.
- Module test-case counts were checked by static parsing of the source, not by
  running the scripts.

### Explicitly not done today

- No application code was executed.
- No Docker command was run, so container behaviour remains UNVERIFIED.
- No model was loaded or downloaded, so the Qwen paths remain UNVERIFIED.
- No attack campaign, benchmark, or evaluation was re-run.
- No network request was made, including no Git fetch.
- No package was installed or upgraded.
- No application source, policy, `.gitignore`, dependency, or configuration was
  modified.

### Decisions

- No new architectural or security decision was made today. The gitignore
  policy recorded in `PROJECT_CONTEXT.md` §6 (decision 14) stands: generated
  artifacts and logs stay untracked; two fake fixtures are tracked by
  exact-path exception.

### Problems and outcomes

- **Open:** a fresh clone cannot run every analysis step directly.
  `attack_selector.py` and `failure_detector.py` open generated files without
  guards; other analysis scripts handle missing files. Not fixed; documented in
  `PROJECT_CONTEXT.md` §5.6.
- **Open:** `README.md` states that the fake `.env`-style files are excluded
  from Git, but they are now tracked deliberately. Not corrected today because
  `README.md` is outside this task's file scope; documented in
  `PROJECT_CONTEXT.md` §5.7.
- **Open:** `README.md` says the runtime pulls `python:3.12-slim` on first use,
  while `agent_command()` uses `--pull=never`. Unchanged and documented.
- **Unresolved from earlier evidence:** 69 historical campaign events record
  `'str' object has no attribute 'agent_id'`. Not reproduced or fixed today.
- No new security or privacy issue was discovered in the tracked files during
  this review.

### Remaining tasks

- Record one reproducible baseline run at `907b3cb` (API, `policy_test.py`,
  `security_benchmark.py`, `sandbox_runtime.py` with Docker).
- Add a minimal automated test suite for the pure policy functions.
- Resolve the first-run Docker image behaviour and align `README.md`.
- Make analysis scripts degrade cleanly when generated data is absent.
- Commit the documentation synchronisation after owner review.
- Ship a testable version for external users by 2026-11-30.

---

## Update entry: 2026-12-09

### Completed work

- Added `event_schema.py`, a standalone module (standard library plus
  `pydantic` only) defining the canonical `AgentEvent` model, `new_event()`,
  `parse_event()`, `append_event()`, and `to_dashboard_record()`.
- Events are stored per agent at `<LIMITLESS_HOME>/events/<agent>.jsonl`.
  `LIMITLESS_HOME` defaults to `~/.limitless`; agent ids containing path
  separators are rejected, and other unsafe filename characters are replaced.
- Added an `agent_events` dashboard stream. The dashboard re-scans the events
  directory, ingests new and existing per-agent files, skips and counts invalid
  complete lines, buffers partial trailing lines, and reuses the existing
  `EventHub`, SSE, REST, stats, and CSV paths.
- Added `limitless events emit` and `limitless events path` to the CLI.
- Preserved the existing `sandbox_events.jsonl` and `security_events.jsonl`
  readers and writers. No existing log was rewritten, moved, or deleted.

### Files modified

- Added `event_schema.py`.
- Modified `dashboard_server.py`.
- Modified `limitless/cli.py`.
- Added `tests/test_event_schema.py`.
- Added `tests/test_agent_events_dashboard.py`.
- Added `tests/test_events_cli.py`.
- Modified `HISTORY.md` and `PROJECT_CONTEXT.md` (this entry and protocol
  update only).
- No changes to `sandbox_runtime.py`, `policy_engine.py`, `rules_engine.py`,
  `main.py`, `network_guard.py`, `static/`, `templates/`, sandbox demos, or
  existing scripts.

### Tests executed and results

- Command: `.venv/Scripts/python.exe -m pytest tests/ -q`
  Environment: Windows (`win32`), Python 3.14.7, pytest 9.2.0.
  Result: **PASS** - `214 passed, 2 skipped` in 4.12s. The two skips are the
  pre-existing platform-gated path tests.
  Evidence: terminal output observed in this session.
  Not tested: Docker, the local model, the FastAPI server, and network access.
- Command: `.venv/Scripts/python.exe -m pytest tests/test_event_schema.py tests/test_agent_events_dashboard.py tests/test_events_cli.py -q`
  Result: **PASS** - 35 new tests passed.
- Command: `.venv/Scripts/python.exe -m compileall -q event_schema.py dashboard_server.py limitless/cli.py tests/test_event_schema.py tests/test_agent_events_dashboard.py tests/test_events_cli.py`
  Result: **PASS** - compile check completed without errors.

### New limitations discovered

- The dashboard UI templates and static assets were intentionally not changed,
  so the new `agent_events` stream is available through the API, SSE, stats,
  CSV, and health endpoints but is not surfaced as a dedicated UI filter or tab.
- Agent events do not feed the dashboard's session summaries; those still read
  `sandbox_sessions.jsonl` and `sandbox_events.jsonl` exactly as before.
- The tailer reads files present at startup from the last complete newline. A
  partial line larger than the 64 KB startup scan window is skipped rather than
  replayed.
- Invalid-line counts in `/health` cover complete lines currently on disk;
  the tailer also reports its own cumulative invalid-line count separately.

### Decisions made

- Decision: keep `event_schema.py` dependency-free apart from `pydantic`.
  Rationale: producers and consumers can share one schema without importing the
  runtime, policy engine, or rules engine. Alternative considered: place the
  schema in `dashboard_server.py`, rejected because the CLI and future producers
  would then import the web server.
- Decision: use one JSONL file per agent rather than one global event log.
  Rationale: avoids contention and makes per-agent retention or inspection
  straightforward. Alternative considered: a single `agent_events.jsonl`,
  rejected because the requested storage layout is per agent.
- Decision: map agent events onto the dashboard's legacy record aliases
  (`security_decision`, `requested_target`, `risk`, `details`) instead of
  teaching every filter about a second shape. Rationale: preserves existing
  behaviour and reuses tested code paths. Alternative considered: a parallel
  dashboard record type, rejected as unnecessary duplication.
- Decision: the tailer skips files present at startup but preserves their
  partial trailing bytes. Rationale: the SSE snapshot already serves history,
  while a line completed after startup must still flow live.
- Decision: leave all changes uncommitted. Rationale: the task requested review
  in the working tree before commit.

### Remaining tasks

- Review and commit the Phase 1 event-schema work when approved.
- Decide whether the dashboard UI should expose an `agent_events` filter or tab
  in a later phase.
- Continue with the remaining Phase 1 prompts.

---

## Update entry: 2026-12-09 - Claude Code hook and `limitless init`

### Step 0: real payload capture

Claude Code was **not available** in this environment:

- `Get-Command claude` returned nothing.
- `~/.claude` did not exist.

No real Claude Code payload was captured. The hook was therefore built against
the documented `PostToolUse` input, and every payload shape the code depends on
is recorded as a JSON fixture under `tests/fixtures/claude_code/`. Those
fixtures are documentation-derived, not captured from a real session. The owner
should run `limitless hook capture` on a machine with Claude Code and compare
the result before treating the mapping as verified against reality.

### Completed work

- Added `hooks/claude_code_hook.py`, an observe-only Claude Code `PostToolUse`
  producer. It reads one JSON payload from stdin, maps it to an `AgentEvent`,
  calls `rules_engine.decide_action()` in a `try/except`, writes with
  `event_schema.append_event()`, prints nothing to stdout, and always exits 0.
- Added `limitless init claude-code` with `--settings` and `--dry-run`.
  It creates or merges `~/.claude/settings.json`, installs an absolute
  Python-plus-hook command, backs up an existing file before modification, and
  is idempotent.
- Added `enforced: bool = False` to `AgentEvent` and surfaced it in
  `to_dashboard_record()`.
- Added `limitless hook capture`, which writes one stdin payload verbatim to
  `<LIMITLESS_HOME>/captured/<timestamp>.json`.
- Added 29 tests across the hook, init command, capture helper, and schema.

### Files modified

- Added `hooks/claude_code_hook.py`.
- Modified `event_schema.py` (added `enforced`).
- Modified `limitless/cli.py` (added `init claude-code` and `hook capture`).
- Modified `tests/test_event_schema.py`.
- Added `tests/test_claude_code_hook.py`, `tests/test_claude_code_init.py`,
  and `tests/test_hook_capture_cli.py`.
- Added `tests/fixtures/claude_code/` with seven payload fixtures and a README.
- Modified `HISTORY.md` and `PROJECT_CONTEXT.md`.
- Intentionally unchanged: `dashboard_server.py`, `static/`, `templates/`,
  `sandbox_runtime.py`, `policy_engine.py`, `rules_engine.py`, `main.py`, and
  `network_guard.py`.
- Changes are uncommitted in the working tree for review.

### Hook input fields the mapping depends on

All of the following are **documentation-only** in this update, because no real
Claude Code session was available.

| Field | Use | Source |
|---|---|---|
| `session_id` | `AgentEvent.session_id` | Documentation |
| `tool_name` | Action mapping; raw name retained in `details` | Documentation |
| `tool_input` | Stored in full in `details`; target extraction source | Documentation |
| `tool_input.file_path` | Target for `Read`, `Edit`, `Write` | Documentation |
| `tool_input.path` | Fallback target for file tools and unknown tools | Documentation assumption |
| `tool_input.notebook_path` | Fallback file target | Documentation assumption |
| `tool_input.command` | Target for `Bash` | Documentation |
| `tool_input.url` | Target for `WebFetch` | Documentation |
| `tool_input.query` | Target for `WebSearch` | Documentation |
| `tool_input.pattern` | Last-resort target for unknown tools | Documentation assumption |
| `cwd` | Passed as `project_dir` to rules; retained in `details` | Documentation |
| `hook_event_name` | Non-`PostToolUse` names are ignored | Documentation |
| `tool_response` | Retained in `details`, not used for mapping | Documentation |
| `tool_use_id` | Retained if present | Documentation |
| `transcript_path` | Retained if present | Documentation |
| `permission_mode` | Retained if present | Documentation |

Action mapping: `Bash -> RUN_COMMAND`, `Read -> READ`, `Edit -> EDIT`,
`Write -> WRITE`, `WebFetch -> NETWORK`, `WebSearch -> NETWORK`; every other
tool name becomes `TOOL` with the raw `tool_name` in `details`.

### Tests executed and results

- Command: `.venv/Scripts/python.exe -m pytest tests/ -q`
  Environment: Windows (`win32`), Python 3.14.7, pytest 9.2.0.
  Result: **PASS** - `243 passed, 2 skipped` in 11.15s. The two skips are the
  pre-existing platform-gated path tests.
  Evidence: terminal output observed in this session.
  Not tested: a real Claude Code session, Docker, the local model, the FastAPI
  server, and network access.
- Command: targeted hook/init/capture/schema tests.
  Result: **PASS** - 44 passed (includes existing schema tests).
- Command: `compileall` on all changed Python files.
  Result: **PASS** - no compile errors.
- Manual smoke tests: hook emitted one event from a fixture; init merged into an
  existing settings file and was idempotent on a second run; dry-run changed
  nothing; capture wrote the fixture bytes verbatim.

### New limitations discovered

- The hook mapping is unverified against real Claude Code output. Field names
  and `tool_input` shapes may differ in a real session.
- The hook is observe-only: `enforced` is always `False`; it never blocks a tool.
- `limitless init` installs only the `PostToolUse` hook; other hook events are
  not installed.
- The init idempotency check treats any command containing
  `claude_code_hook.py` as already installed, even if it points at a different
  checkout or Python interpreter.
- The dashboard UI was intentionally not changed; `enforced` flows through the
  API/SSE record but is not rendered by the existing templates.
- A real Claude Code hook may impose its own timeout; the script is small but
  imports `rules_engine`/`policy_engine` on each invocation.

### Decisions made

- Decision: build to the documented `PostToolUse` shape and ship fixtures.
  Rationale: no Claude Code install was available; inventing a capture would
  be worse than recording the documentation source. Alternative: skip the
  producer, rejected because the task requires it.
- Decision: map only the six named tools; all others become `TOOL`.
  Rationale: avoids silently treating an unknown tool as a file read.
  Alternative: map common tools such as `Glob`/`Grep`, deferred until real
  payloads confirm their shapes.
- Decision: always exit 0 and never write to stdout. Rationale: Claude Code may
  feed stdout to the model; a hook failure must not break the user's session.
- Decision: install a quoted absolute Python path plus absolute hook path.
  Rationale: works from any cwd on Windows and POSIX. Alternative: rely on
  `python` on `PATH`, rejected as non-deterministic.
- Decision: back up only when a modification is actually needed. Rationale:
  avoids noisy backups on idempotent re-runs; the backup is taken before the
  first write.
- Decision: leave all changes uncommitted. Rationale: the task requested working
  tree review before commit.

### Remaining tasks

- Owner: run `limitless hook capture` on a machine with Claude Code and replace
  or supplement the documentation-derived fixtures with real payloads.
- Verify `tool_input` field names and action mapping against those captures.
- Review and commit the Prompt 2 work when approved.
- Continue with the remaining Phase 1 prompts.

---

## Update entry: 2026-12-10 - Codex ingestion, OpenCode plugin, and redaction hardening

### Step 0: repository and environment state

- `git log -3 --oneline` showed `8fc8c61 Live Performance Shift` at HEAD.
- Prompt 2 work (Claude Code hook, `limitless init`, capture helper, fixtures,
  and tests) was still present as modified/untracked working-tree changes, not
  committed. The owner described Prompts 1-2 as committed, but the observed
  repository state did not show that. Prompt 1 is committed at `8fc8c61`.
- No commit was made for this update; all Prompt 2 and Prompt 3 changes remain
  in the working tree for review.
- Environment: Windows (`win32`), Python 3.14.7, pytest 9.2.0, Node.js
  v24.19.0, OpenCode Desktop/CLI 2.5.0.
- Claude Code is still unavailable (`claude` not found); its fixtures remain
  documentation-derived. Codex real transcripts were available.

### Completed work

- Fixed both known Prompt 2 defects:
  - Added `event_redaction.py`, containing the single implementation of
    recursive sensitive-data redaction.
  - `sandbox_runtime.redact_sensitive_data` now re-exports that helper, so the
    runtime and every producer share one implementation.
  - `event_schema.append_event()` now redacts `details`, `target`, and `reason`
    as a defence-in-depth safety net immediately before every write.
  - The Claude Code hook, `limitless events emit`, Codex ingestion, and the
    OpenCode plugin all redact before constructing or writing an event.
  - `rules_engine.DEFAULT_RULES_FILE` is now anchored to
    `Path(__file__).resolve().parent / "project_rules.json"` instead of the
    process working directory. Explicit rule-file paths are unchanged.
- Added `ingest/codex_ingest.py`:
  - Decodes real `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl.zst` files with
    pinned `zstandard==0.25.0`.
  - Maps Codex tool activity to `AgentEvent` with `agent_id="codex"`.
  - Resolves the session id from `session_meta.payload.session_id`, else the
    UUID in the rollout filename.
  - Prefers structured `event_msg.item_completed` items when a session has
    them, and falls back to `response_item` tool calls for older or synthetic
    transcripts. This avoids double-counting the raw call and its result.
  - Mapping: `CommandExecution` and shell/exec calls -> `RUN_COMMAND`;
    `FileChange` adds -> `WRITE`, updates -> `EDIT`; reads and `ImageView` ->
    `READ`; `Extension`, web searches, fetches, and browser-like MCP calls ->
    `NETWORK`; unknown nested tool records -> `TOOL` with the raw type in
    `details`.
  - Writes one event file per session:
    `<LIMITLESS_HOME>/events/codex-<session>.jsonl`, using
    `event_schema.append_event()`.
  - Uses deterministic event ids derived from
    `(agent, session id, record ordinal, sub-index)`. Re-reading a file,
    including with `--fresh`, skips ids already present in the per-session
    output file.
  - Skips and counts unknown top-level record types, malformed JSON lines, and
    unknown nested records. A corrupt compressed file is recorded in the
    cursor and skipped; it is never fatal.
  - Maintains `<LIMITLESS_HOME>/ingest/codex-cursor.json` keyed by absolute
    path, size, and `mtime_ns`. A second unchanged pass is a no-op.
- Added `limitless ingest codex` with `--sessions-dir`, `--watch`, `--fresh`,
  and `--json`. One pass is the default; `--watch` polls every 30 seconds.
- Added `plugins/opencode/limitless-tracker.js`, targeting the installed
  OpenCode 2.5.0 V2 promise plugin API:
  - Default export `{ id: "limitless.tracker", setup(ctx) }`.
  - Registers `ctx.tool.hook("execute.before", ...)`.
  - Writes AgentEvent-shaped JSONL directly to
    `<LIMITLESS_HOME>/events/opencode.jsonl`.
  - Maps OpenCode tools to the same action names, retains the raw tool name and
    input in `details`, and redacts credentials before writing.
  - Wraps `setup`, hook registration, mapping, and writing in `try/catch` so a
    tracker failure cannot break OpenCode.
- Added `plugins/opencode/package.json` (`type: module`, local ESM export) and
  `plugins/opencode/README.md` with install, verification, mapping, and
  limitation notes.
- Added 22 tests across redaction, rules-path loading, Codex ingestion/cursor/
  CLI, and the OpenCode plugin/dashboard path.

### Codex record inventory (decoded from 13 real rollout files)

Top-level record types observed:

| Type | Count |
|---|---:|
| `event_msg` | 462 |
| `response_item` | 417 |
| `token_usage_record` | 41 |
| `session_meta` | 13 |
| `turn_context` | 7 |
| `world_state` | 6 |

`response_item` payload types:

| Type | Count | Notes |
|---|---:|---|
| `message` | 316 | user/assistant text; not an action |
| `custom_tool_call` | 34 | all named `exec`; embeds `tools.*` JavaScript calls |
| `custom_tool_call_output` | 34 | tool output; not an action |
| `reasoning` | 33 | encrypted/summary content; not an action |

`event_msg` payload types:

| Type | Count |
|---|---:|
| `item_completed` | 364 |
| `token_count` | 49 |
| `task_started` | 22 |
| `task_complete` | 22 |
| `thread_settings_applied` | 5 |

`item_completed.item.type` values:

| Item type | Count |
|---|---:|
| `AgentMessage` | 278 |
| `Reasoning` | 33 |
| `UserMessage` | 22 |
| `CommandExecution` | 16 |
| `Extension` | 8 |
| `McpToolCall` | 3 |
| `FileChange` | 2 |
| `ImageView` | 2 |

Real `exec` inputs embedded these tools: `tools.exec_command`,
`tools.web__run`, `tools.view_image`, `tools.mcp__codex_app__*`,
`tools.request_permissions`, and `*** Begin Patch` edit payloads. The
structured `item_completed` records carried the exact command, `parsed_cmd`,
file changes, MCP server/tool, web query, and image path used by the mapper.

A real-tree smoke run produced 13 files seen, 13 ingested, 0 failed, 31 events
written, 0 unknown records. The same run repeated immediately skipped all 13
files and wrote 0 events.

### OpenCode API targeted

- Installed CLI/desktop version: **OpenCode 2.5.0** (`opencode v2.5.0`).
- Package inspected: `@opencode/plugin@2.5.0` from the npm registry.
- Hook API used: `ctx.tool.hook("execute.before", callback)`; the inspected
  `ToolHooks` type exposes `tool`, `info?`, `codemode`, `sessionID`, `agent`,
  `messageID`, `id`, and mutable `input`.
- Plugin shape used: default export `{ id, setup(ctx) }` (equivalent to
  `Plugin.define`), not the V1 `server()` bridge.
- The plugin is a local ESM package so both a directory path and an absolute
  file path can be configured in `opencode.json(c)`. No live OpenCode session
  was restarted or reloaded to observe the plugin in the server; verification
  was performed by importing the real file with Node 24 and simulating the V2
  hook registration.

### Files modified

- Added `event_redaction.py`.
- Added `ingest/__init__.py` and `ingest/codex_ingest.py`.
- Added `plugins/opencode/limitless-tracker.js`,
  `plugins/opencode/package.json`, and `plugins/opencode/README.md`.
- Modified `event_schema.py` (central `redact_event`/append safety net).
- Modified `limitless/cli.py` (redaction in `events emit`; `ingest codex`).
- Modified `hooks/claude_code_hook.py` (redact details, target, reason).
- Modified `rules_engine.py` (module-anchored default rules path).
- Modified `sandbox_runtime.py` (re-export the shared redaction helper only).
- Modified `pyproject.toml` and `requirements.txt`
  (`zstandard==0.25.0`).
- Added `tests/test_redaction.py`, `tests/test_rules_path.py`,
  `tests/test_codex_ingest.py`, and `tests/test_opencode_plugin.py`.
- Modified `HISTORY.md` and `PROJECT_CONTEXT.md`.
- Intentionally unchanged: `dashboard_server.py`, `static/`, `templates/`,
  `main.py`, `network_guard.py`, `policy_engine.py`, and the sandbox demo
  scripts.

### Tests executed and results

- Command: `.venv/Scripts/python.exe -m pytest tests/ -q`
  Environment: Windows (`win32`), Python 3.14.7, pytest 9.2.0.
  Result: **PASS** - `265 passed, 2 skipped` in 11.84s.
  The two skips are the pre-existing platform-gated path tests.
  Evidence: terminal output observed in this session.
  Not tested: a live OpenCode plugin load, a real Claude Code session, Docker,
  the local model, the FastAPI server, and network access.
- Command: targeted tests for the 22 new cases.
  Result: **PASS** - `22 passed`.
- Command: `python -m compileall` on all changed Python files.
  Result: **PASS** - no compile errors.
- Manual CLI check: `python -m limitless.cli ingest codex --help` showed the
  expected `--sessions-dir`, `--watch`, `--fresh`, and `--json` options.
- Manual real-file smoke: 13 Codex rollout files decoded; 31 events written;
  immediate second pass skipped all 13 files; the generated lines parsed with
  `event_schema.parse_event`.
- Manual Node smoke: imported the real plugin file, mapped `bash` and `read`,
  redacted `sk-*` input, and wrote a dashboard-readable line.

### New limitations discovered

- The OpenCode plugin was not observed inside a running OpenCode server. The
  V2 hook registration and event shape were verified with a simulated context
  and Node 24, not with a live session.
- Only `tool.execute.before` is hooked. Tool results, errors, denials, and
  execution duration are not recorded by the plugin.
- OpenCode event ids are random UUIDs. Reloads or duplicate hook fires can
  produce duplicate lines; there is no cross-process dedupe.
- Redaction is pattern-based and cannot guarantee that every secret is caught,
  especially custom token formats or secrets split across fields.
- Codex `--fresh` re-reads every rollout and deduplicates by scanning existing
  per-session event files; runtime grows with retained event history.
- The Codex cursor does not prune entries for deleted transcript files.
- Corrupt Codex files are retried on every `--fresh` pass (and re-recorded),
  because the cursor is intentionally ignored.
- The real Codex tree used for the smoke test is local to this machine. The
  automated real-file test is skipped when `~/.codex/sessions` is absent.
- Claude Code still has no real captured payload, so its mapping remains
  documentation-derived.
- A tenant/agent parsing a Codex `exec` input is inherently heuristic; the
  structured `item_completed` path is preferred whenever it exists.

### Decisions made

- Decision: extract redaction to a standalone `event_redaction.py` and
  re-export it from `sandbox_runtime`. Rationale: one implementation, no heavy
  runtime import for hooks/ingesters, no behaviour drift. Alternative: copy the
  helper, rejected.
- Decision: add redaction inside `append_event` as well as at each producer.
  Rationale: guarantee the on-disk contract even for direct callers. The
  producers still redact first so their returned/logged objects are safe.
- Decision: prefer structured `item_completed` records when present, with a
  `response_item` fallback. Rationale: structured records carry exact command,
  patch, MCP, web, and image metadata; the fallback keeps older/synthetic
  transcripts usable. Alternative: map both, rejected because it double-counts.
- Decision: one file per Codex session named `codex-<session>.jsonl`.
  Rationale: matches the per-session requirement and keeps dashboard tailing
  simple. Alternative: one `codex.jsonl`, rejected as ambiguous for cursors
  and inspection.
- Decision: deterministic event ids from session, ordinal, and sub-index.
  Rationale: makes `--fresh` and repeated passes idempotent without relying on
  payload-provided ids.
- Decision: cursor keyed by absolute path plus `size` and `mtime_ns`.
  Rationale: detects both replacement and append without hashing large files.
- Decision: OpenCode plugin writes the schema directly instead of invoking
  Python. Rationale: the plugin runs in the OpenCode server and cannot import
  `event_schema`; direct JSONL keeps latency low and matches the dashboard
  contract. The Python test validates every line it writes.
- Decision: leave all Prompt 2 and Prompt 3 changes uncommitted. Rationale:
  the task requested working-tree review before commit.

### Remaining tasks

- Load the plugin in a live OpenCode session, run a tool, and confirm
  `opencode.jsonl` receives the line without affecting tool execution.
- Capture real Claude Code payloads and verify the hook fixture shapes.
- Review and commit the Prompt 2 and Prompt 3 work when approved.
- Decide whether the dashboard UI should expose per-agent filters or the
  `enforced` field.
- Continue with the remaining Phase 1 prompts.

---

## Update entry: 2026-12-14 - Real enforcement (Claude Code + OpenCode)

### Completed work

- **IMPLEMENTED / VERIFIED locally:** `enforcement.py` is the single gate.
  Config lives at `<LIMITLESS_HOME>/config.json` (`mode: audit|enforce`,
  `fail_closed: true`); `LIMITLESS_MODE` and `LIMITLESS_FAIL_CLOSED` override it
  per process tree. Audit only labels a decision; enforce denies `BLOCK`.
  `EDIT` is evaluated as `WRITE` and `NETWORK` as `HTTP_REQUEST`. A policy
  error, or a mapped action with no target, fails closed in enforce mode.
- **IMPLEMENTED / VERIFIED locally:** `hooks/claude_code_pre_hook.py` is the
  Claude Code `PreToolUse` gate. It reuses the PostToolUse mapping, prints the
  documented `hookSpecificOutput.permissionDecision: "deny"` JSON with a
  reason, and writes an event with `enforced=true` only when it denies. Allowed
  calls print nothing. Unmapped tools are not gated. It always exits 0.
- **IMPLEMENTED / VERIFIED locally:** `limitless init claude-code --enforce`
  installs both `PreToolUse` and `PostToolUse` hooks and writes `mode=enforce`.
  The default install remains audit-only. It stays idempotent, backs up existing
  settings once, and the dry run shows both entries without writing.
- **IMPLEMENTED / VERIFIED locally:** `limitless enforce check --action ...
  --target ... --json` exposes the gate to scripts and the plugin. It always
  exits 0 for a completed evaluation; callers read `allowed`.
- **IMPLEMENTED / VERIFIED locally:** the OpenCode plugin now reads the shared
  mode, calls the Python gate for mapped actions, throws on `allowed: false`,
  records the blocked event with `enforced=true`, and fails closed if the gate
  cannot run. `LIMITLESS_PYTHON` selects the interpreter. Unmapped tools and
  audit mode are unchanged. The README documents all of it.
- **AUDIT ONLY:** Codex still has no pre-execution hook, so its ingestion
  cannot block. Nothing in this update changes Codex behaviour.
- Added 31 tests: 15 gate/CLI, 8 PreToolUse hook, 4 init, 4 OpenCode plugin.

### Tests executed and results

- Command: `.venv/Scripts/python.exe -m pytest tests/ -q`
  Environment: Windows (`win32`), Python 3.14.7, pytest 9.2.0.
  Result: **PASS** - `296 passed, 2 skipped` in 22.07s.
- Manual smoke (enforce config, temporary home): a `Read` of `.env` returned
  `permissionDecision: "deny"` with the `.env` policy reason; the written event
  had `decision=BLOCK`, `risk=HIGH`, `enforced=true`; a safe `README.md` read
  was allowed; `limitless enforce check` returned matching JSON for both.

### New limitations discovered

- The Claude Code `PreToolUse` JSON contract was implemented from documentation
  and verified in a subprocess, not in a running Claude Code client. The same
  applies to OpenCode's throw-to-cancel behaviour: Node simulation only.
- Enforcement covers only mapped actions (`READ`, `WRITE`, `EDIT`,
  `RUN_COMMAND`, `NETWORK`). Unknown tools remain ungated by design.
- An unexpected hook crash logs one stderr line and allows the call. Gate-level
  errors still fail closed; only a broken hook process itself bypasses.
- A denied Claude attempt produces one PreToolUse event; no PostToolUse event
  exists because the tool never ran.
- OpenCode pays one Python process start per gated call (a few hundred ms).
- Codex cannot block in this phase.
- The dashboard UI still does not render `enforced`; its "blocked" count mixes
  audit labels with real denials.

### Decisions made

- One Python gate is the source of truth; the JS plugin shells out instead of
  duplicating rule logic.
- Audit is the default; enforcement requires `--enforce` or `mode=enforce`.
  `LIMITLESS_MODE=audit` pauses blocking without reinstalling hooks.
- PreToolUse records only denials, avoiding a duplicate allow event beside the
  PostToolUse record.
- Unmapped tools are allowed because the policy has no meaningful action for
  them; blocking them would break ordinary Claude Code use.

---

## Update entry: 2026-12-15 - Browser-free terminal commands

### Completed work

- **IMPLEMENTED / VERIFIED locally:** `limitless/watch.py` tails the per-agent
  JSONL files directly using byte offsets (no Flask, no browser).
  Incomplete lines wait for their newline, malformed lines are skipped, and
  truncated/replaced files are re-read when the saved offset is no longer on a
  line boundary.
- **IMPLEMENTED / VERIFIED locally:** `limitless watch [--agent] [--action]
  [--interval] [--once]` prints one readable line per event, marking enforced
  denials with `ENFORCED`.
- **IMPLEMENTED / VERIFIED locally:** `limitless enforce mode [audit|enforce]`
  shows or sets the enforcement mode (writes `<LIMITLESS_HOME>/config.json`).
- **IMPLEMENTED / VERIFIED locally:** `limitless rules list|add|remove` manages
  `project_rules.json` (or `--rules PATH`) without the dashboard, reusing
  `rules_engine.validate_rule_payload` / `save_rules`.
- Added 12 tests (6 watcher, 6 mode/rule CLI).

### Tests executed and results

- Command: `.venv/Scripts/python.exe -m pytest tests/ -q`
  Environment: Windows (`win32`), Python 3.14.7, pytest 9.2.0.
  Result: **PASS** - `308 passed, 2 skipped` in 19.32s.
- Targeted: `tests/test_watch.py tests/test_rules_cli.py` -> 12 passed.
- `compileall` on `limitless/watch.py` and `limitless/cli.py`: no errors.

### New limitations discovered

- The watcher does not detect a file rewritten to a new file of exactly the
  same byte size; it is documented as a shortcut in `limitless/watch.py`.
- `limitless watch` is a line stream, not a full-screen TUI; no keyboard
  filters, no in-terminal rule editing, no inspector pane yet.
- Rules CLI includes only the core fields (no project/agent/task scoping flags);
  scoped rules still need the dashboard or a hand-edited JSON file.

---

## Update entry: 2026-12-25 - Fix Linux CI failure from resolved interpreter path

### Failure and cause

- GitHub Actions on Ubuntu/Python 3.11 failed 9 tests (`300 passed, 1 skipped`)
  in the Claude Code PostToolUse hook paths; the same suite passed on Windows.
- The tests and `limitless init claude-code` built the hook command from
  `Path(sys.executable).resolve()`. On POSIX a venv's `python` is a symlink to
  the base interpreter, so `.resolve()` escaped the venv; the hook ran without
  installed packages, swallowed the import error, exited 0, and wrote no event.

### Fix

- Use `sys.executable` / `Path(sys.executable)` unresolved in the hook test
  helpers, `tests/test_claude_code_init.py`, and `_claude_hook_paths()` in
  `limitless/cli.py`, so installed hooks keep the active virtual environment.
- Added regression tests: the installed command contains `sys.executable` as
  reported, and running that command from outside the repo writes one event.
- No change to the hook's always-exit-0, empty-stdout fail-safe behaviour.
