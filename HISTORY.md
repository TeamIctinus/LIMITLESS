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
