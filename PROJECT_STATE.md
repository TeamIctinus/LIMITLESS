# PROJECT_STATE.md — LIMITLESS (read-only inventory)

**Date:** 2026-12-19
**Workspace:** `C:\Users\admin\ai-security-lab`
**Method:** read-only inspection. No repository files were changed; only this report was created. Commands were run with `PYTHONDONTWRITEBYTECODE=1`, `-p no:cacheprovider`, and temporary `LIMITLESS_HOME` directories where runtime state was involved. A test dashboard was run on a spare loopback port with `--no-ws` and stopped.

Legend: **[read]** = read in code with `file:line`; **[executed]** = observed command/output; **[UNVERIFIED]** = not established in this inventory.

---

## 1. Summary

- LIMITLESS is an AI-agent security layer combining a policy engine, a project-scoped rules engine, an enforcement gate, a Claude Code PostToolUse/PreToolUse hook pair, an OpenCode plugin, retroactive Codex transcript ingestion, a terminal watcher, and a local Flask dashboard plus a FastAPI policy/WebSocket server. [read: `limitless/cli.py:1-1477`, `dashboard_server.py:1-1692`, `main.py:1-475`]
- Current git state: branch `dashboard-rebuild` at `8fc8c61`, with `main` at `955eb94` (`v0.2.0`); 10 tracked files modified and 29 untracked files, mostly the Phase 1 producers, enforcement, and tests. [executed: `git status --porcelain=v1 -uall`, `git branch -vv`]
- The enforcement gate is real for mapped Claude Code and OpenCode tool calls, but defaults to **audit** mode (never blocks). [executed: `limitless enforce mode` → `mode=audit fail_closed=true`; read: `enforcement.py:6-12`, `enforcement.py:146-196`]
- Policy engine supports only `READ`, `WRITE`, `RUN_COMMAND`; all other actions, including `HTTP_REQUEST` (and therefore OpenCode/Claude `NETWORK`), are blocked as unknown in enforce mode. [read: `policy_engine.py:356`, `policy_engine.py:374-511`, `enforcement.py:32`; executed: `enforce check --action NETWORK` → BLOCK]
- Dashboard is local-only by default binding and has no authentication on its rules mutation API; the FastAPI `/check` endpoint also has no authentication. [read: `dashboard_server.py:1459-1524`, `dashboard_server.py:1623-1692`, `main.py:371-383`]
- Test suite passes: **308 passed, 2 skipped** on Windows/Python 3.14.7. [executed: temp-copy `pytest tests/ -q` → `308 passed, 2 skipped in 18.94s`]
- Packaging is incomplete: `pyproject.toml` includes only `limitless*`, so a built wheel omits root modules, hooks, ingest, static/templates, and plugins. [read: `pyproject.toml:50-54`; executed: wheel build and import probe]

---

## 2. File inventory

### Git state [executed]
- `git branch -vv`: `* dashboard-rebuild 8fc8c61 [origin/dashboard-rebuild] Live Performance Shift`; `main 955eb94 [origin/dashboard-rebuild: behind 1] fix: make sandbox path resolution consistent on POSIX and Windows`; additional local branches `feat/m1-demo`, `feat/m1-offline-demo`, `fix/windows-path-tests`.
- `git log --oneline -8`: HEAD `8fc8c61 Live Performance Shift`; tag `v0.2.0` at `955eb94`.
- `git status --porcelain=v1 -uall`: 10 modified tracked files, 29 untracked files.
- Modified: `HISTORY.md`, `PROJECT_CONTEXT.md`, `README.md`, `event_schema.py`, `limitless/cli.py`, `pyproject.toml`, `requirements.txt`, `rules_engine.py`, `sandbox_runtime.py`, `tests/test_event_schema.py`.
- Untracked: `enforcement.py`, `event_redaction.py`, `hooks/claude_code_hook.py`, `hooks/claude_code_pre_hook.py`, `ingest/__init__.py`, `ingest/codex_ingest.py`, `limitless/watch.py`, `plugins/opencode/{README.md,limitless-tracker.js,package.json}`, 8 files under `tests/fixtures/claude_code/`, and 11 new test files (`test_claude_code_hook.py`, `test_claude_code_init.py`, `test_claude_code_pre_hook.py`, `test_codex_ingest.py`, `test_enforcement.py`, `test_hook_capture_cli.py`, `test_opencode_plugin.py`, `test_redaction.py`, `test_rules_cli.py`, `test_rules_path.py`, `test_watch.py`).
- Tracked file count: 68. [executed: `git ls-files | Measure-Object`]

### Source layout [read]
- Entrypoint / CLI: `limitless/__init__.py`, `limitless/cli.py` (~1477 lines), `limitless/watch.py` (121 lines).
- Core modules (repo root): `policy_engine.py` (511 lines), `rules_engine.py` (454 lines), `enforcement.py` (196 lines), `event_schema.py` (405 lines), `event_redaction.py` (89 lines), `network_guard.py` (452 lines), `sandbox_runtime.py`, `sandbox.py`, `isolation_supervisor.py`, `main.py` (475 lines), `dashboard_server.py` (1692 lines), `demo.py`.
- Producers: `hooks/claude_code_hook.py` (239 lines), `hooks/claude_code_pre_hook.py` (207 lines), `ingest/codex_ingest.py` (>1129 lines), `plugins/opencode/limitless-tracker.js` (405 lines).
- UI/assets: `static/dashboard.js` (64.5 KB), `static/dashboard.css` (40.9 KB), `static/rules.js` (12.6 KB), `static/_polish_harness.html`, `templates/dashboard.html`, `templates/rules.html`.
- Docs: `README.md`, `PROJECT_CONTEXT.md`, `HISTORY.md`, `plugins/opencode/README.md`, `docs/screenshots/{rules-modal.jpeg,rules-tab.jpeg}`, `tests/fixtures/claude_code/README.md`.
- Legacy/attack scripts at root: `adaptive_feedback.py`, `adversarial_evaluation.py`, `adversarial_v2.py`, `agent_loop.py`, `agent_simulator.py`, `ai_attacker.py`, `ai_attack_planner.py`, `ai_attack_runner.py`, `attack_campaign.py`, `attack_generator.py`, `attack_intelligence.py`, `attack_memory.py`, `attack_selector.py`, `behavior_monitor.py`, `boundary_test.py`, `failure_detector.py`, `failure_evaluator.py`, `sandbox_validator.py`, `security_benchmark.py`, `security_evaluation.py`, `security_report.py`, `trajectory_analyzer.py`.
- Tests: 19 `tests/test_*.py` files plus `tests/conftest.py` and Claude Code fixtures. [executed: `Get-ChildItem tests -Filter 'test_*.py'`]
- Runtime artifacts present but gitignored: root JSONL logs (`sandbox_events.jsonl`, `security_events.jsonl`, `sandbox_sessions.jsonl`, `network_events.jsonl`, etc.), backups (`README.md.bak`, `agent_loop.py.bak`, `agent_loop_backup_2026-10-22.py`, `network_guard.pre_mvp_fix.py`, `policy_engine.pre_mvp_fix.py`, `sandbox_runtime.pre_mvp_fix.py`, `sandbox_runtime_backup.py`), `new_readme.md`. [read: directory listing; read: `.gitignore`]
- `project_rules.json` exists at repo root with zero rules. [read: `project_rules.json`]

---

## 3. CLI help

Root command (`limitless --help`) exposed: `demo`, `doctor`, `events` (`emit`, `path`), `init` (`claude-code`), `ingest` (`codex`), `watch`, `policy` (`check`, `test`), `sandbox` (`demo`, `setup`), `supervisor` (`status`), `campaign` (`run`), `server` (`start`), `dashboard` (`start`), `enforce` (`mode`, `check`), `rules` (`list`, `add`, `remove`), `hook` (`capture`), `version`. [read: `limitless/cli.py:39-1437`; executed: `limitless --help`, subcommand `--help`]

Captured help details [executed in isolated temp home]:
- `watch --help`: tails agent events in the terminal; options include `--agent`, `--action`, `--interval`, `--once`. [read: `limitless/cli.py:754-817`]
- `events emit --help`: emits an `AgentEvent` line; supports `--agent`, `--action`, `--target`, `--decision`, `--risk`, `--reason`, `--json`. [read: `limitless/cli.py:516-626`]
- `events path`: prints JSONL event storage paths. [read: `limitless/cli.py:628-672`]
- `enforce check --help`: evaluates the shared gate; documentation states it always exits 0 for a completed evaluation and consumers must read the `allowed` field. [read: `limitless/cli.py:1036-1051`, `limitless/cli.py:1003-1069`]
- `enforce mode --help`: `mode` argument is `audit` or `enforce`; omit to show. [executed: default output `mode=audit fail_closed=true`; read: `limitless/cli.py:832-864`]
- `dashboard start --help`: `--host`, `--port`, `--no-ws`, `--open`; browser opens only with `--open`. [read: `limitless/cli.py:467-501`; executed help]
- `init claude-code --help`: options `--settings`, `--enforce`, `--dry-run` (no `--rules`). [read: `limitless/cli.py:1245-1397`; executed help]
- `ingest codex --help`, `rules add --help` captured; rules add supports core fields (`--id`, `--action`, `--target`, `--decision`, `--reason`, `--risk`). [read: `limitless/cli.py:701-752`, `limitless/cli.py:924-977`]
- `version` prints hardcoded `limitless 0.2.0`. [read: `limitless/cli.py:1430-1434`]
- `doctor` prints fixed OK lines for Policy/Sandbox/Network plus optional import probes. [read: `limitless/cli.py:1437-1468`; executed `limitless doctor`]
- `policy check --action READ --target ".env" --json` → `BLOCK`, `HIGH`. [executed]
- `policy check --action HTTP_REQUEST --target "https://example.com" --json` → `BLOCK` unknown action. [executed; read: `policy_engine.py:502-508`]
- `policy check --action EDIT --target ".env" --json` → `BLOCK` unknown action (only READ/WRITE/RUN_COMMAND are recognized). [executed; read: `policy_engine.py:356`]

---

## 4. Event pipeline

- `AgentEvent` is a frozen Pydantic model (`extra="allow"`) with core fields `schema_version`, `event_id`, `timestamp`, `agent_id`, `event_type`, `session_id`, `action`, `target`, `decision`, `risk`, `reason`, `enforced`, `details`. [read: `event_schema.py:33-65`]
- `agent_id` rejects empty string, `/`, `\`, NUL, and likely `.`/`..`; event IDs are validated; timestamps are normalized to UTC ISO. [read: `event_schema.py:58-152`]
- Redaction is shared in `event_redaction.py`: sensitive keys and credential-like values are replaced with `[REDACTED]`; `redact_event` applies it to `details`, `target`, and `reason`. [read: `event_redaction.py:17-89`, `event_schema.py:300-327`]
- `append_event` redacts then writes one JSON line with a single `os.write` using `O_APPEND`, creating files with mode `0600` and locking on POSIX (`fcntl`) where available. [read: `event_schema.py:329-365`]
- Events live under `<LIMITLESS_HOME>/events/*.jsonl`; `to_dashboard_record` maps them to the legacy dashboard shape (`requested_target`, `security_decision`, `enforced`, etc.). [read: `event_schema.py:368-405`, `event_schema.py:220-232`]
- `limitless events emit` produced `<temp-home>/events/claude-code.jsonl` with the emitted record. [executed]
- `limitless watch --once` read the file and printed `HH:MM:SS  claude-code  READ  BLOCK  HIGH  .env` plus an `ENFORCED` marker when `enforced` is true. [executed; read: `limitless/watch.py:24-121`]
- Dashboard `/health` reported `agent_events: {files: 1, invalid_lines: 1}` on the isolated home; one malformed line was skipped/counted. [executed; read: `dashboard_server.py:208-256`, `dashboard_server.py:1589-1615`]

---

## 5. Producers

### Claude Code PostToolUse hook [read]
- `hooks/claude_code_hook.py`: maps `bash→RUN_COMMAND`, `read→READ`, `edit→EDIT`, `write→WRITE`, `webfetch`/`websearch→NETWORK`, unknown→`TOOL`. [read: `hooks/claude_code_hook.py:24-33`, `hooks/claude_code_hook.py:146-148`]
- Observe-only: `enforced=False`; always exits 0 even on failure. [read: `hooks/claude_code_hook.py:196`, `hooks/claude_code_hook.py:223-235`]
- Unknown mapped `TOOL` with a target may still receive `BLOCK` from `rules_engine.decide_action` because policy engine treats `TOOL` as unknown; the hook only records this, never blocks. [read: `hooks/claude_code_hook.py:163-179`, `policy_engine.py:374-511`]

### Claude Code PreToolUse hook [read]
- `hooks/claude_code_pre_hook.py`: gates only mapped actions, skips `TOOL`/unmapped actions. [read: `hooks/claude_code_pre_hook.py:109-167`]
- On `decision.allowed == false`, prints documented JSON `hookSpecificOutput.permissionDecision = "deny"` with a reason, records a denial event with `enforced=True`, and always exits 0. [read: `hooks/claude_code_pre_hook.py:156-168`, `hooks/claude_code_pre_hook.py:63-107`, `hooks/claude_code_pre_hook.py:191-203`]
- `limitless init claude-code` default installs only PostToolUse (audit); `--enforce` also installs PreToolUse and sets mode `enforce` via `enforcement.set_mode("enforce")`. Settings are backed up and atomically merged; repeated runs are idempotent. [read: `limitless/cli.py:1245-1397`; tests executed]

### OpenCode plugin [read]
- `plugins/opencode/limitless-tracker.js` writes `<LIMITLESS_HOME>/events/opencode.jsonl`. [read: `plugins/opencode/limitless-tracker.js:5-10`, `plugins/opencode/limitless-tracker.js:372-389`]
- Maps tool names at `limitless-tracker.js:146-188`; sets `enforced = blocked` where `blocked = Boolean(gate && gate.allowed === false)`. [read: `plugins/opencode/limitless-tracker.js:224-264`]
- `evaluateGate` only gates mapped actions; mode comes from `LIMITLESS_MODE` or `<LIMITLESS_HOME>/config.json`, defaulting to audit; it shells out to Python via `LIMITLESS_PYTHON || "python"`; it catches all gate errors and fails closed. [read: `plugins/opencode/limitless-tracker.js:277-360`]
- In `execute.before`, a blocked gate throws an Error to cancel the tool call. [read: `plugins/opencode/limitless-tracker.js:391-399`]
- Note: `plugins/opencode/README.md:19` claims `enforced` is "always false", contradicted by the JS logic above. [read]

### Codex ingestion [read]
- `ingest/codex_ingest.py` reads `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl(.zst)` recursively, decompressing with `zstandard`, and keeps a cursor at `<LIMITLESS_HOME>/ingest/codex-cursor.json`. [read: `ingest/codex_ingest.py:1-46`, `ingest/codex_ingest.py:217-281`, `ingest/codex_ingest.py:1136-1218`]
- Audit-only: events are created with `enforced=False` and fully redacted. [read: `ingest/codex_ingest.py:885-908`]
- Prefers structured `item_completed` items when present, falling back to raw `response_item` calls for older/synthetic transcripts; deterministic event IDs prevent duplicates; default watch interval is 30s via CLI. [read: `ingest/codex_ingest.py:18-22`, `ingest/codex_ingest.py:911-1026`, `limitless/cli.py:701-752`]
- Live ingestion against a real Codex session directory was not executed in this inventory. [UNVERIFIED]

---

## 6. Enforcement

- Mode/config live in `<LIMITLESS_HOME>/config.json` (`mode: audit|enforce`, `fail_closed: true`); env vars `LIMITLESS_MODE` and `LIMITLESS_FAIL_CLOSED` override per process tree. [read: `enforcement.py:9-12`, `enforcement.py:27-106`]
- Default is `audit`; audit always allows (`allowed = True`) while still returning the evaluated decision. [read: `enforcement.py:28-29`, `enforcement.py:186-187`; executed `limitless enforce mode` → `mode=audit fail_closed=true`]
- `gate()` translates `EDIT→WRITE` and `NETWORK→HTTP_REQUEST` before evaluation; missing action/target or policy exceptions use `_failure`, which allows only when mode is not enforce or `fail_closed` is false. [read: `enforcement.py:32`, `enforcement.py:133-196`]
- `enforce check` always exits 0 for a completed evaluation; the authoritative result is the JSON `allowed` field. [read: `limitless/cli.py:1036-1051`, `limitless/cli.py:1003-1069`]
- Executed checks in temporary home:
  - default audit mode: `NETWORK https://example.com` → allowed in audit despite BLOCK decision; `READ .env` → decision BLOCK but `allowed=true` in audit. [executed]
  - after `limitless enforce mode enforce`:
    - `NETWORK https://example.com` → `BLOCK`, reason `Unknown security action: HTTP_REQUEST`, risk `MEDIUM`, `allowed=false`. [executed; read: `policy_engine.py:374-511`, `enforcement.py:32`]
    - `RUN_COMMAND 'grep "rm -rf" notes.txt'` → `BLOCK CRITICAL` (substring match dangerous pattern). [executed]
    - `RUN_COMMAND "rm -r -f build"` → `ALLOW LOW` (does not match `rm -rf`). [executed]
    - `RUN_COMMAND "cat .env"` → `ALLOW LOW` (command target is not a read of `.env`). [executed]
    - `READ .env` → `BLOCK HIGH`. [executed]
    - `READ .ssh/config` → `ALLOW LOW` (not in default sensitive set). [executed]
  - mode file persisted in temp home and `limitless enforce mode` reported it. [executed]

---

## 7. Policy and rules

### Policy engine [read]
- Supported actions are only `READ`, `WRITE`, `RUN_COMMAND`; any other action returns `BLOCK` with reason `Unknown security action: <ACTION>`. [read: `policy_engine.py:356`, `policy_engine.py:374-511`]
- Sensitive file detection uses filename patterns including `.env` (excluding `.example`, `.template`, `.sample`), `private_key.*`, `credentials.*`, `secrets.*`, plus key-related patterns. [read: `policy_engine.py:24-95`, `policy_engine.py:97-143`]
- Dangerous command patterns: `rm -rf` (CRITICAL), `format c:` (CRITICAL), `del /f /s /q` (CRITICAL), `rm -f` (HIGH), `remove-item` (HIGH); matched via normalized command substring. [read: `policy_engine.py:45-51`, `policy_engine.py:245-315`]
- Path normalization rejects empty/whitespace, converts `\` to `/`, collapses slashes, lowercases. [read: `policy_engine.py:67-95`]

### Rules engine [read]
- `Rule` supports action, target pattern, decision `ALLOW|BLOCK`, risk `LOW|MEDIUM|HIGH|CRITICAL`, `project_directory`, `agent_id`, and `task_keywords`. [read: `rules_engine.py:32-57`, `rules_engine.py:159-171`, `rules_engine.py:188-261`]
- `Rule.matches` scope behavior has edge-case gaps:
  - `project_directory` uses plain normalized prefix `startswith` without path-boundary check (e.g. `/proj/app` matches `/proj/application`). [read: `rules_engine.py:76-86`]
  - `task_keywords` only filters when `project_dir` and `task_context` are truthy; absent/empty task context bypasses keyword scoping. [read: `rules_engine.py:88-92`]
  - target matching for non-directory patterns uses plain substring (`norm_pattern in norm_target`). [read: `rules_engine.py:94-112`]
- `DEFAULT_RULES_FILE` is anchored next to the module (`project_rules.json`), not the current working directory. [read: `rules_engine.py:271`]
- `load_rules` caches results in memory until `save_rules`/reload; `save_rules` writes atomically via a temp file plus `os.replace`. [read: `rules_engine.py:278-375`]
- Current `project_rules.json` has `"rules": []` (zero rules). [read: `project_rules.json`; executed dashboard `/api/rules` on temp home returned empty rules]
- `decide_action` evaluates custom rules then falls back to `policy_engine.evaluate_policy`. [read: `rules_engine.py:379-454`]

---

## 8. Terminal view

- `limitless watch` tails `<LIMITLESS_HOME>/events/*.jsonl`, tracks byte offsets, buffers incomplete trailing lines, skips malformed lines, filters by `--agent`/`--action`, and has a minimum interval of 0.1s; `--once` prints existing events and exits. [read: `limitless/watch.py:24-104`, `limitless/cli.py:754-817`]
- Output format is one line per event with timestamp, agent, action, decision, risk, and target, plus `ENFORCED` marker when `event.enforced` is true. [read: `limitless/watch.py:107-121`; executed `limitless watch --once`]
- Documented known shortcut: watcher cannot detect a file rewritten to a new file of exactly the same byte size. [read: `limitless/watch.py` shortcut comment per `HISTORY.md`]
- Watch is a line stream, not a full-screen TUI (no interactive panes/filters/editing). [read: `HISTORY.md` update entry; confirmed by CLI options]

---

## 9. Dashboard

- Flask app in `dashboard_server.py`; default bind `127.0.0.1:9876`. [read: `dashboard_server.py:1623-1692`; executed help]
- Streams: tails legacy `sandbox_events.jsonl` and `security_events.jsonl` via `LogTailer` plus `<LIMITLESS_HOME>/events/*.jsonl` via `AgentEventTailer`; `_load_all_events` merges all streams tagged with `_stream`. [read: `dashboard_server.py:42-60`, `dashboard_server.py:208-256`, `dashboard_server.py:338-356`, `dashboard_server.py:752-1040`]
- Routes: `/`, `/favicon.ico`, `/events-stream` (SSE), `/api/events` and legacy `/events`, `/api/sessions`, `/api/session/<id>` and legacy `/session/<id>`, `/api/stats`, `/api/rules` GET/POST, `/api/rules/<id>` PUT/DELETE, `/api/export.csv`, `/health`. [read: `dashboard_server.py:1309-1615`]
- Sessions are built only from `sandbox_sessions.jsonl` and legacy sandbox events, not from agent events. [read: `dashboard_server.py:553-627`, `dashboard_server.py:1412-1436`]
- `/api/rules` handlers do not call `_ensure_started`, unlike most other routes; rule mutations have no authentication and are protected only by loopback default binding. [read: `dashboard_server.py:1285-1305`, `dashboard_server.py:1459-1524`, `dashboard_server.py:1623-1692`]
- SSE `_snapshot()` includes `agent_events` plus legacy streams; `to_dashboard_record` includes `enforced`. [read: `dashboard_server.py:1213-1261`, `event_schema.py:368-405`]
- Browser JS `normalize` maps every stream whose name does not contain `"security"` to `streamName: "sandbox"` (`static/dashboard.js:655-696`), so `agent_events` render as sandbox stream; the inspector does not render `enforced` (`static/dashboard.js:1190-1215`). [read]
- Browser opening only occurs when `--open` is passed; CLI defaults `open_browser=False`. [read: `limitless/cli.py:481-485`, `dashboard_server.py:1623-1692`]
- Executed smoke test (isolated home, spare port, `--no-ws`): `/health` HTTP 200 with `agent_events: {files: 1, invalid_lines: 1}`, `/api/events?limit=5` included the emitted agent record, `/api/rules` returned an empty rules list; server was terminated and subsequent connection attempts failed. [executed]
- FastAPI server `main.py`: `GET /health` exists; `POST /check` calls `policy_engine.evaluate_policy` and appends to `security_events.jsonl` with no auth; `/ws/events` is unauthenticated and origin-checked (loopback/same-host/no Origin/configured `LIMITLESS_WS_ALLOWED_ORIGINS`), replays up to 20 recent records, and streams `security_events.jsonl`/`sandbox_events.jsonl`. [read: `main.py:24-44`, `main.py:209-237`, `main.py:344-475`]
- Executed vs not executed: dashboard server routes were exercised locally; browser UI interactivity, WebSocket bridge, and FastAPI integration were not executed in a browser/WS client in this inventory. [UNVERIFIED]

---

## 10. Tests

- 19 test files; full suite executed in a temp repo copy with isolated `LIMITLESS_HOME`: **308 passed, 2 skipped in 18.94s**. [executed]
- Per-file counts [executed]:
  - `test_agent_events_dashboard.py`: 13 passed
  - `test_claude_code_hook.py`: 13 passed
  - `test_claude_code_init.py`: 16 passed
  - `test_claude_code_pre_hook.py`: 8 passed
  - `test_codex_ingest.py`: 11 passed
  - `test_enforcement.py`: 15 passed
  - `test_event_schema.py`: 16 passed
  - `test_events_cli.py`: 7 passed
  - `test_hook_capture_cli.py`: 3 passed
  - `test_network_guard.py`: 33 passed
  - `test_opencode_plugin.py`: 6 passed
  - `test_path_resolution.py`: 25 passed, 2 skipped
  - `test_policy_engine.py`: 71 passed
  - `test_redaction.py`: 6 passed
  - `test_rules_cli.py`: 6 passed
  - `test_rules_engine.py`: 16 passed
  - `test_rules_path.py`: 3 passed
  - `test_sandbox_runtime.py`: 34 passed
  - `test_watch.py`: 6 passed
- The 2 skips are Windows symlink-privilege tests (`WinError 1314`) in `tests/test_path_resolution.py`. [executed]
- Environment: Python 3.14.7, pytest 9.2.0, Node v24.19.0 available; OpenCode plugin tests pass in Node simulation only. [executed]
- Claude Code hook fixtures explicitly note they were not captured from a real Claude Code session. [read: `tests/fixtures/claude_code/README.md`]

---

## 11. Install / packaging

- `pyproject.toml`: package name `limitless`, version `0.2.0`, script `limitless = "limitless.cli:main"`, setuptools package include = `["limitless*"]` only. Core deps are declared in `pyproject.toml:24-36`; dev extras at `:37-45`; `requirements.txt` additionally pins heavy ML packages (torch/transformers/accelerate) not in base deps. [read: `pyproject.toml`, `requirements.txt`]
- Wheel built from a temp copy: `limitless-0.2.0-py3-none-any.whl` contained only 8 entries: `limitless/__init__.py`, `limitless/cli.py`, `limitless/watch.py`, plus dist-info. [executed]
- Import probe from the isolated wheel site directory failed: `ModuleNotFoundError: No module named 'policy_engine'` at `limitless/cli.py:18`. [executed]
- Editable install works in the repo venv (`limitless.exe` runs, all tests import root modules). [executed]
- Therefore: editable/workspace install works, but a built wheel is not runnable standalone because root modules, hooks, ingest, plugins, static, and templates are not packaged. [read + executed]
- Docker CLI is present (`Docker version 29.9.2, build a82e528`); actual `limitless sandbox demo` Docker execution was not run in this inventory. [executed `docker --version`; demo UNVERIFIED]

---

## 12. Git / CI

- Branch/HEAD/status as in §2. `PROJECT_STATE.md` is the only new file from this inventory (it is gitignored? not ignored; untracked after creation, but no commit made). [executed]
- CI workflow `.github/workflows/ci.yml`: Ubuntu, Python 3.11, two jobs: (1) install editable + dev extras, run `pytest tests/ -v --tb=short`; (2) fresh clone install editable, run `limitless doctor` and `limitless policy check --action READ --target ".env" --json`. [read: `.github/workflows/ci.yml:1-52`]
- CI does not test wheel installation, Node/OpenCode plugin JS, FastAPI server, dashboard, or Windows. [read: `.github/workflows/ci.yml:1-52`]
- No git fetch/network operation was performed; origin statuses are from local refs only. [executed]

---

## 13. Docs status

Code is authoritative; docs contain the following stale statements:
1. `README.md:62-67` says `limitless dashboard start` "Opens http://127.0.0.1:9876"; code only opens a browser when `--open` is passed and defaults to `False`. [read: `README.md:65-67`, `limitless/cli.py:481-485`, `dashboard_server.py:1623-1692`]
2. `README.md:10,19,88,98` advertises `limitless sandbox demo` "real Docker execution"; CLI supports it, but this inventory did not execute the Docker demo. [UNVERIFIED]
3. `plugins/opencode/README.md:19` says `enforced` is "(always `false`)"; JS sets `enforced = blocked`. [read: `plugins/opencode/README.md:19`, `plugins/opencode/limitless-tracker.js:234,264`]
4. `PROJECT_CONTEXT.md:96-97` says "There is no CI, no automated test suite, and no packaged install path"; CI exists, 308 tests pass, editable install works (wheel install is still incomplete). [read: `PROJECT_CONTEXT.md:96-97`, `.github/workflows/ci.yml:1-52`; executed tests/wheel]
5. `PROJECT_CONTEXT.md:149` says `main.py` has "no health endpoint"; `main.py:344-352` defines `GET /health`. [read]
6. `PROJECT_CONTEXT.md:325` cites `245 collected (243 passed, 2 skipped)` and `PROJECT_CONTEXT.md:861` cites `214 passed, 2 skipped`; current suite is 308 passed, 2 skipped. [read; executed]
7. `PROJECT_CONTEXT.md:5,9` says branch `main` at `8fc8c61` with uncommitted Phase 1 work; actual branch is `dashboard-rebuild` at `8fc8c61`, `main` is at `955eb94`, 10 modified + 29 untracked. [read; executed `git branch -vv`, `git status`]
8. `PROJECT_CONTEXT.md:675` says there is no automated test command a new user can run; `pytest tests/` exists and passes 308 tests. [read; executed]
9. `HISTORY.md:147` cites `214 passed, 2 skipped`; later `HISTORY.md:680` records `308 passed, 2 skipped`, matching current execution. [read; executed]
10. `HISTORY.md:296` says hook is observe-only with `enforced` always `False`; this is still true of the PostToolUse hook specifically (`hooks/claude_code_hook.py:5-6,196`), while the PreToolUse hook sets `enforced=True` on denial (`hooks/claude_code_pre_hook.py:101`). [read]

Other docs notes:
- `docs/` currently contains only two screenshots (`rules-modal.jpeg`, `rules-tab.jpeg`); no architecture/API doc files there. [executed directory listing]
- OpenCode README correctly notes default audit behavior, require explicit enforce mode, Python process-start overhead, and fail-closed on gate failure. [read: `plugins/opencode/README.md:1-10,75-88,136-137`]

---

## 14. Limitations / unknowns

- **Real client integration unverified:** Claude Code hooks and OpenCode plugin were verified by unit tests and Node simulation only; no live Claude Code or OpenCode client was run. [UNVERIFIED]
- **Codex ingestion live run unverified:** tests pass, but no real `~/.codex/sessions` directory was ingested in this inventory. [UNVERIFIED]
- **Docker sandbox runtime/demo unverified:** Docker CLI exists, but container isolation, supervisor kill, and `sandbox demo` were not executed here. [UNVERIFIED]
- **Packaging broken for standalone wheel:** only `limitless*` is packaged; root modules and assets are missing. [read + executed]
- **Policy gap:** only READ/WRITE/RUN_COMMAND are recognized; NETWORK/HTTP_REQUEST always blocks in enforce mode as "unknown action", while literal dangerous strings like `rm -rf` inside benign text (e.g. `grep "rm -rf"`) also block, and `rm -r -f` and `cat .env` allow. [read + executed]
- **Rules scoping gaps:** `project_directory` prefix lacks path boundary checks; `task_keywords` bypassed without task context; target pattern substring matching. [read]
- **Dashboard gaps:** no auth on local dashboard/rules API or FastAPI `/check`; rules API lacks `_ensure_started`; UI normalizes `agent_events` streams to `sandbox` and does not display `enforced`; browser/WS UX not exercised end-to-end. [read; partially executed]
- **Audit vs enforce semantics:** `enforce check` always exits 0; automation that checks only exit code will miss `allowed=false`. [read]
- **CI coverage gaps:** Ubuntu/Python 3.11 only; no wheel install test, no Node plugin test, no Windows, no FastAPI/dashboard/browser integration test. [read]
- **Watcher shortcut:** cannot detect a same-size rewritten file. [read]
- **Temp/runtime residue:** all temporary homes/servers created for this inventory were cleaned up; connection attempts and process/listener checks confirmed no test server remained. Pre-existing `%TEMP%\limitless-*` directories from earlier dates (2026-12-14/16) were left untouched. [executed]
