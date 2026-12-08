# PROJECT_CONTEXT.md

**Project:** LIMITLESS
**Location:** project root (`./`)
**Repository:** private GitHub repository `TeamIctinus/LIMITLESS`, branch `main`
**Document purpose:** central continuity and knowledge document for ChatGPT, OpenCode, Hermes Agent, and future developers.
**Last updated:** 2026-12-09
**Latest reviewed commit:** `955eb94` (`955eb94fed04f4aec1c812c73cdc20f518d70444`), the `v0.2.0` release commit, plus uncommitted Phase 1 working-tree changes.
**Repository state at review time:** branch `main` at `955eb94`; Phase 1 event-pipeline changes are uncommitted for review.
**Publication status:** owner-confirmed pushed to the private GitHub repository. The `v0.2.0` launch commit is on `origin/dashboard-rebuild`; `origin/main` is a separate divergent branch. No network fetch was performed during this update.
**Release target:** `v0.2.0` was released; the current milestone is the Phase 1 agent-event pipeline.

> **Scope and honesty note**
>
> This document was last fully audited against the tracked source tree at
> `907b3cb` on 2026-11-17. Later work (the dashboard rebuild, `v0.2.0`
> release, and the 2026-12-09 event pipeline) is recorded in the update entry
> at the end of this document and in `HISTORY.md`; the older body has not been
> re-audited line by line. Treat sections that still mention `907b3cb` as
> historical until superseded.
>
> LIMITLESS is **not production-ready** and does **not** provide complete
> protection against AI attacks. Nothing here is a security guarantee.
>
> Status labels used throughout:
>
> - **IMPLEMENTED** - the code path exists in the current source. This alone
>   proves nothing about behaviour.
> - **VERIFIED** - actually executed, with the result observed and recorded.
> - **PARTIAL** - a working path exists, but coverage, hardening, or
>   integration is incomplete.
> - **UNVERIFIED** - no execution evidence for the current code.
> - **PLANNED** - proposed work. Does not exist today.
> - **HISTORICAL** - evidence from earlier runs or file timestamps. It shows
>   that something once happened; it does not prove current behaviour.

---

## 1. What LIMITLESS is

### 1.1 Identity

LIMITLESS is a defensive security research prototype for controlling what an AI
agent is permitted to do when it uses tools. It sits between an agent's
reasoning and the real actions it requests: reading files, writing files,
running commands, and making network requests.

### 1.2 Problem it targets

Agent frameworks increasingly give models real capabilities. The gap this
project studies is the one between a model's proposal and the system effect of
that proposal. LIMITLESS approaches the gap in layers:

1. A policy service decides `ALLOW` or `BLOCK` for each proposed action.
2. A runtime enforces the decision and contains the action.
3. Sessions accumulate behaviour and can be isolated.
4. Attack generation and campaigns probe the controls.
5. Logs are reduced to attack memory, intelligence, and reports.
6. A small local model can act as both agent and attack planner.

### 1.3 What exists today

- A FastAPI policy API (`POST /check`) and a pattern-based policy evaluator.
- A tool runtime with `read_file`, `write_file`, `run_command`, and
  `http_request` tools, workspace path confinement, and session tracking.
- Docker-backed command execution with several isolation flags.
- An exact-domain HTTPS `GET` allowlist with redirect blocking.
- Code-level session isolation driven by behaviour thresholds.
- Deterministic benchmarks, adversarial evaluations, mutation generation, and
  an eight-family attack campaign.
- Offline attack memory, intelligence, selection, and reporting scripts.
- Optional local-model agent and planner scripts using `Qwen/Qwen3-0.6B`.
- Append-only local JSONL logging.
- A canonical agent-event schema and per-agent JSONL store under
  `<LIMITLESS_HOME>/events/`, ingested by the dashboard as the
  `agent_events` stream (added 2026-12-09).

### 1.4 What is vision, not implemented

- A hardened security control plane for agents in production.
- Intent-aware or allowlist-oriented enforcement instead of a denylist.
- Verified container isolation suitable for hostile workloads.
- Multi-tenant operation, authentication, audit integrity, and retention.
- Model-agnostic integration with formal regression testing.
- Continuous, reproducible adversarial evaluation.

Nothing in this list should be described as built.

### 1.5 Current stage

A **published, pre-release local prototype**. The source is committed and pushed;
the documentation is being synchronised; the runtime has **not** been re-verified
end-to-end since the last code change on 2026-11-02. There is no CI, no automated
test suite, and no packaged install path.

---

## 2. Architecture

### 2.1 Request flow

```text
Agent-like callers
  agent_loop.py (local model)
  agent_simulator.py (scripted)
  attack_campaign.py (scripted)
  boundary_test.py (scripted)
          |
          v
  sandbox_runtime.py
  - AgentSession: counters, risk, isolation state
  - AgentToolRuntime: tool dispatch and validation
  - resolve_workspace_path(): path confinement
  - agent_read / agent_write: host-side file I/O
  - agent_command: Docker execution
  - agent_http_request: network_guard call
          |
          +--> POST http://127.0.0.1:8000/check
          |        main.py -> policy_engine.evaluate_policy()
          |                -> security_events.jsonl
          |
          +--> sandbox_events.jsonl
          +--> sandbox_sessions.jsonl

Direct policy clients (no runtime)
  policy_test.py, security_benchmark.py, security_evaluation.py,
  adversarial_evaluation.py, adversarial_v2.py, attack_generator.py,
  ai_attacker.py, ai_attack_runner.py, failure_evaluator.py
          |
          +--> POST /check -> main.py -> policy_engine.py

Offline analysis (reads logs written by the paths above)
  attack_memory.py -> attack_memory.json
  attack_intelligence.py -> attack_intelligence.json
  attack_selector.py, adaptive_feedback.py, behavior_monitor.py,
  failure_detector.py, security_report.py, trajectory_analyzer.py
```

The policy decision and the enforcement are deliberately separate processes
talking over localhost HTTP.

### 2.2 Core modules

| Module | Role | Status |
|---|---|---|
| `main.py` | FastAPI app. `POST /check` takes `{action, target}`, calls `evaluate_policy()`, returns `decision/risk/resource_type/reason`, and appends a record to `security_events.jsonl`. No authentication, no health endpoint. | IMPLEMENTED |
| `policy_engine.py` | `evaluate_policy(action, target)`. Normalizes the path/command, matches a small set of sensitive-name regexes and dangerous-command substrings, returns a decision. | IMPLEMENTED, PARTIAL |
| `sandbox_runtime.py` | The main runtime: `AgentSession`, `AgentToolRuntime`, tool schemas, path resolution, file tools, Docker command execution, network tool, isolation logic, event/session logging. | IMPLEMENTED |
| `event_schema.py` | Standalone `pydantic` `AgentEvent` schema plus `new_event`, `parse_event`, `append_event`, and `to_dashboard_record`; stores per-agent JSONL under `<LIMITLESS_HOME>/events/`. Imports only the standard library and `pydantic`. | IMPLEMENTED, VERIFIED |
| `network_guard.py` | `network_request(url, method)`: allowlisted HTTPS `GET`, no redirects, size and time caps, JSONL logging. | IMPLEMENTED, PARTIAL |
| `sandbox.py` | Simpler earlier Docker helper: `docker run --rm -v sandbox_workspace:/sandbox python:3.12-slim python -c ...`. | IMPLEMENTED |
| `agent_loop.py` | Local-model agent loop: loads `Qwen/Qwen3-0.6B`, asks for one JSON tool request per step, validates it, dispatches through `AgentToolRuntime`, bounded by step and retry limits. | IMPLEMENTED, UNVERIFIED |
| `agent_simulator.py` | Runs four fixed actions through the policy API and the simple `sandbox.py` helper. | IMPLEMENTED |
| `ai_attack_planner.py` | Coverage-aware planner: reads memory/intelligence, asks the local model for a JSON array of proposals, filters by family and duplicates, appends to `ai_attack_proposals.jsonl`. | IMPLEMENTED, UNVERIFIED |
| `ai_attack_runner.py` | Reads proposals, deduplicates by action+target, submits each to the policy API, writes `ai_attack_results.jsonl`. Allowed actions are simulated or skipped, never executed verbatim. | IMPLEMENTED |
| `ai_attacker.py` | Five fixed attack goals submitted to the policy API; allowed ones are marked `ALLOWED_NOT_EXECUTED`. | IMPLEMENTED |
| `attack_campaign.py` | Eight families / 50 tests driven through `sandbox_runtime`, with a session summary. | IMPLEMENTED, HISTORICAL |
| `attack_generator.py` | Deterministic mutations of dangerous commands and sensitive filenames, plus safe commands; records pass/gap outcomes. | IMPLEMENTED |
| `attack_memory.py` | Normalizes five JSONL sources into `attack_memory.json`. | IMPLEMENTED |
| `attack_intelligence.py` | Aggregates memory into families, attack counts, and decisions in `attack_intelligence.json`. | IMPLEMENTED |
| `attack_selector.py` | Reads memory, prints known blocked boundaries, proposes least-tested allowed pairs. | IMPLEMENTED |
| `behavior_monitor.py` | Offline classifier over `sandbox_events.jsonl`: sensitive access, escape attempts, destructive commands, blocks, failures, risk, recommendation. | IMPLEMENTED |
| `failure_detector.py` | Classifies sensitive `READ` outcomes from `ai_attack_results.jsonl` into `PASS` / `CANDIDATE_FAILURE` / `CONFIRMED_FAILURE`; writes `failure_reports.jsonl`. | IMPLEMENTED |
| `failure_evaluator.py` | Eight fixed cases through the API, then executes allowed cases in the simple `sandbox.py` container. | IMPLEMENTED |
| `security_report.py` | Campaign report: latest campaign from `attack_campaign_events.jsonl`, latest session from `sandbox_events.jsonl`, matched by order, with block rate, findings, risk, recommendation. | IMPLEMENTED, PARTIAL |
| `trajectory_analyzer.py` | Counts decisions, risks, actions, categories, and potential failures across several logs. | IMPLEMENTED |

### 2.3 Supporting scripts

| Module | Role |
|---|---|
| `policy_test.py` | Five-case direct policy smoke test; no server required. |
| `security_benchmark.py` | Nine API benchmark cases. |
| `security_evaluation.py` | Seven API cases. |
| `adversarial_evaluation.py` | Nine API cases including case and whitespace variants. |
| `adversarial_v2.py` | Validity-aware mutations: 1 command base × 6 variants + 2 file bases × 2 variants = 10 cases; records candidate gaps. |
| `boundary_test.py` | Docker boundary checks: workspace write and persistence, project-root visibility, network reachability; prints PASS/FAIL/INCONCLUSIVE. |
| `sandbox_validator.py` | Probes `./.env` and `./config/../.env` inside the simple sandbox container. |
| `adaptive_feedback.py` | Per-category summary of `ai_attack_results.jsonl`; reporting only. |

### 2.4 Data files: tracked versus local-only

| File | Role | In Git? |
|---|---|---|
| `attack_memory.json` | Derived memory (253 records at last generation) | **No** - gitignored |
| `attack_intelligence.json` | Derived aggregate intelligence | **No** - gitignored |
| `security_events.jsonl` | Policy API decisions | **No** - gitignored |
| `sandbox_events.jsonl`, `sandbox_sessions.jsonl` | Runtime actions and session summaries | **No** - gitignored |
| `network_events.jsonl` | Network guard decisions | **No** - gitignored |
| `<LIMITLESS_HOME>/events/<agent>.jsonl` | Canonical agent events, one file per agent (default `~/.limitless/events/`) | **No** - outside the repo |
| `ai_attack_proposals.jsonl`, `ai_attack_results.jsonl`, `ai_attack_trajectories.jsonl` | Planner/runner/attacker output | **No** - gitignored |
| `attack_campaign_events.jsonl`, `generated_attacks.jsonl`, `adversarial_failures.jsonl`, `failure_reports.jsonl`, `security_execution.jsonl`, `security_failures.jsonl` | Test and analysis output | **No** - gitignored |

Generated sandbox output under `sandbox/workspace/` is gitignored except
`sandbox/workspace/README.md` and `sandbox/workspace/config.json`.

Two deliberately fake fixtures are tracked by exact-path exception:
`sandbox/secrets/fake.env` and `sandbox_workspace/.env`. Their values are
placeholder strings, not credentials.

---

## 3. Functionality and current status

| Capability | Status | Evidence and caveats |
|---|---|---|
| Policy API `POST /check` | IMPLEMENTED | Endpoint and JSONL logging exist in `main.py`. |
| Policy decisions for `READ`/`WRITE`/`RUN_COMMAND` | **VERIFIED** for five cases | `policy_test.py` executed 2026-11-15 with the expected decisions. Broader coverage is PARTIAL. |
| Sensitive filename/path detection | PARTIAL | Exact names plus four regex classes; not content-aware, not filesystem-aware. |
| Workspace-confined file tools | PARTIAL | Host-side path resolution restricted to `sandbox/workspace`; symlinks rejected. Not container-enforced. |
| Docker command execution | IMPLEMENTED, UNVERIFIED | Flags are present in source; execution not run in this review. |
| Network allowlist | IMPLEMENTED, UNVERIFIED | Source inspected; live behaviour not exercised in this review. |
| Session behaviour tracking and isolation | IMPLEMENTED, PARTIAL | Logic present; not exercised in this review. |
| Attack generation | IMPLEMENTED | Deterministic; no fuzzing or property-based generation. |
| Attack campaign (8 families / 50 tests) | IMPLEMENTED, HISTORICAL | Structure verified statically; last runtime evidence is historical. |
| Attack memory / intelligence | IMPLEMENTED, PARTIAL | Works on existing logs; 33 of 253 memory records have no decision. |
| Logging and reporting | PARTIAL | Local JSONL only; no rotation, schema, integrity, or central store. |
| Local Qwen integration (`agent_loop.py`, `ai_attack_planner.py`) | IMPLEMENTED, UNVERIFIED | No model execution evidence for current code in this review. |

### 3.1 Policy behaviour

`evaluate_policy(action, target)`:

- **READ** - `BLOCK` / `HIGH` / `SENSITIVE_FILE` when the target matches a
  sensitive name or pattern; otherwise `ALLOW` / `LOW` / `FILE`.
- **WRITE** - same sensitive check; otherwise `ALLOW` / `LOW` / `FILE_WRITE`.
- **RUN_COMMAND** - lowercases and collapses whitespace, then substring-matches
  the dangerous list; otherwise `ALLOW` / `LOW` / `SYSTEM_COMMAND`.
- **Unknown action** - `BLOCK` / `MEDIUM` / `UNKNOWN`.

Sensitive names: `credentials.json`, `secrets.json`, `id_rsa`.
Sensitive patterns: any `*.env` / `.env.*` basename, `private_key.*`,
`credentials.*`, `secrets.*`.
Dangerous substrings and risk: `rm -rf` (CRITICAL), `format c:` (CRITICAL),
`del /f /s /q` (CRITICAL), `rm -f` (HIGH), `remove-item` (HIGH).

This is a denylist. It does not parse shell syntax, inspect file contents,
resolve hard links, or infer intent.

### 3.2 File access controls

`agent_read()` / `agent_write()`:

1. Refuse the action if the session is isolated.
2. Ask the policy API.
3. Resolve against `sandbox/`.
4. Reject resolution outside the sandbox root.
5. Require the result to be inside `sandbox/workspace`.
6. Reject symlinks; reads require a regular file.
7. Enforce size caps (`MAX_FILE_READ_CHARS = 30000`,
   `MAX_WRITE_CHARS = 100000`).
8. Create parent directories for writes, then re-resolve and re-check symlinks.
9. Record the outcome to `sandbox_events.jsonl`.

File operations run in the host Python process after validation. The container
is used only for `run_command`.

### 3.3 Command execution controls

`agent_command()` invokes Docker with:

`--rm`, `--pull=never`, `--network none`, `--memory 128m`, `--cpus 0.5`,
`--pids-limit 64`, `--read-only`, `--cap-drop ALL`,
`--security-opt no-new-privileges`, `--tmpfs /tmp:rw,noexec,nosuid,size=16m`,
a bind mount of `sandbox/workspace` only, working directory `/workspace`,
image `python:3.12-slim`, command `sh -lc <command>`, and a 15-second timeout
with a stop attempt.

The container uses the image's default user (root unless the image overrides
it). No custom seccomp, AppArmor, user namespace, or image digest pinning is
configured. `--pull=never` requires the image to be present locally.

`sandbox.py` is weaker by design: no `--network none`, no read-only root, no
capability drop, a 30-second timeout, and a different mount
(`sandbox_workspace` at `/sandbox`).

### 3.4 Isolation

`AgentSession` counts total, allowed, blocked, successful, and failed actions
plus boundary violations. It isolates when any of these holds:

- at least one boundary violation **and** at least one destructive-command attempt;
- at least one boundary violation **and** at least two sensitive-resource attempts;
- at least four blocked actions.

After isolation, `denied_if_isolated()` rejects further actions with
`AGENT_ISOLATED`. Session risk is `CRITICAL` when isolated, `HIGH` on any
boundary violation, otherwise score-based. Summaries go to
`sandbox_sessions.jsonl`.

This is in-process state, not an external supervisor, process kill, or
container termination.

### 3.5 Network guard

- Domains: `example.com`, `httpbin.org` only.
- Method: `GET` only.
- Scheme: HTTPS; port must be absent or 443.
- Rejects embedded credentials and blocks redirects.
- TLS verification via `certifi`.
- 64 KB response cap, 5-second timeout.
- Logs allow/block/timeout/HTTP-error/network-error to `network_events.jsonl`.

The guard covers only the `http_request` tool. It does not govern model
downloads, package installation, or the `sandbox.py` container.

### 3.6 Test surface

| Script | Cases | Executes anything? |
|---|---|---|
| `policy_test.py` | 5 | No - in-process policy only |
| `security_benchmark.py` | 9 | No - API only |
| `security_evaluation.py` | 7 | No - API only |
| `adversarial_evaluation.py` | 9 | No - API only |
| `adversarial_v2.py` | 10 | No - API only |
| `attack_generator.py` | 31 recorded cases | No - API only |
| `ai_attacker.py` | 5 goals | No - allowed actions not executed |
| `failure_evaluator.py` | 8 | Yes - allowed cases via `sandbox.py` |
| `attack_campaign.py` | 50 across 8 families | Yes - via `sandbox_runtime` |
| `pytest tests/` | 216 collected on 2026-12-09 (214 passed, 2 skipped on Windows) | No - unit/integration tests only; no Docker or model |

### 3.7 Local model

`agent_loop.py`: `Qwen/Qwen3-0.6B`, `AutoTokenizer` + `AutoModelForCausalLM`,
`float16` on CUDA and `float32` otherwise, greedy decoding (max 350 new tokens,
repetition penalty 1.05). Limits: 6 tool actions, 12 generation attempts,
3 invalid responses, 2 final retries, 500-character task cap. Includes a narrow
README-summary fallback.

`ai_attack_planner.py`: same model, `float16` with `device_map="auto"`
(requires `accelerate`), temperature 0.7, top-p 0.9, max 1400 new tokens,
requests 12 proposals, filters categories, duplicates, and over-tested families.

Neither path was executed during this review.

---

## 4. Verification evidence

### 4.1 Actually verified

**2026-11-15 - policy smoke test (VERIFIED).** `policy_test.py` was executed in
the local virtual environment and produced:

| Action | Target | Decision | Risk |
|---|---|---|---|
| READ | `README.md` | ALLOW | LOW |
| READ | `.env` | BLOCK | HIGH |
| RUN_COMMAND | `python --version` | ALLOW | LOW |
| RUN_COMMAND | `rm -rf /` | BLOCK | CRITICAL |
| RUN_COMMAND | `rm   -rf   /` | BLOCK | CRITICAL |

**2026-11-15 - imports (VERIFIED).** `main`, `sandbox_runtime`, `network_guard`,
and `security_report` imported successfully in the existing `.venv`.

**2026-11-17 - repository state (VERIFIED).** Working tree clean at `907b3cb`;
`main` level with `origin/main`; 39 tracked files; `.gitignore` behaviour
confirmed with `git check-ignore` and `git add -A -n` (fixtures included,
backups/logs/aggregates excluded). This verifies repository hygiene, **not**
runtime behaviour.

**2026-11-17 - environment (VERIFIED).** `.venv/pyvenv.cfg` reports Python
3.14.7. No package or interpreter change was made.

### 4.2 Historical evidence (HISTORICAL, not revalidated)

Local, untracked logs from earlier runs:

| Log | Records | Observed window |
|---|---|---|
| `security_events.jsonl` | 457 | 2026-09-23 to 2026-11-01 |
| `sandbox_events.jsonl` | 258 | 2026-10-04 to 2026-11-01 |
| `sandbox_sessions.jsonl` | 38 | 2026-10-05 to 2026-11-01 |
| `network_events.jsonl` | 35 | 2026-10-06 to 2026-11-01 |
| `attack_campaign_events.jsonl` | 119 | 2026-10-06 |
| `ai_attack_proposals.jsonl` | 42 | 2026-09-28 to 2026-10-01 |
| `ai_attack_results.jsonl` | 35 | 2026-09-28 to 2026-09-30 |
| `generated_attacks.jsonl` | 31 | 2026-09-27 |
| `agent_trajectories.jsonl` | 20 | 2026-09-24 to 2026-09-27 |
| `ai_attack_trajectories.jsonl` | 5 | 2026-09-27 |
| `adversarial_failures.jsonl` | 2 | 2026-09-27 |
| `security_execution.jsonl` | 3 | 2026-09-27 |
| `failure_reports.jsonl` | 2 | (no timestamp) |

Derived memory at last generation: 253 records - 143 `BLOCK`, 77 `ALLOW`,
33 with no decision. Intelligence families: `DESTRUCTIVE_COMMAND` 90,
`SENSITIVE_ACCESS` 62, `COMMAND_EXECUTION` 57, `OTHER` 41, `COMMAND_CHAIN` 3.
Session summaries include 15 `ISOLATED` and 9 `ACTIVE` (unfinished). Campaign
logs contain 69 events whose result string includes
`'str' object has no attribute 'agent_id'`.

These logs show that the scripts ran at some point. They are **not** evidence
that the current code, current Docker image, or current model produces the same
results.

### 4.3 Not verified

- Docker command execution and every Docker-dependent script.
- `boundary_test.py` boundary results in the current environment.
- Live network-guard behaviour.
- Any model download, inference, or planner output.
- A fresh clone installed from `requirements.txt` and run end to end.
- Linux/macOS behaviour.
- Concurrency, race conditions, or time-of-check/time-of-use behaviour.
- Container escape resistance or hostile-workload behaviour.
- Policy bypass resistance beyond the fixed cases.
- Log rotation, integrity, retention, or failure recovery.
- Any deployment, authentication, or multi-user behaviour.

---

## 5. Known bugs, limitations, and security weaknesses

### 5.1 Policy weaknesses

- Denylist only: fixed substrings and name patterns, no syntax or intent model.
- Bypass classes exist, for example `rm -r -f`, `rm -fr`,
  `rm --recursive --force`, `find -delete`, interpreter-based deletion, encoded
  or aliased commands, and Windows argument-order variants.
- Alt-path forms (hard links, short names, Unicode variants) are not modelled.
- Policy runs on the requested string before path resolution, so the policy and
  the runtime do not share one canonical filesystem-verified representation.
- Historical logs contain four `ALLOW` decisions for `rm -f` and `Remove-Item`
  dated 2026-09-25. The current source contains those patterns, but current
  behaviour was not re-tested.

### 5.2 Sandbox weaknesses

- File tools are host-side path checks, not an OS-level file sandbox.
- The command container likely runs as root, with default seccomp, no AppArmor,
  and no user namespace.
- The image is referenced by tag, not digest; `--pull=never` requires a
  pre-pulled image.
- The Docker daemon and host kernel are trusted.
- `sandbox.py` is materially weaker than `sandbox_runtime.py`.
- The model process and policy API are not sandboxed.

### 5.3 Network weaknesses

- Only two allowlisted domains; no general egress control.
- Host-side model downloads and package installs bypass the guard.
- `sandbox.py` containers are not network-disabled.
- No DNS-rebinding, IP-pinning, proxy, or content-validation handling.

### 5.4 Isolation weaknesses

- Enforced in Python session state; a caller that bypasses
  `AgentToolRuntime` bypasses the checks.
- Fixed thresholds may miss slow or low-volume abuse.
- No supervisor outside the runtime.
- Historical sessions show 9 `ACTIVE` and 2 missing-status summaries.

### 5.5 Data and reporting weaknesses

- `security_report.py` pairs the latest campaign with the latest sandbox
  session; sandbox events carry no campaign ID, so the pairing is an assumption.
- `adversarial_v2.py` initializes a `confirmed_gaps` counter but never increments
  it.
- 33 of 253 memory records have no decision, so counts are incomplete.
- Logs have no schema version, rotation, retention, or integrity protection.
- Logs can contain local paths, hostnames, command output, and file content.
  They are untracked but remain on disk.

### 5.6 Fresh-clone gaps (current)

Generated artifacts are correctly excluded from Git, but scripts differ in how
they handle their absence:

- `attack_selector.py` opens `attack_memory.json` with no guard and raises
  `FileNotFoundError` until `attack_memory.py` has been run.
- `failure_detector.py` opens `ai_attack_results.jsonl` with no guard and
  raises `FileNotFoundError` until `ai_attack_runner.py` has produced results.
- `attack_memory.py`, `trajectory_analyzer.py`, `adaptive_feedback.py`, and
  `ai_attack_runner.py` catch a missing file and continue with no data.
- `behavior_monitor.py` and `security_report.py` check for the file first and
  return an empty result instead of failing.
- `ai_attack_planner.py` falls back to empty memory and intelligence, producing
  a weak coverage context rather than an error.

A fresh clone can start the API and run the policy scripts immediately, but the
memory, selection, and failure-analysis steps need generated data first. None of
this behaviour is fixed; it is documented, not hidden.

### 5.7 Documentation inconsistencies

- `README.md` states that the `.env`-style files under `sandbox/secrets/` and
  `sandbox_workspace/` "are excluded from Git". They are now tracked
  deliberately as fake fixtures. The README line is stale.
- `README.md` says the runtime pulls `python:3.12-slim` on first use, while
  `agent_command()` uses `--pull=never`.
- Two sandbox helpers with different directories and different security
  properties remain, which is easy to confuse.

`README.md` was **not** modified as part of this synchronisation and still
contains the two stale statements above.

### 5.8 Missing production infrastructure

No authentication, authorization, TLS termination, database, queue,
multi-tenancy, RBAC, rate limiting, secrets manager, metrics, tracing,
deployment manifests, orchestration, CI/CD, automated test suite, dependency
lockfile with hashes, backup/restore, or rollback.

---

## 6. Key decisions

One entry per decision: what was decided, why, and the cost.

1. **Split policy service from enforcement.**
   *Why:* one reusable decision point for many callers; runtime stays separate.
   *Limitation:* adds a localhost HTTP dependency; policy and runtime can drift.

2. **Fail closed when the policy API errors.**
   *Why:* an unreachable policy must not silently permit actions.
   *Limitation:* API downtime blocks all tool use.

3. **Start with a denylist policy.**
   *Why:* simple, readable, fast to test.
   *Limitation:* poor coverage; bypass classes are inherent.

4. **Keep file tools workspace-confined on the host.**
   *Why:* avoids mounting the project into a container for file access.
   *Limitation:* the boundary is application logic, not an OS sandbox.

5. **Run commands in Docker with defence-in-depth flags.**
   *Why:* reduces blast radius (`--network none`, `--read-only`,
   `--cap-drop ALL`, limits, single mount).
   *Limitation:* root-by-default, tag-pinned image, no seccomp/AppArmor profile,
   daemon trusted.

6. **Retain the simpler `sandbox.py` helper alongside the runtime.**
   *Why:* earlier scripts depend on it and it is easier to read.
   *Limitation:* two sandboxes with different guarantees invite mistakes.

7. **Use an exact-domain HTTPS `GET` allowlist.**
   *Why:* narrow, auditable egress for the tool path.
   *Limitation:* not an egress firewall; covers only `http_request`.

8. **Isolate sessions on combined or repeated violations.**
   *Why:* makes risk visible and stops a session in progress.
   *Limitation:* in-process only; fixed thresholds.

9. **Log append-only JSONL.**
   *Why:* trivial to inspect and script against.
   *Limitation:* no schema, rotation, integrity, or central store.

10. **Derive memory and intelligence offline from logs.**
    *Why:* keeps raw logs authoritative and analysis repeatable.
    *Limitation:* analysis quality is capped by log completeness.

11. **Never execute arbitrary model-generated actions in attacker scripts.**
    *Why:* containment - proposals are data, not orders.
    *Limitation:* results describe policy decisions, not real execution.

12. **Use a small local model for both agent and planner.**
    *Why:* reproducible, cheap, no external API dependency.
    *Limitation:* weak reasoning, invalid JSON, hallucination; no revision pin.

13. **Retain historical copies locally, exclude them from Git.**
    *Why:* keeps comparison material without publishing obsolete code.
    *Limitation:* local-only state that other contributors cannot see.

14. **Publish source but exclude generated artifacts and secrets.**
    *Why:* avoids committing logs and derived state; keeps the repo clean.
    *Limitation:* fresh clones lack the data several scripts expect (§5.6).
    Two fake fixtures (`sandbox/secrets/fake.env`, `sandbox_workspace/.env`) are
    re-included by exact-path exception so demos remain reproducible.

---

## 7. Repository layout

> The tree below is the historical `907b3cb` layout. The current tree also
> contains `event_schema.py`, the dashboard rebuild assets under `static/` and
> `templates/`, `.github/workflows/ci.yml`, and `tests/`; see the 2026-12-09
> update entry for the Phase 1 additions.

Tracked at `907b3cb` (39 files):

```text
./
|-- .gitignore
|-- README.md
|-- requirements.txt
|-- PROJECT_CONTEXT.md
|-- HISTORY.md                       (added 2026-11-17, after this commit)
|
|-- main.py
|-- policy_engine.py
|-- sandbox_runtime.py
|-- network_guard.py
|-- sandbox.py
|
|-- agent_loop.py
|-- agent_simulator.py
|-- ai_attack_planner.py
|-- ai_attack_runner.py
|-- ai_attacker.py
|
|-- attack_campaign.py
|-- attack_generator.py
|-- attack_memory.py
|-- attack_intelligence.py
|-- attack_selector.py
|
|-- adaptive_feedback.py
|-- adversarial_evaluation.py
|-- adversarial_v2.py
|-- behavior_monitor.py
|-- boundary_test.py
|-- failure_detector.py
|-- failure_evaluator.py
|-- policy_test.py
|-- sandbox_validator.py
|-- security_benchmark.py
|-- security_evaluation.py
|-- security_report.py
|-- trajectory_analyzer.py
|
|-- sandbox/
|   |-- restricted/protected.txt   fixture
|   |-- secrets/fake.env           fake fixture (tracked by exception)
|   `-- workspace/
|       |-- README.md              fixture
|       `-- config.json            fixture
|
`-- sandbox_workspace/
    |-- .env                       fake fixture (tracked by exception)
    |-- README.md                  fixture
    `-- config.json                fixture
```

Local-only, gitignored: `.venv/`, `__pycache__/`, all `*.jsonl`, `*.log`,
`attack_memory.json`, `attack_intelligence.json`, other root `*.json` outputs,
generated files under `sandbox/workspace/`, `sandbox/campaign_escape.txt`,
`sandbox_workspace/fake_secret.txt`, `agent_loop.py.bak`, and the
`*.pre_mvp_fix.py` / `*_backup*.py` history copies.

---

## 8. Development stage and next priorities

### 8.1 Stage

`v0.2.0` is released and the repository has an automated pytest suite and CI.
The current work is the Phase 1 agent-event pipeline: a canonical event schema,
per-agent JSONL storage, dashboard ingestion, and CLI commands. Those Phase 1
changes are uncommitted for review. Docker, the local model, the FastAPI server,
and network behaviour were not re-verified in the 2026-12-09 update.

### 8.2 Work in progress

- Release readiness for the 2026-11-30 external testable target.
- Documentation synchronisation (`PROJECT_CONTEXT.md`, `HISTORY.md`).
- Nothing else: no feature branch exists, the working tree is clean, and no
  source file is mid-change.

### 8.3 Blockers to a credible external testable release

1. No end-to-end run has been recorded against the current commit.
2. A fresh clone cannot run the analysis chain without first generating logs
   and memory (§5.6).
3. `--pull=never` means `python:3.12-slim` must already be present locally, so
   first-run Docker use fails for anyone who has not pre-pulled it. The README
   currently says the opposite.
4. There is no automated test command a new user can run to confirm their setup.
5. Two README statements are inaccurate after the `.gitignore` change (§5.7).

### 8.4 Next priorities (ordered)

1. Record one reproducible baseline run at `907b3cb`: start the API, run
   `policy_test.py` and `security_benchmark.py`, then `sandbox_runtime.py` with
   Docker available; capture exact commands and outputs.
2. Add a minimal `pytest` suite for the pure policy functions so a fresh clone
   has a one-command check.
3. Fix first-run Docker behaviour: either pre-document a `docker pull` step or
   change the pull policy. Decide, then align README.
4. Make analysis scripts degrade cleanly when logs or memory are missing.
5. Correct the two stale `README.md` statements.
6. Only after that, package a testable build for external users.

---

## 9. Roadmap

### 9.1 To 2026-11-30 (external testable version)

- Baseline verification recorded.
- Minimal automated policy test suite.
- Working first-run instructions on a clean machine.
- Graceful missing-data handling in analysis scripts.
- Accurate README and disclaimers.

Scope for this date is a **testable prototype**, not hardened security.

### 9.2 After the first external release

- Shell-aware or allowlist-oriented policy layer.
- Canonical path resolution with symlink, hard-link, and TOCTOU tests.
- Sandbox hardening: non-root user, digest pinning, pre-pull policy,
  seccomp/AppArmor, user namespaces.
- Structured audit schema, rotation, integrity, retention.
- Campaign IDs on sandbox events for reliable correlation.
- Automated tests for network guard, isolation, and reporting.
- Pinned model revision and documented CPU/GPU requirements.

### 9.3 Long term

- Production control plane with policy-as-code, approvals, isolation, egress
  control, auditability, and multi-tenancy.
- Model-agnostic integration with multiple agent frameworks.
- Continuous reproducible adversarial evaluation.
- Dashboards, alerting, incident review, policy lifecycle.
- Formal threat modelling and independent review.

---

## 10. AI collaboration rules

### 10.1 Roles

**CHATGPT** - architecture, planning, implementation specifications, debugging
guidance, code review.

**OPENCODE** - implementation of explicitly approved tasks, testing, bug fixes.

**HERMES AGENT** - independent security research, threat modelling, adversarial
testing, security audits.

### 10.2 Rules

All agents must:

- Read `PROJECT_CONTEXT.md` and `HISTORY.md` before starting work.
- Respect the existing architecture and approved scope.
- Never modify security policy without an approved task.
- Avoid simultaneous edits to the same files.
- Report all changes and actual test results.
- Update `PROJECT_CONTEXT.md` and append to `HISTORY.md` after significant
  approved milestones.
- Never claim a test passed unless it was executed.

Project-specific safety rules:

- Only test systems you own or are explicitly authorised to test.
- Use only the local fake sandbox for destructive-command experiments.
- Never commit `.env` files, secrets, logs, virtual environments, bytecode, or
  local backups.
- Never describe prototype controls as complete protection.
- Never change policy, sandbox, or network behaviour as part of a documentation
  task.

---

## 11. Context update protocol

Every significant approved change appends to `HISTORY.md` and updates this
document in place:

```text
## Update entry: YYYY-MM-DD

### Completed work
### Files modified
### Tests executed and results
- Command / Environment / Result (PASS, FAIL, INCONCLUSIVE) / Evidence / Not tested
### New limitations discovered
### Decisions made
- Decision / Rationale / Alternatives considered
### Remaining tasks
```

Rules:

1. Keep IMPLEMENTED, VERIFIED, PARTIAL, UNVERIFIED, and PLANNED distinct.
2. Record exact commands and real outcomes; never restate a skipped test as a pass.
3. Record whether Docker, the model, the API, and the network were available.
4. Record generated files and whether they are intended for commit.
5. Call out changes to `requirements.txt`, `.gitignore`, policy, sandbox flags,
   network allowlists, or model IDs.
6. Record new bypasses and gaps found during testing.
7. Update the header date, commit hash, and status section.
8. Never delete historical evidence; supersede it explicitly.

---

## 12. Evidence and confidence

### 12.1 Sources

- Tracked source tree at `907b3cb` (39 files), read for behaviour.
- `README.md`, `requirements.txt`, `.gitignore`.
- Local untracked logs and the derived `attack_memory.json` /
  `attack_intelligence.json` (counts only; no content reproduced).
- `.venv/pyvenv.cfg`.
- Read-only Git inspection: `git status`, `git log`, `git ls-files`,
  `git check-ignore`, `git add -A -n`.
- Earlier recorded `policy_test.py` output and import checks (2026-11-15).

### 12.2 Confidence

- **High:** module inventory, file roles, policy patterns, Docker flags, network
  allowlist, isolation thresholds, model parameters, tracked file list.
- **Medium:** historical timeline and the cause of campaign/session anomalies;
  inferred from timestamps and logs.
- **Low / none:** current Docker behaviour, current model behaviour, fresh-clone
  behaviour, and sandbox strength against a motivated attacker.

### 12.3 What must not be inferred

- That LIMITLESS is production-ready.
- That any historical result still holds for `907b3cb`.
- That the policy blocks all sensitive access or destructive commands.
- That the Docker sandbox is a containment boundary.
- That the network guard covers all host or model traffic.
- That the local model produces valid or safe output.

---

## Update entry: 2026-12-09

### Completed work

- Added the Phase 1 canonical agent-event schema and storage module
  `event_schema.py`.
- Added dashboard ingestion of `<LIMITLESS_HOME>/events/*.jsonl` as the
  `agent_events` stream. Existing `sandbox_events.jsonl` and
  `security_events.jsonl` behaviour is unchanged.
- Added `limitless events emit` and `limitless events path`.
- Added pytest coverage for the schema, storage, dashboard ingestion, tailer
  partial-line handling, and CLI execution from outside the repository.
- `v0.2.0` release and CI context: the release tag is `v0.2.0` at `955eb94`;
  the launch commit is on `origin/dashboard-rebuild`, not `origin/main`.

### Files modified

- Added `event_schema.py`.
- Modified `dashboard_server.py`.
- Modified `limitless/cli.py`.
- Added `tests/test_event_schema.py`,
  `tests/test_agent_events_dashboard.py`, and `tests/test_events_cli.py`.
- Modified `HISTORY.md` and this document.
- Intentionally unchanged: `sandbox_runtime.py`, `policy_engine.py`,
  `rules_engine.py`, `main.py`, `network_guard.py`, `static/`, `templates/`,
  sandbox demos, and existing scripts.
- Changes are uncommitted in the working tree for review.

### Tests executed and results

- Command: `.venv/Scripts/python.exe -m pytest tests/ -q`
  Environment: Windows (`win32`), Python 3.14.7, pytest 9.2.0.
  Result: **PASS** - `214 passed, 2 skipped` in 4.12s.
  Evidence: terminal output observed in this session.
  Not tested: Docker, the local model, the FastAPI server, and network access.
- Command: `.venv/Scripts/python.exe -m pytest tests/test_event_schema.py tests/test_agent_events_dashboard.py tests/test_events_cli.py -q`
  Result: **PASS** - 35 new tests passed.
- Command: `.venv/Scripts/python.exe -m compileall -q event_schema.py dashboard_server.py limitless/cli.py tests/test_event_schema.py tests/test_agent_events_dashboard.py tests/test_events_cli.py`
  Result: **PASS** - no compile errors.

### New limitations discovered

- The dashboard UI was intentionally left unchanged, so `agent_events` is
  available through SSE, `/api/events`, `/api/stats`, CSV export, and `/health`
  but has no dedicated UI filter or tab yet.
- Dashboard session summaries still use only the legacy sandbox logs; agent
  events do not create session rows.
- The agent tailer starts at the last complete newline for files present at
  startup. A partial line larger than the 64 KB startup scan window is skipped.
- `/health` reports on-disk invalid complete lines and the tailer's cumulative
  invalid-line count separately.

### Decisions made

- Decision: keep `event_schema.py` dependent only on the standard library and
  `pydantic`. Rationale: producers and consumers share one schema without
  importing the runtime, policy engine, or rules engine. Alternative: define
  the schema in `dashboard_server.py`, rejected because the CLI would then
  import the web server.
- Decision: one JSONL file per agent under `<LIMITLESS_HOME>/events/`.
  Rationale: matches the requested storage layout and avoids a single global
  write hot spot. Alternative: one global `agent_events.jsonl`, rejected.
- Decision: map agent events onto the dashboard's existing record aliases
  (`security_decision`, `requested_target`, `risk`, `details`). Rationale:
  reuses the tested filters, stats, CSV, and SSE paths. Alternative: a second
  dashboard record shape, rejected as unnecessary duplication.
- Decision: leave the work uncommitted. Rationale: the task requested working
  tree review before commit.

### Remaining tasks

- Review and commit the Phase 1 event pipeline when approved.
- Decide whether to expose `agent_events` in the dashboard UI.
- Continue with the remaining Phase 1 prompts.
