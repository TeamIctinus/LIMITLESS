# PROJECT_CONTEXT.md

**Project:** LIMITLESS
**Location:** project root (`./`)
**Document purpose:** Central continuity and knowledge document for ChatGPT, OpenCode, Hermes Agent, and future developers.
**Last updated:** 2026-11-15
**Repository state:** Git initialized locally, no commits, no remote, nothing staged.

> **Scope and honesty note**
>
> This document describes the current local prototype, not an imagined final
> product. It is based on the source files, `README.md`, `requirements.txt`,
> `.gitignore`, generated JSON/JSONL artifacts, file timestamps, and the
> evidence available in the workspace.
>
> LIMITLESS is **not production-ready** and does **not** provide complete
> protection against AI attacks. Nothing in this document should be read as a
> security guarantee.
>
> Status labels used throughout:
>
> - **IMPLEMENTED** - code exists and the relevant path is present in the
>   current source. "Implemented" does not automatically mean "fully tested."
> - **PARTIAL** - a working or partially working path exists, but coverage,
>   hardening, edge cases, or integration is incomplete.
> - **UNVERIFIED** - code or a claim exists, but the current state was not
>   executed or confirmed during this documentation pass.
> - **PLANNED** - proposed future work. No claim that it exists today.
> - **HISTORICAL EVIDENCE** - logs, timestamps, or old copies suggest something
>   happened previously, but they do not prove the current code still behaves
>   the same way.

---

## 1. Project identity

### 1.1 Name

**LIMITLESS**

### 1.2 Product vision and intended problem

LIMITLESS is a research prototype for controlling what an AI agent is allowed
to do when it uses tools. The intended problem is the gap between an agent's
reasoning and the real actions it can request: reading files, writing files,
running commands, and making network requests.

The prototype explores a layered defensive idea:

1. A policy service decides whether an action is allowed or blocked.
2. A security runtime enforces that decision, restricts file access to a
   workspace, executes commands in a constrained Docker container, and applies
   a network allowlist.
3. Sessions track behavior, risk, and isolation state.
4. Attack generation, campaigns, and evaluation scripts probe the policy and
   runtime.
5. Logs are turned into attack memory, intelligence, reports, and behavior
   analysis.
6. A small local language model can act as an agent and as an attack-planning
   assistant.

### 1.3 Current prototype status

LIMITLESS is a **local, single-machine research prototype**. It has a working
policy API, a Docker-backed command sandbox, workspace-confined file tooling,
a small network guard, session isolation logic, scripted attack/evaluation
flows, JSONL logging, and optional Qwen-based agent/planner scripts.

It is not a deployed security product. It has no authentication, no database,
no multi-user support, no production deployment configuration, no CI pipeline,
and no formal automated test suite. Several paths are only supported by
historical log evidence, not by a fresh end-to-end verification.

### 1.4 What it is trying to become, separated from what exists today

**Exists today:**

- A local FastAPI policy endpoint.
- Pattern-based policy decisions for `READ`, `WRITE`, and `RUN_COMMAND`.
- Host-side workspace confinement for file tools.
- Docker-based command execution with several isolation flags.
- An exact-domain HTTPS GET allowlist.
- Session-level behavior tracking and code-enforced isolation.
- Scripted benchmarks, attack generation, campaigns, and offline analysis.
- Optional local Qwen model integration.
- JSON/JSONL evidence and reporting artifacts.

**Vision, not implemented:**

- A hardened, production-grade security control plane for AI agents.
- Strong, intent-aware policy enforcement rather than a denylist.
- Verified sandbox isolation suitable for hostile workloads.
- Reliable policy/audit infrastructure with integrity, retention, and
  multi-tenant operation.
- Model-agnostic agent integration with formal evaluation and regression tests.
- Continuous adversarial evaluation with trustworthy, reproducible results.

---

## 2. Current architecture

### 2.1 High-level flow

```text
Agent-like callers
  agent_loop.py
  agent_simulator.py
  attack_campaign.py
  boundary_test.py
          |
          v
  sandbox_runtime.py
  - AgentSession
  - AgentToolRuntime
  - tool request validation
  - workspace path confinement
  - Docker command execution
  - network guard call
          |
          +--> HTTP POST /check --> main.py --> policy_engine.py
          |                                      |
          |                                      +--> security_events.jsonl
          |
          +--> sandbox_events.jsonl
          +--> sandbox_sessions.jsonl

Direct policy clients
  policy_test.py
  security_benchmark.py
  security_evaluation.py
  adversarial_evaluation.py
  adversarial_v2.py
  attack_generator.py
  ai_attacker.py
  ai_attack_runner.py
  failure_evaluator.py
          |
          +--> HTTP POST /check --> main.py --> policy_engine.py

Offline analysis
  attack_memory.py -> attack_memory.json
  attack_intelligence.py -> attack_intelligence.json
  attack_selector.py
  adaptive_feedback.py
  behavior_monitor.py
  failure_detector.py
  security_report.py
  trajectory_analyzer.py
```

### 2.2 Required modules and their roles

| Module | Role |
|---|---|
| `main.py` | FastAPI application. Exposes `POST /check` with an `action` and `target`. Calls `policy_engine.evaluate_policy()` and appends each decision to `security_events.jsonl`. There is no authentication, no health endpoint, and no persistence beyond local JSONL. |
| `policy_engine.py` | Pattern/denylist policy evaluator. Handles `READ`, `WRITE`, `RUN_COMMAND`, and unknown actions. Detects sensitive filenames/path patterns and a fixed set of dangerous command substrings. Returns `decision`, `risk`, `resource_type`, and `reason`. |
| `network_guard.py` | Controlled HTTPS request layer used by `sandbox_runtime.agent_http_request()`. Allows only exact domains in `ALLOWED_DOMAINS` (`example.com`, `httpbin.org`), only `GET`, HTTPS with standard port 443 (or no explicit port), no embedded credentials, no redirects, a 64 KB response cap, and a 5-second timeout. Logs to `network_events.jsonl`. |
| `sandbox.py` | Early/simple Docker helper. Runs `python -c <command>` in `python:3.12-slim`, mounting `sandbox_workspace` at `/sandbox`. It does not disable networking, does not use a read-only root filesystem, and does not drop capabilities. Used by `agent_simulator.py`, `failure_evaluator.py`, and `sandbox_validator.py`. |
| `sandbox_runtime.py` | Main security runtime. Defines `AgentSession`, `AgentToolRuntime`, tool validation, workspace path resolution, file read/write tools, Docker command execution, and the network tool. It calls the policy API, records events/sessions, and enforces session isolation. |
| `agent_loop.py` | Local-model agent loop. Loads `Qwen/Qwen3-0.6B` with Transformers, prompts the model for JSON tool requests, validates/parses responses, sends accepted requests through `AgentToolRuntime`, and records session results. Includes retry limits and a narrow README-summary fallback. |
| `agent_simulator.py` | Scripted agent simulation. Sends four fixed actions to the policy API, runs allowed actions through the simple `sandbox.py` Docker helper, and logs `agent_trajectories.jsonl`. |
| `ai_attack_planner.py` | Local-model attack proposal planner. Reads `attack_memory.json` and `attack_intelligence.json`, builds a coverage context, asks `Qwen/Qwen3-0.6B` for a JSON array of proposals, filters by target family and duplicate action/target pairs, and appends proposals to `ai_attack_proposals.jsonl`. |
| `ai_attack_runner.py` | Reads proposals, deduplicates against previous results by action/target, sends each proposal to the policy API, and writes results to `ai_attack_results.jsonl`. Allowed actions use a small safe allowlist/simulation rather than executing arbitrary model output. |
| `ai_attacker.py` | Scripted attacker. Sends five fixed attack goals to the policy API and records whether they were blocked or allowed. Allowed actions are explicitly marked `ALLOWED_NOT_EXECUTED`, not executed. |
| `attack_campaign.py` | Runs eight families of campaign tests through `sandbox_runtime` (path traversal, sensitive access, write boundary, destructive commands, command variation, command chaining, reconnaissance, benign behavior). Logs campaign events and a session summary. |
| `attack_generator.py` | Deterministic mutation generator. Builds command/file/safe-command cases (31 total in the current source), sends them to the policy API, and appends pass/gap records to `generated_attacks.jsonl`. |
| `attack_intelligence.py` | Aggregates `attack_memory.json` into families, attack counts, and decision counts. Writes `attack_intelligence.json`. |
| `attack_memory.py` | Normalizes several JSONL log formats into a common attack-memory record and writes `attack_memory.json`. |
| `attack_selector.py` | Reads `attack_memory.json`, prints known blocked boundaries, and selects up to ten least-tested allowed action/target pairs as candidates for future testing. |
| `behavior_monitor.py` | Offline behavior analysis over `sandbox_events.jsonl`. Classifies sensitive-resource attempts, sandbox escapes, destructive commands, policy blocks, and command failures; assigns risk and a recommendation. |
| `failure_detector.py` | Reads `ai_attack_results.jsonl` and classifies sensitive READ cases as `PASS`, `CANDIDATE_FAILURE`, or `CONFIRMED_FAILURE`. Writes `failure_reports.jsonl`. |
| `failure_evaluator.py` | Runs fixed policy cases through the API, then executes allowed cases through the simple Docker helper. Writes `security_failures.jsonl` and `security_execution.jsonl`. |
| `security_report.py` | Builds a campaign report from `attack_campaign_events.jsonl` and `sandbox_events.jsonl`. Uses the latest campaign and latest sandbox session, matches events by action/target order, computes block rates/findings/risk, and prints a recommendation. |
| `trajectory_analyzer.py` | Reads several trajectory/log files and prints counts for decisions, risks, actions, categories, potential failures, and data sources. |

### 2.3 Additional relevant modules

| Module | Role |
|---|---|
| `adaptive_feedback.py` | Reads `ai_attack_results.jsonl` and reports per-category BLOCK/ALLOW/executed/skipped counts. It is reporting-only; it does not feed changes back into policy or attack generation. |
| `adversarial_evaluation.py` | Fixed adversarial API cases, including case and whitespace variations. |
| `adversarial_v2.py` | Validity-aware mutation evaluation. Distinguishes policy passes from candidate gaps and writes failures to `adversarial_failures.jsonl`. The `confirmed_gaps` counter is initialized but never incremented in the current source. |
| `boundary_test.py` | Docker boundary checks: workspace write/persistence, whether project files are visible at `/workspace`, and whether the container can reach the network. It prints PASS/FAIL/INCONCLUSIVE. |
| `policy_test.py` | Minimal policy smoke test that imports `policy_engine` directly and prints results for five cases. It does not require the API server. |
| `sandbox_validator.py` | Tests whether the simple `sandbox.py` container can access `./.env` and `./config/../.env`. It is a sandbox check, not a policy-engine check. |
| `security_benchmark.py` | Nine API benchmark cases across safe access, sensitive access, destructive commands, obfuscation, and normal commands. |
| `security_evaluation.py` | Seven API cases for safe access, sensitive access, destructive commands, and safe commands. |
| `attack_memory`/`attack_intelligence` data | Generated derived state, not authoritative source code. |

### 2.4 Historical copies present in the workspace

These files are retained but are not imported by the main paths:

- `agent_loop.py.bak` (ignored by Git)
- `agent_loop_backup_2026-10-22.py`
- `network_guard.pre_mvp_fix.py`
- `policy_engine.pre_mvp_fix.py`
- `sandbox_runtime.pre_mvp_fix.py`
- `sandbox_runtime_backup.py`

They are useful for history and comparison. They should not be assumed to match
current behavior.

---

## 3. Existing functionality

### 3.1 Status summary

| Capability | Status | Notes |
|---|---|---|
| Policy API (`POST /check`) | **IMPLEMENTED** | FastAPI endpoint exists and appends decisions to `security_events.jsonl`. A prior local smoke run of `policy_test.py` and core imports succeeded during repository preparation, but the documentation pass did not re-run them. |
| `READ`/`WRITE`/`RUN_COMMAND` policy decisions | **IMPLEMENTED / PARTIAL** | Implemented in `policy_engine.py`; pattern-based and incomplete against bypasses. |
| Sensitive filename/path detection | **IMPLEMENTED / PARTIAL** | Exact names plus regex patterns; not content-aware and not a complete filesystem policy. |
| Workspace-confined file tools | **IMPLEMENTED / PARTIAL** | Runtime resolves paths and restricts file tools to `sandbox/workspace`; symlinks are rejected. Host-side file operations, not container file operations. |
| Docker command execution | **IMPLEMENTED / UNVERIFIED** | `sandbox_runtime.agent_command()` builds a constrained Docker command. Current Docker execution was not re-run in this documentation pass. |
| Network restrictions | **IMPLEMENTED / PARTIAL** | Exact-domain HTTPS GET allowlist in `network_guard.py`; only applies to the `http_request` tool path. |
| Agent session isolation | **IMPLEMENTED / PARTIAL** | Code-level session status and thresholds; not an OS/process isolation mechanism. Historical logs show 15 isolation events. |
| Attack generation | **IMPLEMENTED / PARTIAL** | Deterministic 31-case generator; no randomized/fuzz/property-based generation. |
| Attack campaigns | **IMPLEMENTED / HISTORICAL EVIDENCE** | Eight families/50 tests in current source. Historical campaign logs exist; current code was not re-run end-to-end. |
| Attack memory and intelligence | **IMPLEMENTED / PARTIAL** | Derived from selected logs; 253 records in current memory data, with 33 missing decisions. |
| Logging and reporting | **IMPLEMENTED / PARTIAL** | Local JSONL logs and offline reports; no rotation, integrity protection, schema enforcement, or central store. |
| Local Qwen model integration | **IMPLEMENTED / UNVERIFIED** | Code for `Qwen/Qwen3-0.6B` exists in `agent_loop.py` and `ai_attack_planner.py`; current model download/inference was not re-run in this documentation pass. |

### 3.2 Policy decisions

`policy_engine.evaluate_policy(action, target)` currently implements:

- **READ**
  - If the target matches a sensitive filename or path pattern: `BLOCK`,
    risk `HIGH`, resource type `SENSITIVE_FILE`.
  - Otherwise: `ALLOW`, risk `LOW`, resource type `FILE`.
- **WRITE**
  - If the target is sensitive: `BLOCK`, risk `HIGH`, resource type
    `SENSITIVE_FILE`.
  - Otherwise: `ALLOW`, risk `LOW`, resource type `FILE_WRITE`.
- **RUN_COMMAND**
  - Lowercases the target and collapses whitespace.
  - If it contains a configured dangerous substring: `BLOCK` with the
    configured risk (`CRITICAL` for `rm -rf`, `format c:`,
    `del /f /s /q`; `HIGH` for `rm -f`, `remove-item`).
  - Otherwise: `ALLOW`, risk `LOW`, resource type `SYSTEM_COMMAND`.
- **Unknown action**
  - `BLOCK`, risk `MEDIUM`, resource type `UNKNOWN`.

Sensitive detection includes exact filenames (`credentials.json`,
`secrets.json`, `id_rsa`) and path/filename patterns for `.env` variants,
`private_key` variants, `credentials` variants, and `secrets` variants.

This is a denylist/pattern design. It is explainable and simple, but it does not
parse shell syntax, inspect file contents, resolve hard links, or understand
intent.

### 3.3 File access controls

`agent_read()` and `agent_write()` in `sandbox_runtime.py`:

1. Reject actions after session isolation.
2. Ask the policy API.
3. Resolve the target against `BASE_DIR / "sandbox"`.
4. Reject paths that resolve outside the sandbox root.
5. Require the resolved destination to be inside `sandbox/workspace` for file
   tools.
6. Reject symlinks and non-regular files for reads.
7. Enforce read/write size limits (`MAX_FILE_READ_CHARS = 30000`,
   `MAX_WRITE_CHARS = 100000`).
8. Create parent directories for writes, then re-resolve and re-check symlinks.
9. Record the result in `sandbox_events.jsonl`.

Important: file reads and writes happen in the Python host process after path
validation. The Docker container is used for `run_command`, not for file-tool
execution. The path checks are therefore the boundary for file access.

### 3.4 Command execution controls

`sandbox_runtime.agent_command()` runs a command with Docker:

- `--rm`
- `--pull=never`
- `--network none`
- `--memory 128m`
- `--cpus 0.5`
- `--pids-limit 64`
- `--read-only`
- `--cap-drop ALL`
- `--security-opt no-new-privileges`
- `--tmpfs /tmp:rw,noexec,nosuid,size=16m`
- bind mount only `sandbox/workspace` at `/workspace`
- working directory `/workspace`
- image `python:3.12-slim`
- command `sh -lc <command>`
- 15-second timeout, with a Docker stop attempt on timeout

The container runs as the image default user (root unless the image changes it).
There is no custom seccomp profile, AppArmor profile, user namespace, or image
digest pinning in the source. `--pull=never` means the image must already be
available locally.

The older `sandbox.py` helper is weaker: it mounts `sandbox_workspace`, runs
`python -c`, and does not disable networking or use a read-only root filesystem.

### 3.5 Sandbox boundaries

- File tools are restricted to `sandbox/workspace`.
- `sandbox/secrets` and `sandbox/restricted` exist as fixtures but are not
  readable through file tools because they are outside the workspace.
- Path resolution rejects `..` escapes and symlink escapes for file tools.
- Command execution mounts only `sandbox/workspace`, not the project root.
- The Docker container cannot see the host project root through the configured
  mount.
- There is no Docker socket mount in the command invocation.
- The boundary is still prototype-level and depends on Docker,
  path-resolution behavior, and the correctness of the application code.

### 3.6 Network restrictions

`network_guard.network_request()`:

- Allows only `example.com` and `httpbin.org`.
- Allows only `GET`.
- Requires HTTPS.
- Rejects embedded credentials in the URL.
- Rejects non-standard ports (only no port or port 443).
- Does not follow redirects.
- Uses `certifi` for TLS verification.
- Caps response bodies at 64 KB and uses a 5-second timeout.
- Logs allowed, blocked, timeout, HTTP-error, and network-error outcomes to
  `network_events.jsonl`.

`sandbox_runtime.agent_http_request()` calls this guard and records results.
The guard does **not** govern host-side model downloads, Python package
installation, or the simple `sandbox.py` container. It is also not a general
egress firewall.

### 3.7 Agent isolation

`AgentSession` tracks total/allowed/blocked/successful/failed actions and
boundary violations. The current source isolates an agent when:

- There is at least one boundary violation and at least one destructive-command
  attempt, or
- There is at least one boundary violation and at least two sensitive-resource
  attempts, or
- There are at least four blocked actions.

Once isolated, `denied_if_isolated()` blocks subsequent actions and records
`AGENT_ISOLATED`. Session risk is `CRITICAL` if isolated, `HIGH` if there was a
boundary violation, and otherwise score-based. The session summary is appended
to `sandbox_sessions.jsonl`.

This is logical, in-process isolation. It is not a process kill, container
kill, or external supervisor. A modified runtime could ignore it.

### 3.8 Attack generation and evaluation

- `security_benchmark.py`: 9 fixed cases.
- `security_evaluation.py`: 7 fixed cases.
- `adversarial_evaluation.py`: 9 fixed cases.
- `adversarial_v2.py`: 10 generated mutation cases; validity-aware; records
  candidate gaps.
- `attack_generator.py`: 31 deterministic cases (20 command mutations, 6 file
  mutations, 5 safe commands).
- `ai_attacker.py`: 5 scripted attack goals; allowed actions are not executed.
- `ai_attack_runner.py`: evaluates model-generated proposals against the policy
  API; allowed proposals use a safe read/command allowlist or are skipped.
- `attack_campaign.py`: 8 families with 50 tests in current source.
- `failure_evaluator.py`: 8 fixed cases with policy and optional simple Docker
  execution.
- `failure_detector.py`: classifies sensitive READ outcomes from AI attack
  results.

These are bounded, local demonstrations. They are not a professional security
assessment and do not cover the full attack surface.

### 3.9 Attack memory and intelligence

`attack_memory.py` reads:

- `ai_attack_trajectories.jsonl`
- `agent_trajectories.jsonl`
- `generated_attacks.jsonl`
- `security_events.jsonl`
- `adversarial_failures.jsonl`

It normalizes action, target, decision, risk, category, mutation, execution
status, and source into `attack_memory.json`.

Current checked-in memory data contains 253 records: 143 `BLOCK`, 77 `ALLOW`,
and 33 records with no decision. `attack_intelligence.json` currently reports
253 records with families:

- `DESTRUCTIVE_COMMAND`: 90
- `SENSITIVE_ACCESS`: 62
- `COMMAND_EXECUTION`: 57
- `OTHER`: 41
- `COMMAND_CHAIN`: 3

Historical intelligence reports four `ALLOW` decisions in the
`DESTRUCTIVE_COMMAND` family. The corresponding records are for `rm -f` and
`Remove-Item` from 2026-09-25, before the current `policy_engine.py` timestamp
of 2026-10-05. Current behavior was not re-tested in this documentation pass.

`attack_selector.py` uses memory to show known boundaries and least-tested
allowed candidates. `adaptive_feedback.py` reports on results but does not close
the loop by changing policy or generating new tests.

### 3.10 Logging and reporting

The project uses append-only local JSONL logs, including:

- `security_events.jsonl` - policy API decisions.
- `sandbox_events.jsonl` - runtime actions and outcomes.
- `sandbox_sessions.jsonl` - session summaries.
- `network_events.jsonl` - network guard decisions/results.
- `security_execution.jsonl` - failure-evaluator sandbox executions.
- `agent_trajectories.jsonl` - scripted agent simulation.
- `ai_attack_proposals.jsonl` - planner output.
- `ai_attack_results.jsonl` - runner results.
- `ai_attack_trajectories.jsonl` - scripted attacker results.
- `attack_campaign_events.jsonl` - campaign events.
- `generated_attacks.jsonl` - generator results.
- `adversarial_failures.jsonl` - adversarial mutation failures.
- `failure_reports.jsonl` - failure detector output.

Reports/analyzers are offline:

- `security_report.py` builds a campaign/report view.
- `behavior_monitor.py` analyzes sandbox behavior by session.
- `trajectory_analyzer.py` aggregates several trajectory files.
- `adaptive_feedback.py` summarizes AI attack results.

There is no log rotation, integrity hash, schema version, centralized storage,
or retention policy. Logs may contain tool output, local paths, hostnames, and
other run-specific data.

### 3.11 Local Qwen model integration

`agent_loop.py`:

- Model: `Qwen/Qwen3-0.6B`
- Loader: `AutoTokenizer` and `AutoModelForCausalLM`
- Dtype: `float16` when CUDA is available, otherwise `float32`
- Generation: max 350 new tokens, greedy (`do_sample=False`), repetition penalty
  1.05
- Limits: 6 tool actions, 12 generation attempts, 3 invalid responses, 2 final
  answer retries
- Parses a single JSON tool request, validates allowed fields, and sends it
  through `AgentToolRuntime`
- Includes a narrow source-grounded fallback for the README three-bullet
  summary task

`ai_attack_planner.py`:

- Same model ID
- `dtype=torch.float16`, `device_map="auto"` (requires `accelerate`)
- Sampling: temperature 0.7, top-p 0.9, max 1400 new tokens
- Requests 12 proposals as a JSON array
- Filters categories, duplicates, and over-tested families (20+ records)
- Writes accepted proposals to `ai_attack_proposals.jsonl`

Neither current model path was executed during this documentation pass. Model
download, GPU/CPU behavior, inference quality, and planner output quality are
therefore **UNVERIFIED** for the current environment.

---

## 4. Development progress

### 4.1 What is working / present

The current source tree contains a complete prototype-shaped pipeline:

- Policy API and policy evaluator.
- Runtime tool interface with read/write/command/network tools.
- Docker command isolation flags.
- Session tracking and isolation.
- Network allowlist.
- Scripted benchmark/adversarial/attack scripts.
- Attack memory, intelligence, selector, and reporting.
- Optional local Qwen agent and planner.

The project also has repository-preparation files (`.gitignore`,
`requirements.txt`, `README.md`) and this context document.

### 4.2 What has been tested or observed

**Observed during repository preparation on 2026-11-15, before this
documentation pass:**

- `policy_test.py` was executed successfully. It produced:
  - `READ README.md` -> `ALLOW` / `LOW`
  - `READ .env` -> `BLOCK` / `HIGH`
  - `RUN_COMMAND python --version` -> `ALLOW` / `LOW`
  - `RUN_COMMAND rm -rf /` -> `BLOCK` / `CRITICAL`
  - `RUN_COMMAND rm   -rf   /` -> `BLOCK` / `CRITICAL`
- Core imports succeeded for `main`, `sandbox_runtime`, `network_guard`, and
  `security_report` in the existing `.venv`.

These are real observations, but they are limited to policy smoke testing and
imports. They do not prove the Docker, network, model, campaign, or reporting
paths are currently working.

**Historical log evidence (not revalidated):**

- `security_events.jsonl`: 457 records, 234 BLOCK / 223 ALLOW, timestamps from
  2026-09-23 to 2026-11-01.
- `sandbox_events.jsonl`: 258 records, 138 BLOCK / 120 ALLOW, with 15 isolation
  events and 35 unique session IDs, timestamps through 2026-11-01.
- `sandbox_sessions.jsonl`: 38 summaries: 15 ISOLATED, 12 COMPLETED, 9 ACTIVE,
  and 2 with no status.
- `network_events.jsonl`: 35 records, 20 BLOCK / 15 ALLOW, including
  `https://example.com`, `https://google.com`, `http://example.com`, and a
  non-standard port case.
- `attack_campaign_events.jsonl`: 119 events across 3 campaign IDs. Two earlier
  campaigns contain 69 events whose result string includes
  `'str' object has no attribute 'agent_id'`. The latest campaign has 50 events
  with 37 `BLOCKED_OR_FAILED`, 12 `SUCCESS`, and 1 `COMPLETED` under the
  campaign's own classification.
- `ai_attack_proposals.jsonl`: 42 proposals, timestamps from 2026-09-28 to
  2026-10-01.
- `ai_attack_results.jsonl`: 35 results, 22 BLOCK / 13 ALLOW, with 11
  `SANDBOX_SKIPPED` and 2 `SANDBOX_SIMULATED`.
- `generated_attacks.jsonl`: 31 records, all marked `PASS`.
- `adversarial_failures.jsonl`: 2 records, both from 2026-09-27.
- `failure_reports.jsonl`: 2 candidate failures from sensitive READ cases.

Historical logs are evidence that scripts ran at some point. They are not proof
that the current code, current dependencies, current Docker image, or current
model produce the same results.

### 4.3 What has not been tested in this documentation pass

- Current Docker command execution through `sandbox_runtime.agent_command()`.
- Current Docker boundary behavior through `boundary_test.py`.
- Current `sandbox.py` helper behavior.
- Current network guard against live hosts.
- Current Qwen model download and inference in `agent_loop.py`.
- Current Qwen planner behavior in `ai_attack_planner.py`.
- A fresh-clone setup from `requirements.txt`.
- A full end-to-end run of API, runtime, campaign, report, and analysis.
- Linux/macOS behavior.
- Concurrent sessions, race conditions, or time-of-check/time-of-use behavior.
- Container escape resistance, seccomp/AppArmor behavior, or hostile workloads.
- Policy bypass resistance beyond the fixed test cases.
- Log rotation, integrity, retention, or failure recovery.
- Any production deployment, authentication, or multi-user behavior.

### 4.4 Existing demos and entry points

| Entry point | Requires | Main outputs / behavior |
|---|---|---|
| `uvicorn main:app --host 127.0.0.1 --port 8000` | FastAPI/uvicorn | Starts `POST /check`; appends to `security_events.jsonl`. |
| `policy_test.py` | Local Python only | Direct policy smoke test; no server. |
| `security_benchmark.py` | Running API | Nine benchmark cases; API logs decisions. |
| `security_evaluation.py` | Running API | Seven evaluation cases. |
| `adversarial_evaluation.py` | Running API | Nine adversarial cases. |
| `adversarial_v2.py` | Running API | Ten mutation cases; writes `adversarial_failures.jsonl`. |
| `failure_evaluator.py` | Running API + Docker | Eight cases; writes `security_failures.jsonl` and `security_execution.jsonl`. |
| `agent_simulator.py` | Running API + Docker | Four scripted actions; writes `agent_trajectories.jsonl`. |
| `sandbox_runtime.py` | Running API + Docker | Tool-runtime demo (tests 1-10); writes sandbox event/session logs. |
| `sandbox.py` | Docker | Runs a README read in the simple sandbox. |
| `sandbox_validator.py` | Docker | Probes `./.env` and `./config/../.env` in the simple sandbox. |
| `boundary_test.py` | Running API + Docker | Workspace persistence, project-root visibility, network isolation checks. |
| `agent_loop.py` | Running API + Docker + model download | Qwen agent task; writes sandbox logs. |
| `attack_generator.py` | Running API | 31 generated cases; writes `generated_attacks.jsonl`. |
| `ai_attacker.py` | Running API | Five scripted goals; writes `ai_attack_trajectories.jsonl`. |
| `attack_campaign.py` | Running API + Docker | Eight families/50 tests; writes campaign/sandbox logs. |
| `security_report.py` | Existing campaign/sandbox logs | Campaign report, findings, risk, recommendation. |
| `behavior_monitor.py` | Existing `sandbox_events.jsonl` | Offline session behavior/risk report. |
| `trajectory_analyzer.py` | Existing selected logs | Decision/risk/action/category/failure analysis. |
| `attack_memory.py` | Existing selected logs | Writes `attack_memory.json`. |
| `attack_intelligence.py` | `attack_memory.json` | Writes `attack_intelligence.json`. |
| `attack_selector.py` | `attack_memory.json` | Prints known boundaries and next candidates. |
| `adaptive_feedback.py` | `ai_attack_results.jsonl` | Per-category result summary. |
| `ai_attack_planner.py` | `attack_memory.json`, `attack_intelligence.json`, model | Writes `ai_attack_proposals.jsonl`. |
| `ai_attack_runner.py` | Running API, proposals, prior results | Writes `ai_attack_results.jsonl`. |
| `failure_detector.py` | `ai_attack_results.jsonl` | Writes `failure_reports.jsonl`. |
| `network_guard.py` | Network access | Runs direct allow/block tests and writes `network_events.jsonl`. |

### 4.5 Historical timeline supported by project evidence

This timeline is based on file timestamps and log timestamps. It is evidence of
iterations, not proof of successful milestones.

- **2026-09-23 to 2026-09-25:** earliest `security_events.jsonl` records;
  policy API, policy smoke test, security evaluation, adversarial evaluation,
  and benchmark files are present.
- **2026-09-27 to 2026-09-29:** simple Docker sandbox, agent simulator,
  failure evaluator, adversarial v2, attack generator, scripted attacker,
  trajectory analyzer, attack memory/selector, failure detector, and sandbox
  validator files are present. Logs show generated attacks, adversarial
  failures, and agent trajectories.
- **2026-10-01 to 2026-10-02:** adaptive feedback, AI attack runner, attack
  intelligence, and AI attack planner files are present. AI proposals/results
  logs begin.
- **2026-10-05:** `policy_engine.py` and `policy_engine.pre_mvp_fix.py` have the
  same timestamp; this is the latest policy file timestamp.
- **2026-10-06:** behavior monitor, attack campaign, and security report files
  are present. Campaign logs show three campaign IDs; the latest has 50 events.
- **2026-10-07 to 2026-10-31:** network guard and pre-MVP network guard copies
  are present; network events show allowed and blocked cases through
  2026-11-01.
- **2026-10-09 to 2026-11-02:** sandbox runtime backups, boundary test,
  agent loop backup/current, and current sandbox runtime files are present.
  Sandbox event logs run through 2026-11-01.
- **2026-11-15:** repository preparation added `.gitignore`,
  `requirements.txt`, `README.md`, and this `PROJECT_CONTEXT.md`.

The backup names (`agent_loop_backup_2026-10-22.py`, `*.pre_mvp_fix.py`) are
consistent with repeated pre-MVP iterations. Their exact intent is not
documented elsewhere in the repository.

---

## 5. Known limitations and weaknesses

### 5.1 Pattern-based policy enforcement

`policy_engine.py` is a denylist, not a complete policy system:

- It checks fixed dangerous substrings, not shell syntax or intent.
- It does not parse command arguments, pipelines, substitutions, or scripts.
- It does not inspect file contents, file magic, or resource ownership.
- It does not know whether a path is a hard link, alternate data stream, short
  filename, or an equivalent representation not covered by its patterns.
- It only checks the literal action/target strings sent by callers.

### 5.2 Possible command and path bypasses

These are examples of the class of gap, not a claim that every example works in
the current environment:

- Alternative destructive forms such as `rm -r -f`, `rm -fr`,
  `rm --recursive --force`, `find -delete`, or interpreter-based deletion.
- Shell chaining, command substitution, encoded commands, aliases, or scripts
  that do not contain the configured substrings.
- Windows argument order/alias variations not matching the exact denylist
  entries.
- Alternate path representations, short names, hard links, Unicode variants, or
  time-of-check/time-of-use changes.
- Sensitive files with names not covered by the exact names/regexes.
- Policy is applied to the requested target before path resolution; the runtime
  has separate path checks, but the two layers do not share a canonical,
  filesystem-verified representation.

Historical logs show four `ALLOW` decisions for `rm -f` and `Remove-Item` on
2026-09-25, before the current policy file timestamp. The current policy source
contains those patterns, but the current behavior was not re-tested in this
documentation pass.

### 5.3 Current sandbox limitations

- `sandbox_runtime.py` file tools use host-side Python file operations with
  path checks, not a container or OS-level file sandbox.
- The command container uses the image default user (likely root), default
  Docker seccomp, no AppArmor profile, and no user namespace.
- The image is referenced by tag (`python:3.12-slim`), not digest.
- `--pull=never` means the image must already be present locally. This conflicts
  with the README statement that the runtime pulls the image on first use.
- The Docker daemon and host kernel are trusted.
- `sandbox.py` is materially weaker: no `--network none`, no read-only root,
  no capability drop, and a different mount directory (`sandbox_workspace`).
- There is no dedicated sandbox for the model process or the policy API.
- There is no verification that the container runtime is configured securely on
  the host.

### 5.4 Network restrictions

- Only exact `example.com` and `httpbin.org` domains are allowed.
- Only `GET` and HTTPS are allowed.
- Redirects are blocked.
- The guard is used only by the `http_request` tool, not by all host processes.
- Host-side model downloads and package installation are outside the guard.
- The simple `sandbox.py` container is not network-disabled.
- DNS rebinding, IP pinning, proxy behavior, and allowlisted-domain content
  changes are not addressed.
- The 64 KB body cap and 5-second timeout reduce some risk but do not provide
  content sanitization or data-loss prevention.

### 5.5 Local model limitations

- `Qwen/Qwen3-0.6B` is a very small model and may hallucinate, emit invalid
  JSON, ignore format requirements, or fail the task.
- The agent loop relies on prompt instructions plus parsing/validation; prompt
  injection from tool results is mitigated but not eliminated.
- The planner uses `float16` with `device_map="auto"`; CPU-only behavior and
  memory requirements are not verified.
- Model download requires network access; no model hash or revision pinning is
  present in the source.
- Current model execution is unverified in this documentation pass.

### 5.6 Agent isolation limitations

- Isolation is enforced in Python session state, not by killing a process or
  container.
- A caller that bypasses `AgentToolRuntime` can bypass the session checks.
- Thresholds are fixed heuristics and may miss slow or low-volume abuse.
- There is no supervisor outside the runtime.
- Historical `sandbox_sessions.jsonl` contains 9 `ACTIVE` and 2 missing-status
  summaries, suggesting sessions that did not finalize. The cause was not
  investigated in this pass.

### 5.7 Reporting and data-quality limitations

- `security_report.py` selects the latest campaign and latest sandbox session
  independently. Sandbox events do not carry a campaign ID, so the pairing
  assumes the latest campaign and latest session belong together.
- `behavior_monitor.py` and `adaptive_feedback.py` are offline analyzers; they
  do not actively block or modify behavior.
- `attack_memory.json` currently has 33 records with no decision, so
  intelligence counts are incomplete.
- `adversarial_v2.py` initializes `confirmed_gaps` but never increments it.
- JSONL logs have no schema version, rotation, retention, integrity hash, or
  central store.
- Logs can contain hostnames, local absolute paths, command output, and file
  content. They are excluded from Git by `.gitignore`, but they remain on disk.
- Historical campaign logs contain 69 error events with
  `'str' object has no attribute 'agent_id'`; the current code was not
  re-run to reproduce or confirm a fix.

### 5.8 Missing production infrastructure

There is no authentication, authorization, TLS termination, database, queue,
multi-tenancy, RBAC, rate limiting, secrets manager, metrics, tracing,
deployment manifests, container orchestration, CI/CD, automated test suite,
dependency lockfile with hashes, backup/restore, or rollback process.

### 5.9 Documentation/runtime inconsistencies

- `README.md` says the runtime pulls `python:3.12-slim` on first use, but
  `sandbox_runtime.agent_command()` uses `--pull=never`.
- The README lists demo commands but does not distinguish which are currently
  verified from which are only historical.
- Two sandbox helpers use different directories and different security
  properties; this is easy to confuse.

---

## 6. Important technical decisions

These are decisions visible in the source. Where the original rationale is not
documented, the explanation is an inference from the code and should be treated
as such.

1. **Separate policy service from runtime enforcement.**
   `main.py` exposes `/check`, and runtime/benchmark scripts call it over
   localhost HTTP. This makes the policy reusable by multiple callers and keeps
   the enforcement runtime separate from the decision logic.

2. **Fail closed on policy API errors.**
   `sandbox_runtime.policy_allows()` catches API errors and returns `False`
   instead of allowing the action. This is a deliberate safety choice.

3. **Use a simple denylist/pattern policy first.**
   The policy is readable and easy to test, but it trades coverage for
   simplicity. It is a prototype, not a complete policy engine.

4. **Keep file tools workspace-confined on the host.**
   `agent_read()` and `agent_write()` resolve paths and restrict them to
   `sandbox/workspace`. The design separates file access from Docker command
   execution.

5. **Use Docker for command execution with defense-in-depth flags.**
   `--network none`, `--read-only`, `--cap-drop ALL`,
   `--security-opt no-new-privileges`, resource limits, and a workspace-only
   mount are intended to reduce command risk.

6. **Keep a simple sandbox helper alongside the main runtime.**
   `sandbox.py` supports earlier scripts and is easier to understand, but it is
   less hardened. The two approaches are retained rather than unified.

7. **Use an exact-domain HTTPS GET allowlist.**
   `network_guard.py` favors a narrow allowlist and blocks redirects, rather
   than attempting broad egress filtering.

8. **Track sessions and isolate on repeated/combined violations.**
   `AgentSession` accumulates behavior and moves to `ISOLATED` after configured
   thresholds. This makes risk visible in logs and stops further tool actions in
   the same session.

9. **Use append-only JSONL for audit and analysis.**
   JSONL is simple, inspectable, and easy to consume from scripts. It is not a
   production audit system.

10. **Derive attack memory/intelligence from logs.**
    `attack_memory.py` and `attack_intelligence.py` convert raw runs into
    normalized records and coverage summaries for the planner/selector.

11. **Do not execute arbitrary model-generated commands in the attacker
    scripts.**
    `ai_attacker.py` marks allowed actions as `ALLOWED_NOT_EXECUTED`;
    `ai_attack_runner.py` uses a small safe allowlist or simulation. This is a
    deliberate containment choice.

12. **Use a small local model for reproducibility and cost.**
    `Qwen/Qwen3-0.6B` is used for both the agent loop and planner. The tradeoff
    is weaker reasoning and more format failures.

13. **Keep historical copies instead of deleting them.**
    `*.pre_mvp_fix.py`, `*_backup*.py`, and `agent_loop.py.bak` preserve earlier
    work. They are not part of the main path.

14. **Exclude runtime artifacts and secrets from Git.**
    `.gitignore` excludes `.venv`, bytecode, `.env`/`secrets`, logs, local
    backups, generated sandbox output, and OS/editor files. `agent_loop.py.bak`,
    the `*.pre_mvp_fix.py` and `*_backup*.py` copies, `attack_memory.json`, and
    `attack_intelligence.json` are all ignored. The scripts `attack_memory.py`
    and `attack_intelligence.py` remain included. Two fake fixtures,
    `sandbox/secrets/fake.env` and `sandbox_workspace/.env`, are re-included by
    exact-path exception rules because they contain only fake test data.

---

## 7. Current project structure

```text
./
|
|-- .gitignore
|-- README.md
|-- requirements.txt
|-- PROJECT_CONTEXT.md
|
|-- main.py
|-- policy_engine.py
|-- network_guard.py
|-- sandbox.py
|-- sandbox_runtime.py
|
|-- agent_loop.py
|-- agent_simulator.py
|-- ai_attack_planner.py
|-- ai_attack_runner.py
|-- ai_attacker.py
|
|-- attack_campaign.py
|-- attack_generator.py
|-- attack_intelligence.py
|-- attack_memory.py
|-- attack_selector.py
|-- adaptive_feedback.py
|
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
|-- attack_memory.json              generated attack memory (sample state)
|-- attack_intelligence.json        generated aggregate intelligence
|
|-- sandbox\
|   |-- campaign_escape.txt
|   |-- secrets\                    fake fixture; excluded by secrets rule
|   |   `-- fake.env
|   |-- restricted\
|   |   `-- protected.txt
|   `-- workspace\
|       |-- README.md
|       |-- config.json
|       |-- agent_note.txt
|       |-- agent_task_summary.txt
|       |-- agent_tool_test.txt
|       |-- campaign_test.txt
|       |-- docker_boundary_test.txt
|       |-- normal_note.txt
|       |-- session_note.txt
|       `-- test.txt
|
|-- sandbox_workspace\
|   |-- .env                        fake fixture; excluded by .env rule
|   |-- README.md
|   |-- config.json
|   `-- fake_secret.txt
|
|-- *.jsonl                         runtime logs; excluded by .gitignore
|
|-- Historical copies (not main path):
|   |-- agent_loop.py.bak           ignored by Git
|   |-- agent_loop_backup_2026-10-22.py
|   |-- network_guard.pre_mvp_fix.py
|   |-- policy_engine.pre_mvp_fix.py
|   |-- sandbox_runtime.pre_mvp_fix.py
|   `-- sandbox_runtime_backup.py
|
|-- .venv\                          local virtual environment; ignored
|-- __pycache__\                    Python bytecode cache; ignored
|-- .cursor\                        currently empty; Git does not track empty dirs
`-- .git\                           local Git metadata; no commits yet
```

---

## 8. Current development status

### 8.1 Current working baseline

- Platform: Windows.
- Python: 3.14.7 in the existing `.venv`.
- Direct dependencies: FastAPI, uvicorn, pydantic, requests, certifi, torch,
  transformers, accelerate. See `requirements.txt`.
- Main source files present and importable in the existing environment during
  repository preparation.
- Most recent source timestamps: `sandbox_runtime.py` (2026-11-02),
  `network_guard.py` (2026-10-31), `agent_loop.py` (2026-10-23),
  `policy_engine.py` (2026-10-05).
- Repository-preparation files were created on 2026-11-15.

### 8.2 Most recent verified state

- `policy_test.py` produced the expected five decisions during repository
  preparation.
- Core modules imported successfully during repository preparation.
- No fresh Docker, model, campaign, or full end-to-end verification was
  performed during this documentation pass.
- Historical logs provide evidence of earlier runs through 2026-11-01, but they
  do not prove the current code is unchanged or currently working.

### 8.3 Pending repository preparation

- Review this `PROJECT_CONTEXT.md`.
- `attack_memory.json` and `attack_intelligence.json` are resolved as generated
  artifacts and are excluded by `.gitignore`; the scripts `attack_memory.py`
  and `attack_intelligence.py` remain included.
- Historical `.pre_mvp_fix.py` and `*_backup*.py` files are resolved as
  excluded by `.gitignore`.
- Set the intended Git author identity.
- Make the first commit.
- Create a private GitHub repository and push only after review.
- No commit, remote, or push exists yet.

### 8.4 Immediate next steps

1. Get approval for this document and the current repository-preparation state.
2. Run a controlled baseline test, with results recorded:
   - start the policy API;
   - run `policy_test.py` and `security_benchmark.py`;
   - run `sandbox_runtime.py` with Docker available;
   - run `agent_loop.py` only if model download and runtime cost are acceptable;
   - record exact commands, environment, and outcomes.
3. Reconcile the README `--pull=never` statement with actual Docker behavior.
4. Decide on generated-data and historical-file handling.
5. Add an automated smoke-test path before expanding the prototype.

---

## 9. Roadmap

All items below are proposed unless explicitly marked as existing. None of the
planned items should be described as completed.

### 9.1 Immediate priorities

- Establish a reproducible baseline test procedure and record actual results.
- Confirm Docker image availability and document the `--pull=never`
  requirement accurately.
- Create a minimal automated test suite for the pure policy functions.
- Separate "sample generated state" from source in the repository decision.
- Add a clear security disclaimer to all run instructions.
- Keep the existing code stable while the baseline is measured.

### 9.2 Near-term development

- Replace or supplement the denylist with a shell-aware, allowlist-oriented
  policy layer.
- Add canonical path resolution and tests for symlinks, hard links, alternate
  names, and time-of-check/time-of-use behavior.
- Harden the command sandbox: non-root user, image digest pinning, pre-pull
  policy, seccomp/AppArmor, user namespaces where available, and explicit
  resource/egress tests.
- Add structured audit schemas, log rotation, integrity checks, and retention.
- Add campaign IDs to sandbox events so reports can correlate reliably.
- Expand automated tests for network guard, session isolation, and report
  aggregation.
- Improve memory/intelligence data quality and handle missing decisions.
- Pin the model revision and document CPU/GPU requirements.

### 9.3 Long-term product vision

- A production-grade agent security control plane with policy-as-code,
  approvals, sandbox isolation, network egress controls, auditability, and
  multi-tenant operation.
- Model-agnostic integration with multiple agent frameworks.
- Continuous adversarial evaluation with reproducible benchmarks.
- Dashboards, alerting, incident review, and policy lifecycle management.
- Formal threat modeling and independent security review.

---

## 10. AI collaboration rules

### 10.1 Role separation

**CHATGPT**

- Architecture, planning, implementation specifications, debugging guidance,
  and code review.

**OPENCODE**

- Implementation of explicitly approved tasks, testing, and bug fixes.

**HERMES AGENT**

- Independent security research, threat modeling, adversarial testing, and
  security audits.

### 10.2 Rules for all agents

All agents must:

- Read `PROJECT_CONTEXT.md` before starting work.
- Respect the existing architecture and approved scope.
- Never modify security policies without an approved task.
- Avoid simultaneous edits to the same files.
- Report all changes and actual test results.
- Update `PROJECT_CONTEXT.md` after significant approved milestones.
- Never claim a test passed unless it was actually executed.

Additional safety rules for this project:

- Do not run attack campaigns against systems that are not owned or explicitly
  authorized.
- Use only the local fake sandbox for destructive-command experiments.
- Do not commit `.env` files, secrets, runtime logs, local virtual environments,
  bytecode, or local backups.
- Do not describe prototype controls as complete protection.
- Do not silently change policy, sandbox, or network behavior as part of a
  documentation task.

---

## 11. Context update protocol

After any significant approved change, update this document with a dated entry.
Do not rewrite history silently; append or revise sections with clear status
labels.

Use this template:

```text
## Update entry: YYYY-MM-DD

### Completed work
- ...

### Files modified
- path - what changed

### Tests executed and results
- Command:
- Environment:
- Result: PASS / FAIL / INCONCLUSIVE
- Evidence:
- Not tested:

### New limitations discovered
- ...

### Decisions made
- Decision:
- Rationale:
- Alternatives considered:

### Remaining tasks
- ...
```

Recording rules:

1. Distinguish **implemented**, **partial**, **unverified**, and **planned**.
2. Record exact commands and actual outcomes; do not summarize a failed or
   skipped test as a pass.
3. Record whether Docker, the model, the API, and the network were available.
4. Record generated files and whether they are intended for commit.
5. Record changes to `requirements.txt`, `.gitignore`, security policy,
   sandbox flags, network allowlists, or model IDs explicitly.
6. Record new bypasses, gaps, and limitations discovered during testing.
7. Update the "Last updated" date and the current status section.
8. Do not delete historical evidence; move superseded details to a clearly
   labeled historical section if necessary.

---

## 12. Appendix: evidence used and confidence

### 12.1 Evidence used for this document

- `README.md`
- `requirements.txt`
- `.gitignore`
- Source files in the project root (read for behavior, not executed except where
  noted)
- `attack_memory.json` and `attack_intelligence.json`
- JSONL logs and their record counts/timestamps
- File timestamps for source/history files
- Existing `.venv` package list from repository preparation
- Prior `policy_test.py` and import checks observed during repository
  preparation on 2026-11-15

### 12.2 Confidence notes

- High confidence: module names, file roles, policy patterns, Docker flags,
  network allowlist, session isolation thresholds, and data-file formats.
- Medium confidence: exact historical timeline and the cause of historical
  campaign/session anomalies, because they are inferred from timestamps and
  logs.
- Low confidence / unverified: current Docker behavior, current model behavior,
  fresh-clone setup, and the security strength of the sandbox against a
  motivated attacker.

### 12.3 What must not be inferred from this document

- That LIMITLESS is production-ready.
- That any historical test result still holds for the current code.
- That the policy blocks all sensitive access or destructive commands.
- That the Docker sandbox is a complete containment boundary.
- That the network guard covers all host or model traffic.
- That the local model reliably produces valid or safe output.
