# LIMITLESS

LIMITLESS is a local research prototype for studying security controls around
AI agent tool use. It combines a small FastAPI policy service, Docker-backed
sandbox execution, scripted attack campaigns, and optional local-model agent
and attack-planning loops using `Qwen/Qwen3-0.6B` through Hugging Face
Transformers.

The prototype is intended for local experimentation and demonstration only.
It is **not production-ready** and does **not** provide complete protection
against AI attacks.

## What the prototype currently does

- Exposes a policy API (`main.py` and `policy_engine.py`) that returns
  `ALLOW`/`BLOCK` decisions for `READ`, `WRITE`, and `RUN_COMMAND` requests.
- Detects sensitive filenames/paths and a small set of destructive command
  patterns.
- Runs agent tool requests through a local sandbox runtime
  (`sandbox_runtime.py`) with `workspace/`, `secrets/`, and `restricted/`
  directories, session event logs, and an isolation state.
- Provides a simpler Docker helper (`sandbox.py`) used by the earlier scripts.
- Controls outbound HTTP through a small HTTPS domain allowlist
  (`network_guard.py`).
- Includes scripted benchmarks, adversarial evaluations, attack generation,
  attack campaigns, attack memory/intelligence, and reporting scripts.
- Includes an optional local-model agent loop (`agent_loop.py`) and a
  local-model attack planner (`ai_attack_planner.py`).

## Project structure

```
.
├── main.py                         FastAPI policy API (/check)
├── policy_engine.py                Pattern-based policy evaluation
├── network_guard.py                Allowlisted HTTPS network guard
├── sandbox.py                      Simple Docker sandbox helper
├── sandbox_runtime.py              Agent sessions and tool runtime
├── agent_loop.py                   Local Qwen agent loop
├── agent_simulator.py              Scripted agent simulation
├── ai_attack_planner.py            Local-model attack proposal planner
├── ai_attack_runner.py             Runs proposals through the policy API
├── ai_attacker.py                  Scripted AI attack trajectories
├── attack_campaign.py              Multi-family attack campaign
├── attack_generator.py             Mutation-based attack generation
├── attack_intelligence.py          Aggregates attack intelligence
├── attack_memory.py                Builds attack memory from event logs
├── attack_selector.py              Selects attacks from memory
├── adaptive_feedback.py            Feedback analysis
├── adversarial_evaluation.py       Adversarial API tests
├── adversarial_v2.py               Extended adversarial tests
├── behavior_monitor.py             Session behavior analysis
├── boundary_test.py                Sandbox boundary tests
├── failure_detector.py             Failure classification
├── failure_evaluator.py            Executes allowed actions in Docker
├── policy_test.py                  Minimal policy smoke test
├── sandbox_validator.py            Sandbox access validator
├── security_benchmark.py           Policy API benchmark
├── security_evaluation.py          Policy API evaluation
├── security_report.py              Campaign report and risk summary
├── trajectory_analyzer.py          Trajectory statistics
├── attack_memory.json              Generated attack memory (sample state)
├── attack_intelligence.json        Generated aggregate intelligence
├── sandbox/                        Sandbox fixtures and workspace
├── sandbox_workspace/              Fixtures for the simple sandbox helper
├── *.pre_mvp_fix.py                Retained historical copies
├── *_backup*.py                    Retained historical copies
├── .venv/                          Local virtual environment (not committed)
└── *.jsonl                         Runtime event logs (not committed)
```

`agent_loop.py.bak` is a local backup and is ignored by Git. The
`*.pre_mvp_fix.py` and `*_backup*.py` files are kept for history and are not
imported by the main demo path.

## Setup

The existing environment was created on Windows with Python 3.14.7. The direct
runtime dependencies are pinned in `requirements.txt`.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

On macOS/Linux, activate the environment with:

```bash
source .venv/bin/activate
```

Additional requirements:

- Docker Desktop or Docker Engine is required for sandboxed command execution.
  The `python:3.12-slim` image must be pre-pulled (`docker pull python:3.12-slim`)
  as the runtime uses `--pull=never`.
- Internet access is required on first use if you run the model-based scripts;
  they download `Qwen/Qwen3-0.6B` from Hugging Face.
- The existing local environment uses the CUDA 13.0 build of PyTorch
  (`torch==2.14.0+cu130`). If you need a different build, install the matching
  wheel from <https://pytorch.org> and keep the same base version.

No API keys or environment variables are required by the current code. The
`.env`-style files under `sandbox/secrets/` and `sandbox_workspace/` contain
fake test values only and are tracked by Git as test fixtures.

## Run the demo

### CLI (recommended)

The `limitless` CLI provides a unified interface:

```powershell
# Install in development mode
pip install -e .

# Policy checks
limitless policy check --action READ --target ".env"
limitless policy check --action RUN_COMMAND --target "rm -rf /" --json

# Sandbox demo
limitless sandbox demo

# Attack campaign
limitless campaign run

# Start policy API server
limitless server start --host 127.0.0.1 --port 8000

# Start the live monitoring dashboard
limitless dashboard start

# Environment check
limitless doctor
```

### Live dashboard

`limitless dashboard start` serves a three-panel monitoring UI at
<http://127.0.0.1:9876>:

- **Sessions** — every sandbox session with status (ACTIVE / COMPLETED /
  ISOLATED), risk level and action counts. Click one to filter the stream.
- **Event Stream** — a virtualised, auto-scrolling feed of sandbox and
  security events with verdict, risk and action badges. Click a row to open it
  in the inspector.
- **Inspector** — syntax-highlighted raw JSON plus the important fields, with
  a one-click copy button.

The top bar filters by action, verdict, risk, session, agent, time range and
free-text search; every filter is reflected in the URL so a view can be shared
or bookmarked. The **CSV** button exports the current filtered view, and the
theme toggle remembers light or dark mode in `localStorage`.

The dashboard works standalone: its server tails `sandbox_events.jsonl` and
`security_events.jsonl` directly, so events keep flowing even when the
FastAPI server on port 8000 is not running. When that server *is* running the
browser connects to its WebSocket at `ws://127.0.0.1:8000/ws/events`; if the
connection fails it falls back to the dashboard's own SSE stream, then to REST
polling. Useful options:

```powershell
# Choose host/port and open a browser
limitless dashboard start --host 127.0.0.1 --port 9876 --open

# Tail the JSONL logs only (no FastAPI bridge)
limitless dashboard start --no-ws

# Point the bridge at a non-default FastAPI WebSocket
limitless dashboard start --ws-url ws://127.0.0.1:9000/ws/events
```

### Legacy script-based demo

Start the policy API in one terminal:

```powershell
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Keep that terminal running. In a second terminal, run the basic smoke test and
the HTTP benchmark:

```powershell
.\.venv\Scripts\python.exe policy_test.py
.\.venv\Scripts\python.exe security_benchmark.py
```

The policy API appends decisions to `security_events.jsonl`.

Sandbox and campaign demos (Docker required):

```powershell
.\.venv\Scripts\python.exe sandbox_runtime.py
.\.venv\Scripts\python.exe agent_simulator.py
.\.venv\Scripts\python.exe attack_campaign.py
.\.venv\Scripts\python.exe security_report.py
```

Local-model agent demo (downloads the model on first run):

```powershell
.\.venv\Scripts\python.exe agent_loop.py
```

AI attack pipeline (run with the policy API running; the model-based steps
also download `Qwen/Qwen3-0.6B` on first use):

```powershell
.\.venv\Scripts\python.exe attack_memory.py
.\.venv\Scripts\python.exe attack_intelligence.py
.\.venv\Scripts\python.exe ai_attack_planner.py
.\.venv\Scripts\python.exe ai_attack_runner.py
.\.venv\Scripts\python.exe trajectory_analyzer.py
.\.venv\Scripts\python.exe adaptive_feedback.py
```

Other standalone checks include `security_evaluation.py`,
`adversarial_evaluation.py`, `adversarial_v2.py`, `failure_evaluator.py`,
`boundary_test.py`, `sandbox_validator.py`, and `behavior_monitor.py`. Check
each script's imports and constants before running it: some require Docker,
some require the policy API, and some only read previously generated logs.
## Current limitations

- The policy engine is a small pattern/denylist prototype. It does not model
  intent, and commands or paths outside its patterns can pass.
- The sandbox is a development sandbox, not a hardened security boundary.
  Docker resource limits and path checks are basic and should not be treated as
  a complete containment guarantee.
- The network guard allows only a short HTTPS allowlist (`example.com`,
  `httpbin.org`) and only `GET` requests.
- `sandbox.py` and `sandbox_runtime.py` are two parallel prototype approaches;
  they use different workspace directories and should not be confused.
- The local model (`Qwen/Qwen3-0.6B`) is small and may produce invalid JSON,
  hallucinate, or fail tasks. The agent loop has retry and parsing guards, but
  results are not guaranteed.
- Attack generation and evaluation are bounded demonstrations against a fake
  local sandbox. They are not a substitute for professional security testing.
- Runtime data is stored in local JSON/JSONL files. There is no database,
  authentication, multi-user support, or production deployment configuration.
- The prototype was prepared on Windows with Python 3.14.7. There is no CI
  pipeline and the scripts are manual demos rather than a formal test suite.

## Security notice

Use this project only in an isolated local environment. The attack scripts are
defensive experiments aimed at `127.0.0.1` and the local fake sandbox. Do not
point them at systems you do not own or have permission to test.
