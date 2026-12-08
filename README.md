# LIMITLESS v0.2.0

AI runtime security sandbox with pre-execution blocking, live monitoring, and project-scoped rules.

## Quick Start

```bash
pip install -e .
limitless doctor          # verify environment
limitless sandbox demo    # real Docker execution
limitless dashboard start # http://127.0.0.1:9876
```

## Commands

| Command | Purpose |
|---------|---------|
| `limitless policy check --action READ --target ".env" --json` | Pre-execution policy decision |
| `limitless sandbox demo` | Real Docker execution with isolation |
| `limitless supervisor status` | External container kill verification |
| `limitless demo --keep` | Offline decision preview + audit |
| `limitless dashboard start` | Live monitoring UI (port 9876) |
| `limitless server start` | FastAPI policy API (port 8000) |
| `limitless campaign run` | 8-family attack campaign |

## Dashboard

```bash
limitless dashboard start
# Opens http://127.0.0.1:9876
# Tabs: Overview | Live Monitor | Rules
```

## Rules Engine

```bash
# Edit rules via dashboard "Rules" tab or:
cat project_rules.json
```

Rules scope: project directory, agent ID, task keywords. Fallback: policy_engine.

## Architecture

```
FastAPI (port 8000) ──WS──▶ Dashboard (port 9876)
     │                         │
     ▼                         ▼
Policy Engine            Live UI + SSE
     │
     ▼
Sandbox Runtime ──Docker──▶ Isolated Execution
     │                         │
     ▼                         ▼
Rules Engine            Isolation Supervisor
```

## YC Demo

```bash
# 3-min demo:
limitless sandbox demo      # shows real execution + isolation kill
limitless dashboard start   # shows live events + rules
```
