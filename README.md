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

## Agent Enforcement (Phase 1)

```bash
# Claude Code: audit hook by default; --enforce adds the blocking PreToolUse hook
limitless init claude-code --enforce

# Evaluate the same gate directly (always exits 0; read "allowed")
limitless enforce check --action READ --target ".env" --json

# Retroactive Codex audit (no blocking hook exists in Codex)
limitless ingest codex

# Pause blocking without reinstalling
LIMITLESS_MODE=audit
```

Mode lives in `<LIMITLESS_HOME>/config.json` (`audit` by default, `enforce` to
block) and is shared by the Claude hook and the OpenCode plugin. Codex ingestion
is audit-only. OpenCode setup: `plugins/opencode/README.md`.

## Terminal (No Browser)

```bash
limitless watch                 # live tail of all agent events
limitless watch --agent claude-code --action RUN_COMMAND
limitless watch --once          # print current events and exit
limitless enforce mode          # show current audit/enforce mode
limitless enforce mode enforce  # switch mode
limitless rules list            # list rules
limitless rules add --id block-env --action READ --target .env --decision BLOCK --reason "no env reads" --risk HIGH
limitless rules remove block-env
```

These commands read and write the same files as the dashboard, so no server
or browser is required.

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
