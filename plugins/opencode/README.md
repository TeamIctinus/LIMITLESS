# LIMITLESS OpenCode tracker

This plugin records OpenCode tool calls as `AgentEvent`-shaped JSONL for the
LIMITLESS dashboard. In the default **audit** mode it never blocks, rewrites,
or delays a tool call. In **enforce** mode it asks the shared Python gate and
throws before a blocked tool runs. Tracker failures are swallowed; gate
failures in enforce mode fail closed.

## Target

- OpenCode **2.5.0** (V2 promise plugin API).
- Hook used: `ctx.tool.hook("execute.before", ...)`.
- Output: `<LIMITLESS_HOME>/events/opencode.jsonl`
  (`LIMITLESS_HOME` defaults to `~/.limitless`).

The plugin writes the same core fields as `event_schema.AgentEvent`:
`schema_version`, `event_id`, `timestamp`, `agent_id` (`opencode`),
`event_type` (`tool_call`), `session_id`, `action`, `target`, `decision`,
`risk`, `reason`, `enforced` (always `false`), and `details`.

## Install

The plugin is a local ESM package. Add its **directory** (or the JS file) to the
`plugins` array in your global or project `opencode.json(c)`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    "C:\\Users\\admin\\ai-security-lab\\plugins\\opencode"
  ]
}
```

On POSIX:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    "/home/me/ai-security-lab/plugins/opencode"
  ]
}
```

You can also point directly at the file:

```jsonc
{
  "plugins": [
    "C:\\Users\\admin\\ai-security-lab\\plugins\\opencode\\limitless-tracker.js"
  ]
}
```

OpenCode watches configuration and reloads plugins on save. Use `/reload` if the
plugin does not appear immediately. OpenCode Desktop loads plugins from the
server that owns the session.

### Custom event location

Set `LIMITLESS_HOME` in the environment that starts the OpenCode service:

```powershell
$env:LIMITLESS_HOME = "C:\Users\admin\.limitless"
```

The same variable must be set for `limitless dashboard start` so the dashboard
tails the same `events/` directory.

## Enforcement

Enforcement is opt-in and shared with the Claude Code hook:

- `LIMITLESS_MODE=enforce` (or `"mode": "enforce"` in
  `<LIMITLESS_HOME>/config.json`) makes the plugin gate mapped actions.
- The plugin calls `python -m limitless.cli enforce check ...` and throws when
  the answer is `allowed: false`; OpenCode then cancels the tool call.
- Only `READ`, `WRITE`, `EDIT`, `RUN_COMMAND`, and `NETWORK` are gated.
  Unmapped tools become `TOOL` and are never blocked by accident.
- If the Python gate cannot run, the plugin blocks (fail closed) and records
  the denial.

The plugin needs a Python interpreter that can import this project. In a repo
checkout, point it at the venv:

```powershell
$env:LIMITLESS_PYTHON = "C:\Users\admin\ai-security-lab\.venv\Scripts\python.exe"
$env:LIMITLESS_MODE = "enforce"
```

For a normal install (`pip install -e .`), `python` on `PATH` works. Set these
in the environment that starts the OpenCode server, not just your shell tab.

## Verify

1. Run a tool in OpenCode (for example, ask it to read a file).
2. Check the JSONL file:

   ```powershell
   Get-Content "$env:USERPROFILE\.limitless\events\opencode.jsonl" -Tail 3
   ```

3. Validate one line against the Python schema:

   ```powershell
   .venv\Scripts\python.exe -c "import event_schema, pathlib; [event_schema.parse_event(line) for line in pathlib.Path(r'C:\Users\admin\.limitless\events\opencode.jsonl').read_text(encoding='utf-8').splitlines() if line.strip()]"
   ```

4. Start the dashboard and confirm the `agent_events` stream contains the new
   record:

   ```powershell
   .venv\Scripts\python.exe -m limitless.cli dashboard start
   ```

## Mapping

| OpenCode tool | LIMITLESS action |
|---|---|
| `bash`, `shell`, `exec`, `command`, `terminal`, `run` | `RUN_COMMAND` |
| `read`, `view_image`, `open_file`, `open` | `READ` |
| `write`, `create_file` | `WRITE` |
| `edit`, `apply_patch`, `patch`, `str_replace` | `EDIT` |
| `webfetch`, `websearch`, `fetch`, `http`, `browser` | `NETWORK` |
| anything else | `TOOL` |

The raw tool name is retained in `details.tool_name`, and the full (redacted)
tool input is retained in `details.tool_input`. Secrets matching common
credential patterns are replaced with `[REDACTED]` before the line is written.

## Limitations

- Only `execute.before` is hooked. Tool results, errors, and execution duration
  are not recorded by this plugin.
- Enforcement depends on the Python CLI; every gated tool call pays one Python
  process start (typically a few hundred milliseconds). Audit mode does not.
- The redaction patterns are defensive heuristics, not a guarantee. Do not use
  the event log as a substitute for keeping secrets out of prompts and tools.
- Event ids are random UUIDs, so a line is unique per invocation; the plugin
  does not deduplicate across reloads or retries.
- The plugin targets V2. Older V1-only OpenCode releases need a V1 `server()`
  bridge, which this file does not provide.
