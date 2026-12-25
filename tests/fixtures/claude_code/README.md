# Claude Code hook fixtures

These payloads model the documented Claude Code `PostToolUse` hook input. They
were **not captured from a real Claude Code session**: Claude Code was not
installed in the environment where they were created.

Every fixture includes the common hook fields (`session_id`,
`transcript_path`, `cwd`, `permission_mode`, `hook_event_name`) and the
`PostToolUse` fields (`tool_name`, `tool_input`, `tool_response`). They are
used by `tests/test_claude_code_hook.py` and should be replaced or supplemented
with real captures made by `limitless hook capture`.

The `.env` fixture content is the literal placeholder `REDACTED_FOR_FIXTURE`,
not a secret.
