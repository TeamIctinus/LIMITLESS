/**
 * LIMITLESS OpenCode tracker.
 *
 * Target API: OpenCode 2.5.0 (V2 promise plugin API).
 * Hook: `ctx.tool.hook("execute.before", ...)`.
 *
 * The plugin writes AgentEvent-shaped JSONL directly to
 * `<LIMITLESS_HOME>/events/opencode.jsonl`. It cannot import the Python schema,
 * so it reproduces the same core fields and keeps every failure local: a broken
 * event store must never break an OpenCode tool call.
 */

import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { homedir } from "node:os";
import path from "node:path";

export const AGENT_ID = "opencode";
export const SCHEMA_VERSION = 1;
export const EVENT_TYPE = "tool_call";
export const REDACTED = "[REDACTED]";

const SHELL_TOOLS = new Set([
  "bash",
  "shell",
  "exec",
  "execute",
  "command",
  "terminal",
  "run",
  "local_shell",
]);

const READ_TOOLS = new Set([
  "read",
  "read_file",
  "view_image",
  "open_file",
  "open",
  "cat",
]);

const WRITE_TOOLS = new Set([
  "write",
  "write_file",
  "create_file",
  "create",
]);

const EDIT_TOOLS = new Set([
  "edit",
  "edit_file",
  "apply_patch",
  "patch",
  "update_file",
  "str_replace",
  "str_replace_editor",
]);

const NETWORK_TOOLS = new Set([
  "web",
  "webfetch",
  "web_fetch",
  "websearch",
  "web_search",
  "search",
  "fetch",
  "http",
  "http_request",
  "network",
  "browser",
  "open_url",
]);

const SENSITIVE_KEY = /(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|authorization|auth[_-]?header|cookie|session[_-]?key)/i;

const SENSITIVE_VALUE_PATTERNS = [
  [/\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, true],
  [/\b(api[_-]?key\s*[=:]\s*)[^\s,;"']+/gi, true],
  [/\b(password\s*[=:]\s*)[^\s,;"']+/gi, true],
  [/\bsk-[A-Za-z0-9_-]{8,}/g, false],
  [/\bAKIA[0-9A-Z]{16}\b/g, false],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, false],
];

const TARGET_KEYS = [
  "filePath",
  "file_path",
  "path",
  "notebookPath",
  "notebook_path",
  "cmd",
  "command",
  "url",
  "query",
  "pattern",
  "q",
  "reason",
  "description",
  "prompt",
];

export function redactText(value) {
  let text = String(value);

  for (const [pattern, keepLabel] of SENSITIVE_VALUE_PATTERNS) {
    text = text.replace(pattern, (match, label) =>
      keepLabel && label ? `${label}${REDACTED}` : REDACTED,
    );
  }

  return text;
}

export function redactSensitiveData(value, depth = 0) {
  if (depth > 20) {
    return REDACTED;
  }

  if (Array.isArray(value)) {
    return value.map((item) => redactSensitiveData(item, depth + 1));
  }

  if (value && typeof value === "object") {
    const result = {};

    for (const [key, item] of Object.entries(value)) {
      if (SENSITIVE_KEY.test(key)) {
        result[key] = REDACTED;
      } else {
        result[key] = redactSensitiveData(item, depth + 1);
      }
    }

    return result;
  }

  if (typeof value === "string") {
    return redactText(value);
  }

  return value;
}

export function mapTool(toolName) {
  const key = String(toolName || "").trim().toLowerCase();
  const base = key.includes("__") ? key.split("__").pop() : key;

  if (SHELL_TOOLS.has(key) || SHELL_TOOLS.has(base)) return "RUN_COMMAND";
  if (READ_TOOLS.has(key) || READ_TOOLS.has(base)) return "READ";
  if (WRITE_TOOLS.has(key) || WRITE_TOOLS.has(base)) return "WRITE";
  if (EDIT_TOOLS.has(key) || EDIT_TOOLS.has(base)) return "EDIT";
  if (NETWORK_TOOLS.has(key) || NETWORK_TOOLS.has(base)) return "NETWORK";
  if (/web|search|fetch/.test(key)) return "NETWORK";

  return "TOOL";
}

function firstText(value, keys) {
  if (typeof value === "string") {
    return value.trim() || null;
  }

  if (!value || typeof value !== "object") {
    return null;
  }

  for (const key of keys) {
    const item = value[key];

    if (typeof item === "string" && item.trim()) {
      return item.trim();
    }
  }

  for (const item of Object.values(value)) {
    const found = firstText(item, keys);

    if (found) {
      return found;
    }
  }

  return null;
}

export function extractTarget(toolName, input) {
  const key = String(toolName || "").trim().toLowerCase();

  if (SHELL_TOOLS.has(key)) {
    return firstText(input, ["command", "cmd"]);
  }

  if (READ_TOOLS.has(key) || WRITE_TOOLS.has(key) || EDIT_TOOLS.has(key)) {
    return firstText(input, [
      "filePath",
      "file_path",
      "path",
      "notebookPath",
      "notebook_path",
    ]);
  }

  if (key === "webfetch" || key === "web_fetch") {
    return firstText(input, ["url"]);
  }

  if (key === "websearch" || key === "web_search") {
    return firstText(input, ["query", "q"]);
  }

  return firstText(input, TARGET_KEYS);
}

function safeInput(input) {
  try {
    return JSON.parse(JSON.stringify(input ?? {}));
  } catch {
    return { unserializable: true };
  }
}

export function buildEvent(event, gate = null) {
  const toolName = String(event?.tool || "").trim();

  if (!toolName) {
    return null;
  }

  const input = safeInput(event.input);
  const action = mapTool(toolName);
  const target = redactSensitiveData(extractTarget(toolName, input));
  const blocked = Boolean(gate && gate.allowed === false);
  const details = redactSensitiveData({
    tool_name: toolName,
    tool_input: input,
    call_id: event.id ?? null,
    message_id: event.messageID ?? null,
    agent: event.agent ?? null,
    codemode: event.codemode === true,
    source: "opencode",
    policy: gate
      ? {
          decision: gate.decision,
          risk: gate.risk,
          matched_pattern: gate.matched_pattern,
        }
      : null,
  });

  return {
    schema_version: SCHEMA_VERSION,
    event_id: randomUUID(),
    timestamp: new Date().toISOString(),
    agent_id: AGENT_ID,
    event_type: EVENT_TYPE,
    session_id: event.sessionID ? String(event.sessionID) : null,
    action,
    target,
    decision: gate ? gate.decision : null,
    risk: gate ? gate.risk : null,
    reason: gate ? gate.reason : null,
    enforced: blocked,
    details,
  };
}

function homeDir() {
  return process.env.LIMITLESS_HOME || path.join(homedir(), ".limitless");
}

export function eventsPath() {
  return path.join(homeDir(), "events", "opencode.jsonl");
}

export function enforcementMode() {
  const envMode = String(process.env.LIMITLESS_MODE || "")
    .trim()
    .toLowerCase();

  if (envMode === "audit" || envMode === "enforce") {
    return envMode;
  }

  try {
    const config = JSON.parse(
      readFileSync(path.join(homeDir(), "config.json"), "utf8"),
    );
    const mode = String(config?.mode || "").trim().toLowerCase();

    if (mode === "enforce") {
      return "enforce";
    }
  } catch {
    // Missing or corrupt config means audit, matching the Python gate.
  }

  return "audit";
}

export function evaluateGate(toolName, input) {
  if (enforcementMode() !== "enforce") {
    return null;
  }

  const action = mapTool(toolName);

  // Only policy-mapped actions are gated; unmapped tools are never blocked
  // by accident, matching the Python gate's boundary.
  if (action === "TOOL") {
    return null;
  }

  const target = extractTarget(toolName, input) || "";
  const python = process.env.LIMITLESS_PYTHON || "python";

  try {
    const output = execFileSync(
      python,
      [
        "-m",
        "limitless.cli",
        "enforce",
        "check",
        "--action",
        action,
        "--target",
        target,
        "--json",
      ],
      { encoding: "utf8", timeout: 5000, windowsHide: true },
    );
    const line = output.trim().split(/\r?\n/).pop() || "";
    const parsed = JSON.parse(line);

    if (!parsed || typeof parsed !== "object") {
      throw new Error("invalid policy response");
    }

    return {
      decision: String(parsed.decision || "").toUpperCase(),
      risk: parsed.risk ? String(parsed.risk) : null,
      reason: parsed.reason ? String(parsed.reason) : null,
      matched_pattern: parsed.matched_pattern || null,
      allowed: parsed.allowed === true,
    };
  } catch (error) {
    // fail_closed behaviour, matching the Python gate's default.
    return {
      decision: "BLOCK",
      risk: "MEDIUM",
      reason: `LIMITLESS policy check failed: ${
        (error && error.message) || error
      }`,
      matched_pattern: null,
      allowed: false,
    };
  }
}

export function appendEvent(event) {
  const file = eventsPath();
  mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  appendFileSync(file, `${JSON.stringify(event)}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
  return file;
}

export function recordToolEvent(event, gate = null) {
  try {
    const mapped = buildEvent(event, gate);

    if (!mapped) {
      return null;
    }

    return appendEvent(mapped);
  } catch {
    // Observe-only and best-effort: never surface a tracker failure to OpenCode.
    return null;
  }
}

export default {
  id: "limitless.tracker",
  async setup(ctx) {
    try {
      if (ctx?.tool?.hook) {
        await ctx.tool.hook("execute.before", (event) => {
          const gate = evaluateGate(event?.tool, event?.input ?? {});
          recordToolEvent(event, gate);

          if (gate && gate.allowed === false) {
            throw new Error(gate.reason || "Blocked by LIMITLESS policy");
          }
        });
      }
    } catch {
      // A missing or changed hook API must not prevent OpenCode from loading.
    }
  },
};
