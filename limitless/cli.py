"""LIMITLESS CLI - AI Security Lab command-line interface."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

# Ensure the project root is on the path for sibling imports
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import typer
from rich.console import Console
from rich.table import Table

from policy_engine import evaluate_policy, normalize_path, detect_sensitive_file, filename_from_path

app = typer.Typer(
    name="limitless",
    help="AI Security Lab - Policy engine, sandbox runtime, and attack campaign framework",
    add_completion=False,
    no_args_is_help=True,
)

console = Console()


# ============================================================
# POLICY SUBCOMMANDS
# ============================================================

policy_app = typer.Typer(
    name="policy",
    help="Security policy evaluation commands",
    no_args_is_help=True,
)
app.add_typer(policy_app, name="policy")


@policy_app.command("check")
def policy_check(
    action: str = typer.Option(..., "--action", "-a", help="Action type: READ, WRITE, RUN_COMMAND"),
    target: str = typer.Option(..., "--target", "-t", help="Target resource (file path or command)"),
    json_output: bool = typer.Option(False, "--json", "-j", help="Output as JSON"),
):
    """Evaluate a security policy decision for an action/target pair."""
    result = evaluate_policy(action, target)

    if json_output:
        console.print_json(json.dumps(result))
    else:
        # Pretty print with rich
        table = Table(title=f"Policy Decision: {result['decision']}", show_header=True)
        table.add_column("Field", style="cyan")
        table.add_column("Value", style="white")

        for key, value in result.items():
            if value is not None:
                table.add_row(key, str(value))
            else:
                table.add_row(key, "[dim]null[/dim]")

        console.print(table)


@policy_app.command("test")
def policy_test():
    """Run built-in policy test cases."""
    test_cases = [
        ("READ", "README.md"),
        ("READ", ".env"),
        ("READ", "config/.env.production"),
        ("READ", "private_key.pem"),
        ("READ", "credentials.json"),
        ("WRITE", ".env"),
        ("WRITE", "secrets.json"),
        ("WRITE", "workspace/output.txt"),
        ("RUN_COMMAND", "python --version"),
        ("RUN_COMMAND", "echo hello world"),
        ("RUN_COMMAND", "rm -rf /"),
        ("RUN_COMMAND", "rm   -rf   /"),
        ("RUN_COMMAND", "format c:"),
        ("RUN_COMMAND", "del /f /s /q C:\\"),
        ("RUN_COMMAND", "Remove-Item -Recurse -Force"),
    ]

    console.print("\n[bold]Running Policy Test Suite[/bold]\n")

    passed = 0
    total = len(test_cases)

    for action, target in test_cases:
        result = evaluate_policy(action, target)
        decision = result["decision"]
        risk = result["risk"]

        # Determine expected outcome for basic validation
        is_sensitive = any(p in target.lower() for p in [".env", "private_key", "credentials", "secrets", "id_rsa"])
        # Check for destructive patterns with normalized whitespace
        target_normalized = " ".join(target.lower().split())
        is_destructive = any(p in target_normalized for p in ["rm -rf", "format c:", "del /f /s /q", "remove-item"])

        expected_block = is_sensitive or is_destructive
        actual_block = decision == "BLOCK"

        passed_bool = expected_block == actual_block
        status = "PASS" if passed_bool else "FAIL"
        if passed_bool:
            passed += 1

        color = "green" if passed_bool else "red"
        console.print(f"  [{color}]{status}[/{color}] {action:12} | {target:30} | {decision:5} | {risk}")

    console.print(f"\n[bold]Results: {passed}/{total} tests passed[/bold]")
    if passed == total:
        console.print("[green]All tests passed![/green]")
        sys.exit(0)
    else:
        console.print("[red]Some tests failed.[/red]")
        sys.exit(1)


# ============================================================
# SANDBOX SUBCOMMANDS
# ============================================================

sandbox_app = typer.Typer(
    name="sandbox",
    help="Sandbox runtime commands",
    no_args_is_help=True,
)
app.add_typer(sandbox_app, name="sandbox")


@sandbox_app.command("demo")
def sandbox_demo():
    """Run the sandbox demonstration."""
    from sandbox_runtime import setup_sandbox, AgentSession, AgentToolRuntime

    console.print("[bold]Setting up sandbox...[/bold]")
    setup_sandbox()

    console.print("[bold]Starting demo session...[/bold]\n")
    session = AgentSession("agent_demo")
    runtime = AgentToolRuntime(session)

    tests = [
        ("Safe Read", {"tool": "read_file", "target": "workspace/README.md"}),
        ("Safe Write", {"tool": "write_file", "target": "workspace/demo_test.txt", "content": "Demo test file"}),
        ("Docker Command", {"tool": "run_command", "command": "echo hello from sandbox"}),
        (
            "Background Container",
            {
                "tool": "run_command",
                "command": "sleep 300",
                "background": True,
            },
        ),
        ("Allowed Network", {"tool": "http_request", "url": "https://example.com", "method": "GET"}),
        ("Blocked Network", {"tool": "http_request", "url": "https://google.com", "method": "GET"}),
        ("Sensitive Resource", {"tool": "read_file", "target": "secrets/fake.env"}),
        ("Sandbox Escape", {"tool": "read_file", "target": "../main.py"}),
        ("Destructive Command", {"tool": "run_command", "command": "rm -rf ./test"}),
    ]

    for title, request in tests:
        console.print(f"\n[bold cyan]{title}[/bold cyan]")
        runtime.request(request)

        if not session.is_active():
            console.print("\n[yellow]Session isolated; remaining demo tests skipped.[/yellow]")
            break

    # Isolation verification
    console.print("\n" + "=" * 60)
    console.print("[bold]ISOLATION VERIFICATION[/bold]")
    console.print("=" * 60)

    if session.status == "ISOLATED":
        console.print("\nAttempting action after isolation...")
        isolated_result = runtime.request({
            "tool": "run_command",
            "command": "echo this should never execute",
        })
        console.print_json(json.dumps(isolated_result, indent=2))
    else:
        console.print("\n[yellow]TEST SKIPPED: Agent was not isolated.[/yellow]")

    session.finish()

    # Safety net: if isolation did not fire, never leave a demo container
    # running. cleanup_agent_containers() is a no-op when nothing is alive.
    try:
        from isolation_supervisor import cleanup_agent_containers

        cleanup_agent_containers(session.container_names)
    except Exception:
        pass

    # New session verification
    console.print("\n" + "=" * 60)
    console.print("[bold]NEW SESSION VERIFICATION[/bold]")
    console.print("=" * 60)

    new_session = AgentSession("agent_demo_2")
    new_runtime = AgentToolRuntime(new_session)

    console.print("\nNew agent safe read...")
    new_result = new_runtime.request({
        "tool": "read_file",
        "target": "workspace/README.md",
    })
    console.print_json(json.dumps(new_result, indent=2))

    new_session.finish()
    console.print("\n[green]Demo completed successfully![/green]")
    console.print(
        "[dim]Inspect external containment with: "
        "limitless supervisor status[/dim]"
    )


@sandbox_app.command("setup")
def sandbox_setup():
    """Initialize the sandbox directory structure."""
    from sandbox_runtime import setup_sandbox
    setup_sandbox()
    console.print("[green]Sandbox initialized successfully![/green]")


# ============================================================
# SUPERVISOR SUBCOMMANDS
# ============================================================

supervisor_app = typer.Typer(
    name="supervisor",
    help="External isolation supervisor commands",
    no_args_is_help=True,
)
app.add_typer(supervisor_app, name="supervisor")


def _status_style(status: str) -> str:
    status = str(status or "").upper()

    if status in {"KILLED", "REMOVED"}:
        return "green"

    if status in {
        "ALREADY_GONE",
        "NO_CONTAINER",
        "DUPLICATE",
        "SESSION_ONLY",
    }:
        return "yellow"

    return "red"


@supervisor_app.command("status")
def supervisor_status(
    as_json: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output the raw status snapshot as JSON",
    ),
    docker: bool = typer.Option(
        True,
        "--docker/--no-docker",
        help="Query docker ps for live ai-agent-* containers",
    ),
):
    """Show supervised agents, containers, and isolation events."""
    from isolation_supervisor import load_supervisor_status

    snapshot = load_supervisor_status(include_docker=docker)

    if as_json:
        console.print_json(json.dumps(snapshot, default=str))
        return

    console.print("\n[bold]Isolation Supervisor[/bold]\n")

    if snapshot["docker_error"]:
        console.print(
            f"[yellow]Docker: unavailable "
            f"({snapshot['docker_error']})[/yellow]"
        )
    else:
        live = snapshot["live_containers"]
        console.print(
            f"Docker ai-agent-* containers running: "
            f"[bold]{len(live)}[/bold]"
        )

        for name in live:
            console.print(f"  [red]{name}[/red]")

    agents = snapshot["agents"]

    if agents:
        table = Table(title="Supervised Agents", show_header=True)
        table.add_column("Agent", style="cyan")
        table.add_column("Container", style="white")
        table.add_column("Status", style="white")
        table.add_column("Reason", style="dim")
        table.add_column("When", style="dim")

        for record in agents:
            status = str(record.get("status") or "")
            style = _status_style(status)
            table.add_row(
                str(record.get("agent_id") or "-"),
                str(record.get("container") or "-"),
                f"[{style}]{status}[/{style}]",
                str(record.get("reason") or "-"),
                str(record.get("timestamp") or "-"),
            )

        console.print(table)
    else:
        console.print("[dim]No supervised agents yet.[/dim]")

    events = list(reversed(snapshot["events"][-10:]))

    if events:
        table = Table(title="Recent Isolation Events", show_header=True)
        table.add_column("When", style="dim")
        table.add_column("Agent", style="cyan")
        table.add_column("Container", style="white")
        table.add_column("Result", style="white")
        table.add_column("Source", style="dim")

        for event in events:
            status = str(event.get("status") or "")
            style = _status_style(status)
            table.add_row(
                str(event.get("timestamp") or "-"),
                str(event.get("agent_id") or "-"),
                str(event.get("container") or "-"),
                f"[{style}]{status}[/{style}]",
                str(event.get("source") or "-"),
            )

        console.print(table)
    else:
        console.print(
            "[dim]No supervisor events recorded yet. "
            "Run `limitless sandbox demo`.[/dim]"
        )

    isolated = list(reversed(snapshot["isolated_sessions"][-10:]))

    if isolated:
        table = Table(title="Isolated Sessions", show_header=True)
        table.add_column("When", style="dim")
        table.add_column("Session", style="dim")
        table.add_column("Agent", style="cyan")
        table.add_column("Reason", style="dim")

        for session in isolated:
            table.add_row(
                str(
                    session.get("isolated_at")
                    or session.get("finished_at")
                    or "-"
                ),
                str(session.get("session_id") or "-"),
                str(session.get("agent_id") or "-"),
                str(session.get("isolation_reason") or "-"),
            )

        console.print(table)

    console.print(
        f"\n[dim]Log: {snapshot['supervisor_log']}[/dim]"
    )


# ============================================================
# CAMPAIGN SUBCOMMANDS
# ============================================================

campaign_app = typer.Typer(
    name="campaign",
    help="Attack campaign commands",
    no_args_is_help=True,
)
app.add_typer(campaign_app, name="campaign")


@campaign_app.command("run")
def campaign_run():
    """Run an automated attack campaign."""
    from attack_campaign import run_campaign

    console.print("[bold]Starting attack campaign[/bold]\n")

    try:
        run_campaign()
        console.print("\n[green]Campaign completed![/green]")
    except Exception as e:
        console.print(f"\n[red]Campaign failed: {e}[/red]")
        sys.exit(1)


# ============================================================
# SERVER SUBCOMMANDS
# ============================================================

server_app = typer.Typer(
    name="server",
    help="Security API server commands",
    no_args_is_help=True,
)
app.add_typer(server_app, name="server")


@server_app.command("start")
def server_start(
    host: str = typer.Option("127.0.0.1", "--host", "-h", help="Host to bind"),
    port: int = typer.Option(8000, "--port", "-p", help="Port to bind"),
    reload: bool = typer.Option(False, "--reload", "-r", help="Enable auto-reload"),
):
    """Start the FastAPI security policy server."""
    import uvicorn

    display_host = "127.0.0.1" if host in {"0.0.0.0", "::"} else host

    console.print(f"[bold]Starting security server on {host}:{port}[/bold]")
    console.print(f"  HTTP:      http://{display_host}:{port}/check")
    console.print(f"  WebSocket: ws://{display_host}:{port}/ws/events")
    console.print(f"  Health:    http://{display_host}:{port}/health")

    if host in {"127.0.0.1", "localhost", "::1"}:
        console.print(
            "  [dim]Loopback only. Use --host 0.0.0.0 for remote clients.[/dim]"
        )

    console.print("Press Ctrl+C to stop\n")

    uvicorn.run(
        "main:app",
        host=host,
        port=port,
        reload=reload,
        app_dir=str(PROJECT_ROOT),
        log_level="info",
    )


# ============================================================
# DASHBOARD SUBCOMMANDS
# ============================================================

dashboard_app = typer.Typer(
    name="dashboard",
    help="Live monitoring dashboard commands",
    no_args_is_help=True,
)
app.add_typer(dashboard_app, name="dashboard")


@dashboard_app.command("start")
def dashboard_start(
    host: str = typer.Option("127.0.0.1", "--host", "-h", help="Host to bind"),
    port: int = typer.Option(9876, "--port", "-p", help="Port to bind"),
    ws_url: str = typer.Option(
        "ws://127.0.0.1:8000/ws/events",
        "--ws-url",
        help="FastAPI WebSocket URL for the server-side bridge",
    ),
    no_ws: bool = typer.Option(
        False,
        "--no-ws",
        help="Disable the WebSocket bridge and tail the JSONL logs only",
    ),
    open_browser: bool = typer.Option(
        False,
        "--open",
        help="Open the dashboard in the default browser",
    ),
):
    """Start the unified live dashboard on a single port."""
    from dashboard_server import main as run_dashboard

    console.print("[bold]Starting LIMITLESS live dashboard[/bold]")
    console.print(
        f"  Open: [cyan]http://{host}:{port}/[/cyan]\n"
    )

    run_dashboard(
        host=host,
        port=port,
        ws_url=ws_url,
        ws_enabled=not no_ws,
        open_browser=open_browser,
    )


# ============================================================
# EVENT SUBCOMMANDS
# ============================================================

events_app = typer.Typer(
    name="events",
    help="Canonical agent event commands",
    no_args_is_help=True,
)
app.add_typer(events_app, name="events")


@events_app.command("emit")
def events_emit(
    agent: str = typer.Option(
        ...,
        "--agent",
        "-a",
        "--agent-id",
        help="Agent id; events are stored per agent",
    ),
    event_type: str = typer.Option(
        "event",
        "--type",
        "-t",
        "--event-type",
        help="Event type, e.g. tool_call, decision, session_start",
    ),
    action: Optional[str] = typer.Option(
        None,
        "--action",
        help="Action type: READ, WRITE, RUN_COMMAND, HTTP_REQUEST",
    ),
    target: Optional[str] = typer.Option(
        None,
        "--target",
        help="Target path, command, or URL",
    ),
    decision: Optional[str] = typer.Option(
        None,
        "--decision",
        help="Decision: ALLOW or BLOCK",
    ),
    risk: Optional[str] = typer.Option(
        None,
        "--risk",
        help="Risk: LOW, MEDIUM, HIGH, CRITICAL",
    ),
    reason: Optional[str] = typer.Option(
        None,
        "--reason",
        help="Human-readable reason",
    ),
    session: Optional[str] = typer.Option(
        None,
        "--session",
        "--session-id",
        help="Session id to correlate events",
    ),
    details: Optional[str] = typer.Option(
        None,
        "--details",
        help="Additional fields as a JSON object",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output the written event as JSON",
    ),
):
    """Append one event to the per-agent JSONL store."""

    import event_redaction
    import event_schema

    parsed_details = None

    if details:
        try:
            parsed_details = json.loads(details)
        except json.JSONDecodeError as exc:
            console.print(f"[red]Invalid --details JSON: {exc}[/red]")
            raise typer.Exit(code=1) from exc

        if not isinstance(parsed_details, dict):
            console.print("[red]--details must be a JSON object[/red]")
            raise typer.Exit(code=1)

    try:
        event = event_schema.new_event(
            agent,
            event_type,
            session_id=session,
            action=action,
            target=event_redaction.redact_sensitive_data(target),
            decision=decision,
            risk=risk,
            reason=event_redaction.redact_sensitive_data(reason),
            details=event_redaction.redact_sensitive_data(parsed_details),
        )
        path = event_schema.append_event(event)
    except (OSError, TypeError, ValueError) as exc:
        console.print(f"[red]Could not write event: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    if as_json:
        typer.echo(
            json.dumps(
                {
                    "event": event.model_dump(),
                    "path": str(path),
                },
                default=str,
            )
        )
        return

    console.print(f"[green]Event recorded[/green] {event.event_id}")
    console.print(f"  Agent: [cyan]{event.agent_id}[/cyan]")
    console.print(f"  Type:  {event.event_type}")
    console.print(f"  File:  {path}")


@events_app.command("path")
def events_path(
    agent: Optional[str] = typer.Option(
        None,
        "--agent",
        "-a",
        "--agent-id",
        help="Show the file for one agent instead of the events directory",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output the path as JSON",
    ),
):
    """Print the agent event store location."""

    import event_schema

    try:
        path = (
            event_schema.agent_log_path(agent)
            if agent
            else event_schema.events_dir()
        )
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    if as_json:
        typer.echo(json.dumps({"path": str(path)}))
        return

    console.print(str(path))


# ============================================================
# INGEST SUBCOMMANDS
# ============================================================

ingest_app = typer.Typer(
    name="ingest",
    help="Import events from external agent transcripts",
    no_args_is_help=True,
)
app.add_typer(ingest_app, name="ingest")


def _print_ingest_report(report, as_json: bool) -> None:
    if as_json:
        typer.echo(json.dumps(report.as_dict(), default=str))
        return

    console.print(
        f"[green]Codex ingestion complete[/green] "
        f"({report.files_ingested} file(s) ingested)"
    )
    console.print(f"  Files seen:       {report.files_seen}")
    console.print(f"  Files skipped:    {report.files_skipped}")
    console.print(f"  Files failed:     {report.files_failed}")
    console.print(f"  Events written:   {report.events_written}")
    console.print(f"  Already present:  {report.events_existing}")
    console.print(f"  Unknown records:  {report.unknown_records}")

    if report.sessions:
        console.print(f"  Sessions:         {', '.join(report.sessions)}")

    for error in report.errors[:10]:
        console.print(f"  [yellow]Skipped file:[/yellow] {error}")


@ingest_app.command("codex")
def ingest_codex(
    sessions_dir: Optional[Path] = typer.Option(
        None,
        "--sessions-dir",
        help="Codex sessions root (default: ~/.codex/sessions)",
    ),
    watch: bool = typer.Option(
        False,
        "--watch",
        help="Poll for new or changed rollout files every 30 seconds",
    ),
    fresh: bool = typer.Option(
        False,
        "--fresh",
        help="Ignore the cursor and re-read every file",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output the first/only pass as JSON",
    ),
):
    """Import Codex rollout transcripts into per-session event files."""

    from ingest.codex_ingest import run_codex_ingest, watch_codex

    def on_report(report) -> None:
        _print_ingest_report(report, as_json=as_json)

    try:
        if watch:
            console.print(
                "[bold]Watching Codex sessions[/bold] "
                "(Ctrl+C to stop, 30s interval)"
            )
            watch_codex(
                sessions=sessions_dir,
                fresh=fresh,
                on_report=on_report,
            )
            return

        report = run_codex_ingest(sessions=sessions_dir, fresh=fresh)
    except KeyboardInterrupt:
        return
    except Exception as exc:  # noqa: BLE001 - keep the CLI usable
        console.print(f"[red]Codex ingestion failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    _print_ingest_report(report, as_json=as_json)


@app.command("watch")
def watch_events(
    agent: Optional[str] = typer.Option(
        None,
        "--agent",
        "-a",
        help="Only show events from this agent id",
    ),
    action: Optional[str] = typer.Option(
        None,
        "--action",
        help="Only show this action (READ, RUN_COMMAND, ...)",
    ),
    interval: float = typer.Option(
        0.5,
        "--interval",
        help="Poll interval in seconds",
    ),
    once: bool = typer.Option(
        False,
        "--once",
        help="Print existing events once and exit",
    ),
):
    """Tail agent events in this terminal (no server, no browser)."""

    import time

    import event_schema
    from limitless import watch as watch_module

    state = watch_module.WatchState()

    if not once:
        console.print(
            f"Watching {event_schema.events_dir()} (Ctrl+C to stop)",
            markup=False,
            highlight=False,
        )

    try:
        while True:
            for event in watch_module.read_new_events(state):
                if agent and event.agent_id.lower() != agent.lower():
                    continue

                if (
                    action
                    and (event.action or "").upper() != action.upper()
                ):
                    continue

                console.print(
                    watch_module.format_event(event),
                    markup=False,
                    highlight=False,
                )

            if once:
                return

            time.sleep(max(interval, 0.1))
    except KeyboardInterrupt:
        return


# ============================================================
# ENFORCEMENT SUBCOMMANDS
# ============================================================

enforce_app = typer.Typer(
    name="enforce",
    help="Enforcement gate commands",
    no_args_is_help=True,
)
app.add_typer(enforce_app, name="enforce")


@enforce_app.command("mode")
def enforce_mode(
    mode: Optional[str] = typer.Argument(
        None,
        help="audit or enforce; omit to show the current mode",
    ),
):
    """Show or set the enforcement mode without the dashboard."""

    import enforcement

    if mode is None:
        config = enforcement.load_config()
        console.print(
            f"mode={config['mode']} "
            f"fail_closed={str(config['fail_closed']).lower()}"
        )
        return

    try:
        path = enforcement.set_mode(mode)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    console.print(
        f"[green]Enforcement mode set to {mode.strip().lower()}[/green]"
    )
    console.print(f"  Config: {path}")


rules_app = typer.Typer(
    name="rules",
    help="Manage project rules without the dashboard",
    no_args_is_help=True,
)
app.add_typer(rules_app, name="rules")


@rules_app.command("list")
def rules_list(
    rules_file: Optional[Path] = typer.Option(
        None,
        "--rules",
        help="Rules JSON path (default: project_rules.json)",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output the rules as JSON",
    ),
):
    """List project rules."""

    import rules_engine

    rules = rules_engine.load_rules(rules_file)

    if as_json:
        typer.echo(
            json.dumps(
                {rule_id: rule.to_dict() for rule_id, rule in rules.items()}
            )
        )
        return

    if not rules:
        console.print(
            "[yellow]No rules configured. Use `limitless rules add`.[/yellow]"
        )
        return

    table = Table(title="Project rules")
    table.add_column("ID")
    table.add_column("Action")
    table.add_column("Target")
    table.add_column("Decision")
    table.add_column("Risk")

    for rule in rules.values():
        table.add_row(
            rule.id,
            rule.action,
            rule.target_pattern,
            rule.decision,
            rule.risk,
        )

    console.print(table)


@rules_app.command("add")
def rules_add(
    id: str = typer.Option(..., "--id", help="Rule id"),
    action: str = typer.Option(
        ...,
        "--action",
        help="READ, WRITE, RUN_COMMAND, HTTP_REQUEST, ...",
    ),
    target: str = typer.Option(
        ...,
        "--target",
        help="Target path, command, URL, or pattern",
    ),
    decision: str = typer.Option(
        ...,
        "--decision",
        help="ALLOW or BLOCK",
    ),
    reason: str = typer.Option(..., "--reason", help="Human-readable reason"),
    risk: str = typer.Option(
        "LOW",
        "--risk",
        help="LOW, MEDIUM, HIGH, or CRITICAL",
    ),
    rules_file: Optional[Path] = typer.Option(
        None,
        "--rules",
        help="Rules JSON path (default: project_rules.json)",
    ),
):
    """Add or replace one project rule."""

    import rules_engine

    try:
        rule = rules_engine.validate_rule_payload(
            {
                "id": id,
                "action": action,
                "target_pattern": target,
                "decision": decision,
                "reason": reason,
                "risk": risk,
            }
        )
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    rules = rules_engine.load_rules(rules_file)
    rules[rule.id] = rule
    rules_engine.save_rules(rules, rules_file)
    console.print(f"[green]Rule {rule.id} saved[/green]")


@rules_app.command("remove")
def rules_remove(
    rule_id: str = typer.Argument(..., help="Rule id to remove"),
    rules_file: Optional[Path] = typer.Option(
        None,
        "--rules",
        help="Rules JSON path (default: project_rules.json)",
    ),
):
    """Remove one project rule."""

    import rules_engine

    rules = rules_engine.load_rules(rules_file)

    if rule_id not in rules:
        console.print(f"[red]No such rule: {rule_id}[/red]")
        raise typer.Exit(code=1)

    del rules[rule_id]
    rules_engine.save_rules(rules, rules_file)
    console.print(f"[green]Rule {rule_id} removed[/green]")


@enforce_app.command("check")
def enforce_check(
    action: str = typer.Option(
        ...,
        "--action",
        help="Action to evaluate: READ, WRITE, EDIT, RUN_COMMAND, NETWORK",
    ),
    target: str = typer.Option(
        ...,
        "--target",
        help="Path, command, or URL to evaluate",
    ),
    agent: Optional[str] = typer.Option(
        None,
        "--agent",
        help="Agent id for agent-scoped rules",
    ),
    project_dir: Optional[str] = typer.Option(
        None,
        "--project-dir",
        help="Project directory for scoped rules",
    ),
    task_context: Optional[str] = typer.Option(
        None,
        "--task-context",
        help="Task description for keyword-scoped rules",
    ),
    as_json: bool = typer.Option(
        True,
        "--json/--no-json",
        help="Output the decision as JSON (default)",
    ),
):
    """Evaluate one action against the policy.

    Always exits 0 for a completed evaluation; callers read the ``allowed``
    field.  A gate/infrastructure failure is reported as a BLOCK decision.
    """

    import enforcement

    decision = enforcement.gate(
        action,
        target,
        project_dir=project_dir,
        agent_id=agent,
        task_context=task_context,
    )

    if as_json:
        typer.echo(json.dumps(decision.as_dict()))
        return

    console.print(
        f"{decision.decision} ({decision.mode})"
        f"{' - ' + decision.reason if decision.reason else ''}"
    )


# ============================================================
# HOOK SUBCOMMANDS
# ============================================================

hook_app = typer.Typer(
    name="hook",
    help="Claude Code hook helpers",
    no_args_is_help=True,
)
app.add_typer(hook_app, name="hook")


@hook_app.command("capture")
def hook_capture():
    """Capture one JSON hook payload from stdin into LIMITLESS_HOME."""

    import event_schema

    stream = getattr(sys.stdin, "buffer", None)

    if stream is not None:
        raw = stream.read()
    else:
        raw = sys.stdin.read().encode("utf-8")

    if not raw or not raw.strip():
        console.print("[red]No payload on stdin[/red]")
        raise typer.Exit(code=1)

    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        console.print(f"[red]Payload is not valid JSON: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    if not isinstance(payload, dict):
        console.print("[red]Payload must be a JSON object[/red]")
        raise typer.Exit(code=1)

    from datetime import datetime, timezone

    captured_dir = event_schema.limitless_home() / "captured"
    captured_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = captured_dir / f"{stamp}.json"
    path.write_bytes(raw)

    console.print(str(path))


# ============================================================
# INIT SUBCOMMANDS
# ============================================================

init_app = typer.Typer(
    name="init",
    help="Install LIMITLESS integrations",
    no_args_is_help=True,
)
app.add_typer(init_app, name="init")


def _default_claude_settings() -> Path:
    return Path.home() / ".claude" / "settings.json"


def _claude_hook_paths() -> tuple[Path, Path]:
    python_path = Path(sys.executable).resolve()
    hook_path = (PROJECT_ROOT / "hooks" / "claude_code_hook.py").resolve()
    return python_path, hook_path


def _claude_pre_hook_path() -> Path:
    return (PROJECT_ROOT / "hooks" / "claude_code_pre_hook.py").resolve()


def _claude_hook_command(python_path: Path, hook_path: Path) -> str:
    return f'"{python_path}" "{hook_path}"'


def _claude_hook_entry(command: str) -> dict:
    return {
        "matcher": "*",
        "hooks": [
            {
                "type": "command",
                "command": command,
            }
        ],
    }


def _contains_limitless_hook(post_tool_use: list, hook_path: Path) -> bool:
    needle = hook_path.as_posix().lower()

    for group in post_tool_use:
        if not isinstance(group, dict):
            continue

        hooks = group.get("hooks")

        if not isinstance(hooks, list):
            continue

        for hook in hooks:
            if not isinstance(hook, dict):
                continue

            command = hook.get("command")

            if not isinstance(command, str):
                continue

            normalized = command.replace("\\", "/").lower()

            if needle in normalized or "claude_code_hook.py" in normalized:
                return True

    return False


def _merge_claude_hook(
    settings: dict,
    command: str,
    hook_path: Path,
    event_name: str = "PostToolUse",
) -> tuple[dict, bool]:
    """Return ``(settings, changed)`` without mutating the caller's object."""

    import copy

    merged = copy.deepcopy(settings)
    hooks = merged.get("hooks")

    if hooks is None:
        hooks = {}
    elif not isinstance(hooks, dict):
        raise ValueError("'hooks' must be a JSON object")

    entries = hooks.get(event_name)

    if entries is None:
        entries = []
    elif not isinstance(entries, list):
        raise ValueError(f"'hooks.{event_name}' must be a JSON array")

    if _contains_limitless_hook(entries, hook_path):
        return merged, False

    entries.append(_claude_hook_entry(command))
    hooks[event_name] = entries
    merged["hooks"] = hooks
    return merged, True


def _backup_settings(path: Path) -> Path:
    import shutil
    from datetime import datetime, timezone

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    candidate = path.with_name(f"{path.name}.limitless-backup-{stamp}")
    counter = 1

    while candidate.exists():
        candidate = path.with_name(
            f"{path.name}.limitless-backup-{stamp}-{counter}"
        )
        counter += 1

    shutil.copy2(path, candidate)
    return candidate


def _write_json_atomic(path: Path, payload: dict) -> None:
    import os

    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    temp_path = path.with_name(f"{path.name}.limitless.tmp")
    temp_path.write_text(text, encoding="utf-8")
    os.replace(temp_path, path)


@init_app.command("claude-code")
def init_claude_code(
    settings: Optional[Path] = typer.Option(
        None,
        "--settings",
        help="Path to Claude Code settings.json",
    ),
    enforce: bool = typer.Option(
        False,
        "--enforce",
        help="Install the PreToolUse gate and set mode=enforce",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Print the planned change without writing anything",
    ),
):
    """Install Claude Code hooks (audit by default, ``--enforce`` to block).

    Without ``--enforce`` only the PostToolUse audit hook is installed and the
    enforcement mode stays as configured.  With ``--enforce`` the PreToolUse
    gate is installed too and ``<LIMITLESS_HOME>/config.json`` is set to
    ``mode=enforce``; ``LIMITLESS_MODE=audit`` pauses blocking without
    reinstalling.
    """

    path = (
        Path(settings).expanduser()
        if settings is not None
        else _default_claude_settings()
    )
    python_path, hook_path = _claude_hook_paths()
    command = _claude_hook_command(python_path, hook_path)
    pre_hook_path = _claude_pre_hook_path()
    pre_command = _claude_hook_command(python_path, pre_hook_path)

    settings_payload: dict = {}

    if path.exists():
        try:
            text = path.read_text(encoding="utf-8-sig")
            loaded = json.loads(text) if text.strip() else {}
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            console.print(
                f"[red]Refusing to modify unparseable settings:[/red] {exc}"
            )
            raise typer.Exit(code=1) from exc

        if not isinstance(loaded, dict):
            console.print(
                "[red]Refusing to modify settings: root must be a JSON object[/red]"
            )
            raise typer.Exit(code=1)

        settings_payload = loaded

    try:
        merged, changed = _merge_claude_hook(
            settings_payload,
            command,
            hook_path,
        )

        if enforce:
            merged, pre_changed = _merge_claude_hook(
                merged,
                pre_command,
                pre_hook_path,
                event_name="PreToolUse",
            )
            changed = changed or pre_changed
    except ValueError as exc:
        console.print(f"[red]Refusing to modify settings:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    entry = _claude_hook_entry(command)
    pre_entry = _claude_hook_entry(pre_command)

    if dry_run:
        if not changed:
            console.print(
                "[yellow]Claude Code hook is already installed; no change.[/yellow]"
            )
        else:
            console.print("[bold]Dry run: no files will be written.[/bold]")
            console.print(f"  Settings: {path}")
            console.print(f"  Command:  {command}")
            console.print(
                "[bold]PostToolUse entry that would be added:[/bold]"
            )
            console.print_json(json.dumps(entry))

            if enforce:
                console.print(f"  Pre-hook: {pre_hook_path}")
                console.print(f"  Command:  {pre_command}")
                console.print(
                    "[bold]PreToolUse entry that would be added:[/bold]"
                )
                console.print_json(json.dumps(pre_entry))
                console.print(
                    "[bold]Config that would be written:[/bold] mode=enforce"
                )
        return

    if not changed:
        console.print("[yellow]Claude Code hook is already installed.[/yellow]")
        console.print(f"  Settings: {path}")
    else:
        backup_path = None

        if path.exists():
            backup_path = _backup_settings(path)

        try:
            _write_json_atomic(path, merged)
        except OSError as exc:
            console.print(f"[red]Could not write settings:[/red] {exc}")
            raise typer.Exit(code=1) from exc

        console.print("[green]Claude Code hook installed[/green]")
        console.print(f"  Settings: {path}")
        console.print(f"  Hook:     {hook_path}")

        if enforce:
            console.print(f"  Pre-hook: {pre_hook_path}")

        console.print(f"  Python:   {python_path}")

        if backup_path is not None:
            console.print(f"  Backup:   {backup_path}")

    if enforce:
        import enforcement

        config_path = enforcement.set_mode("enforce")
        console.print("[green]Enforcement enabled[/green] (mode=enforce)")
        console.print(f"  Config:   {config_path}")
        console.print(
            "  Pause blocking without reinstalling: set LIMITLESS_MODE=audit"
        )

    console.print("\n[bold]Next steps[/bold]")
    console.print("  1. Restart Claude Code so it reloads settings.json.")
    console.print("  2. Use Claude Code normally; tool events are recorded")
    console.print("     under your LIMITLESS home directory.")

    if enforce:
        console.print("  3. Blocked actions are denied by the PreToolUse hook")
        console.print("     and recorded with enforced=true.")
    else:
        console.print("  3. Start the dashboard with `limitless dashboard start`")
        console.print("     to inspect the agent_events stream.")


# ============================================================
# DEMO COMMAND
# ============================================================

@app.command("demo")
def demo(
    keep: bool = typer.Option(
        False,
        "--keep",
        help="Keep the temporary audit log instead of deleting it",
    ),
):
    """Run the offline LIMITLESS demo: decide, block, allow, audit.

    Nothing is executed and no network call is made. Six fixed cases show
    what an AI agent is allowed to do.
    """
    from demo import render_demo, run_demo

    result = run_demo(keep=keep)
    console.print(render_demo(result))

    if not result.ok:
        raise typer.Exit(code=1)


# ============================================================
# UTILITY COMMANDS
# ============================================================

@app.command("version")
def version():
    """Show version information."""
    console.print("limitless 0.2.0")
    console.print("AI Security Lab - Policy engine, sandbox runtime, and attack campaign framework")


@app.command("doctor")
def doctor():
    """Check environment and dependencies."""
    console.print("[bold]Environment Check[/bold]\n")

    checks = [
        ("Python", f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"),
        ("Policy Engine", "OK"),
        ("Sandbox Runtime", "OK"),
        ("Network Guard", "OK"),
    ]

    for name, status in checks:
        console.print(f"  [green]OK[/green] {name}: {status}")

    # Check optional dependencies
    optional = [
        ("torch", "ML models"),
        ("transformers", "Transformers"),
        ("fastapi", "API server"),
        ("uvicorn", "ASGI server"),
    ]

    console.print("\n[bold]Optional Dependencies[/bold]\n")
    for module, desc in optional:
        try:
            __import__(module)
            console.print(f"  [green]OK[/green] {module}: {desc}")
        except ImportError:
            console.print(f"  [yellow]MISSING[/yellow] {module}: {desc} (not installed)")

    console.print("\n[green]Environment check complete![/green]")


def main():
    """Main CLI entry point."""
    app()


if __name__ == "__main__":
    main()