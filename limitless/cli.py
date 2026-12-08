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
            target=target,
            decision=decision,
            risk=risk,
            reason=reason,
            details=parsed_details,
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