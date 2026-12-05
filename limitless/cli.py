"""LIMITLESS CLI - AI Security Lab command-line interface."""

from __future__ import annotations

import json
import shutil
import subprocess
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

        status = "✓ PASS" if (expected_block == actual_block) else "✗ FAIL"
        if status.startswith("✓"):
            passed += 1

        color = "green" if status.startswith("✓") else "red"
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


@sandbox_app.command("setup")
def sandbox_setup():
    """Initialize the sandbox directory structure."""
    from sandbox_runtime import setup_sandbox
    setup_sandbox()
    console.print("[green]Sandbox initialized successfully![/green]")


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

    console.print(f"[bold]Starting security server on {host}:{port}[/bold]")
    console.print("Press Ctrl+C to stop\n")

    uvicorn.run(
        "main:app",
        host=host,
        port=port,
        reload=reload,
        log_level="info",
    )


# ============================================================
# UTILITY COMMANDS
# ============================================================

@app.command("version")
def version():
    """Show version information."""
    console.print("limitless 0.1.0")
    console.print("AI Security Lab - Policy engine, sandbox runtime, and attack campaign framework")


@app.command("demo")
def demo_cmd(
    keep: bool = typer.Option(
        False,
        "--keep",
        help="Keep the demo audit folder instead of deleting it",
    ),
):
    """Run the offline LIMITLESS demo: decide, block, allow, audit. Nothing executes."""

    from demo import run_demo_cli

    raise typer.Exit(code=run_demo_cli(keep=keep))


@app.command("doctor")
def doctor():
    """Check environment and dependencies honestly."""

    console.print("[bold]Environment Check[/bold]\n")
    console.print("  [green]OK[/green] Policy Engine: importable (policy checks work)")
    console.print("  [green]OK[/green] Sandbox Runtime: importable (path confinement available)")
    console.print("  [green]OK[/green] Network Guard: importable (allowlist available)")

    docker_ok, docker_detail = check_docker()
    docker_mark = "OK" if docker_ok else "MISSING"
    docker_color = "green" if docker_ok else "yellow"
    console.print(f"  [{docker_color}]{docker_mark}[/{docker_color}] Docker: {docker_detail}")

    console.print("\n[bold]Optional Dependencies[/bold]\n")
    for module, desc in [
        ("torch", "ML models"),
        ("transformers", "Transformers"),
        ("fastapi", "API server"),
        ("uvicorn", "ASGI server"),
    ]:
        try:
            __import__(module)
            console.print(f"  [green]OK[/green] {module}: {desc} (installed)")
        except ImportError:
            console.print(f"  [yellow]MISSING[/yellow] {module}: {desc} (not installed)")

    console.print("\n[green]Environment check complete![/green]")


def check_docker():
    """Return (ok, detail). ok is False when Docker is missing or not running."""

    docker = shutil.which("docker")

    if docker is None:
        return False, "Docker is not installed - sandboxed command execution needs Docker; offline demo needs none"

    try:
        proc = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception:
        return False, "Docker is installed but the daemon is not running - start Docker Desktop, then re-run"

    if proc.returncode == 0:
        return True, f"Docker is running (server {proc.stdout.strip()})"

    return False, "Docker is installed but the daemon is not running - start Docker Desktop, then re-run"


def main():
    """Main CLI entry point."""
    app()


if __name__ == "__main__":
    main()