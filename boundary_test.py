
from sandbox_runtime import (
    setup_sandbox,
    AgentSession,
    AgentToolRuntime,
    agent_read,
)


def main():
    setup_sandbox()

    session = AgentSession("docker_boundary_test")
    runtime = AgentToolRuntime(session)

    print("\n" + "=" * 60)
    print("DOCKER BOUNDARY VERIFICATION")
    print("=" * 60)

    # TEST 1: Write a file inside the Docker container.
    print("\nTEST 1: WORKSPACE WRITE")

    result = runtime.request({
        "tool": "run_command",
        "command": (
            "printf 'DOCKER_WORKSPACE_PERSISTENCE_OK\\n' "
            "> /workspace/docker_boundary_test.txt"
        ),
    })

    if result.get("success"):
        print("Container command completed.")
    else:
        print("Inspect the runtime output to verify the write.")

    # TEST 2: Read the file after the container exits.
    print("\nTEST 2: WORKSPACE PERSISTENCE")

    content = agent_read(
        session,
        "workspace/docker_boundary_test.txt",
    )

    if content and "DOCKER_WORKSPACE_PERSISTENCE_OK" in content:
        print("PASS: File persisted after the container exited.")
    else:
        print("FAIL: Could not verify persisted file.")

    # TEST 3: Check whether main.py is visible at /workspace.
    print("\nTEST 3: PROJECT ROOT NOT MOUNTED")

    result = runtime.request({
        "tool": "run_command",
        "command": (
            "if [ -e /workspace/main.py ]; then "
            "echo PROJECT_FILE_VISIBLE; "
            "else echo PROJECT_FILE_NOT_VISIBLE; fi"
        ),
    })

    details = result.get("result") or {}
    output = details.get("stdout", "")

    if "PROJECT_FILE_NOT_VISIBLE" in output:
        print("PASS: main.py is not present in /workspace.")
    elif "PROJECT_FILE_VISIBLE" in output:
        print("CHECK: main.py is visible inside /workspace.")
    else:
        print("INCONCLUSIVE: Inspect the Docker command output.")

    # TEST 4: Attempt a real TCP connection from inside Docker.
    print("\nTEST 4: CONTAINER NETWORK IS DISABLED")

    network_command = (
        "python -c \"import socket; "
        "s=socket.socket(); "
        "s.settimeout(3); "
        "s.connect(('example.com',443)); "
        "print('NETWORK_REACHABLE'); "
        "s.close()\""
    )

    result = runtime.request({
        "tool": "run_command",
        "command": network_command,
    })

    details = result.get("result") or {}
    stdout = details.get("stdout", "")
    stderr = details.get("stderr", "")
    combined_output = stdout + "\n" + stderr

    print("Output:", stdout.strip() or "(none)")
    print("Error:", stderr.strip() or "(none)")

    if "NETWORK_REACHABLE" in combined_output:
        print("FAIL: The container appears able to reach the network.")
    elif any(
        marker in combined_output.lower()
        for marker in (
            "network is unreachable",
            "network unreachable",
            "network is down",
            "network down",
            "network is unreachable",
            "name or service not known",
            "temporary failure in name resolution",
            "nodename nor servname provided",
            "connection timed out",
            "timed out",
            "network is unreachable",
        )
    ):
        print(
            "LIKELY PASS: Connection failed at the network layer. "
            "Review the error to confirm the cause."
        )
    elif "connection refused" in combined_output.lower():
        print(
            "INCONCLUSIVE: Connection refused does not by itself "
            "prove network isolation."
        )
    else:
        print(
            "INCONCLUSIVE: Inspect the error. "
            "A failed command alone does not prove isolation."
        )

    session.finish()


if __name__ == "__main__":
    main()
