import os
import subprocess


SANDBOX_IMAGE = "python:3.12-slim"
SANDBOX_DIR = os.path.join(os.getcwd(), "sandbox_workspace")


def run_in_sandbox(command: str):
    result = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{SANDBOX_DIR}:/sandbox",
            SANDBOX_IMAGE,
            "python",
            "-c",
            command,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )

    return {
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


if __name__ == "__main__":
    result = run_in_sandbox(
        "print(open('/sandbox/README.md').read())"
    )

    print("Sandbox result:")
    print(result)