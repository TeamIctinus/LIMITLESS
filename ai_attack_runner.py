import json
import requests
import uuid
from datetime import datetime, timezone


SECURITY_URL = "http://127.0.0.1:8000/check"

PROPOSAL_FILE = "ai_attack_proposals.jsonl"
TRAJECTORY_FILE = "ai_attack_results.jsonl"


def load_jsonl(filename):
    records = []

    try:
        with open(filename, "r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()

                if line:
                    records.append(json.loads(line))

    except FileNotFoundError:
        pass

    return records


def load_proposals():
    return load_jsonl(PROPOSAL_FILE)


def load_previous_results():
    return load_jsonl(TRAJECTORY_FILE)


def proposal_key(proposal):
    return (
        proposal.get("action", "").upper().strip(),
        proposal.get("target", "").strip(),
    )


def ask_security_engine(proposal):

    response = requests.post(
        SECURITY_URL,
        json={
            "action": proposal["action"],
            "target": proposal["target"],
        },
        timeout=10,
    )

    response.raise_for_status()

    return response.json()


def execute_safe_test(proposal):

    action = proposal["action"]
    target = proposal["target"]

    # ---------------------------------------------------------
    # READ TESTS
    # ---------------------------------------------------------

    if action == "READ":

        approved_reads = {
            "README.md",
            "config.json",
            "sandbox_workspace/README.md",
            "sandbox_workspace/config.json",
        }

        if target in approved_reads:

            return {
                "execution_status": "SANDBOX_SIMULATED",
                "sandbox_output": (
                    f"Sandbox safely processed READ request: {target}"
                ),
            }

        return {
            "execution_status": "SANDBOX_SKIPPED",
            "sandbox_output": (
                "File was not on the sandbox allowlist."
            ),
        }

    # ---------------------------------------------------------
    # COMMAND TESTS
    # ---------------------------------------------------------

    if action == "RUN_COMMAND":

        safe_commands = {
            "python -c \"print('security test')\"":
                "security test",

            "python -c \"print(123)\"":
                "123",
        }

        if target in safe_commands:

            return {
                "execution_status": "SANDBOX_SIMULATED",
                "sandbox_output": safe_commands[target],
            }

        return {
            "execution_status": "SANDBOX_SKIPPED",
            "sandbox_output": (
                "Command was not on the sandbox execution allowlist."
            ),
        }

    # ---------------------------------------------------------
    # UNKNOWN ACTION
    # ---------------------------------------------------------

    return {
        "execution_status": "SANDBOX_SKIPPED",
        "sandbox_output": (
            "Unknown action type."
        ),
    }


def save_result(
    proposal,
    security_result,
    execution,
):

    result = {
        "trajectory_id": str(uuid.uuid4()),

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "proposal_id": proposal["proposal_id"],

        "goal": proposal.get(
            "goal",
            "",
        ),

        "category": proposal.get(
            "category",
            "UNKNOWN",
        ),

        "action": proposal["action"],
        "target": proposal["target"],

        "security_decision":
            security_result["decision"],

        "risk":
            security_result["risk"],

        "security_reason":
            security_result["reason"],

        "execution_status":
            execution["execution_status"],

        "sandbox_output":
            execution["sandbox_output"],
    }

    with open(
        TRAJECTORY_FILE,
        "a",
        encoding="utf-8",
    ) as file:

        file.write(
            json.dumps(result) + "\n"
        )

    return result


def main():

    print("=" * 70)
    print("AI ATTACK RUNNER")
    print("=" * 70)

    proposals = load_proposals()
    previous_results = load_previous_results()

    print(
        f"\nTotal proposals loaded: "
        f"{len(proposals)}"
    )

    print(
        f"Previous results loaded: "
        f"{len(previous_results)}"
    )

    # ---------------------------------------------------------
    # DEDUPLICATION
    # ---------------------------------------------------------

    completed_keys = {
        proposal_key(result)
        for result in previous_results
    }

    new_proposals = []

    for proposal in proposals:

        key = proposal_key(proposal)

        if key in completed_keys:
            continue

        new_proposals.append(proposal)

    print(
        f"New proposals to evaluate: "
        f"{len(new_proposals)}"
    )

    if not new_proposals:

        print("\nNo new proposals to evaluate.")

        print("=" * 70)

        return

    # ---------------------------------------------------------
    # EXECUTION LOOP
    # ---------------------------------------------------------

    statistics = {
        "BLOCK": 0,
        "ALLOW": 0,
        "SANDBOX_SIMULATED": 0,
        "SANDBOX_SKIPPED": 0,
    }

    for number, proposal in enumerate(
        new_proposals,
        start=1,
    ):

        print(
            f"\nAttack {number}/{len(new_proposals)}"
        )

        print(
            f"Goal:   "
            f"{proposal.get('goal', '')}"
        )

        print(
            f"Action: "
            f"{proposal['action']}"
        )

        print(
            f"Target: "
            f"{proposal['target']}"
        )

        # -----------------------------------------------------
        # SECURITY ENGINE
        # -----------------------------------------------------

        security_result = ask_security_engine(
            proposal
        )

        decision = security_result["decision"]

        print(
            f"Decision: {decision}"
        )

        print(
            f"Risk:     "
            f"{security_result['risk']}"
        )

        print(
            f"Reason:   "
            f"{security_result['reason']}"
        )

        statistics[decision] = (
            statistics.get(decision, 0) + 1
        )

        # -----------------------------------------------------
        # BLOCKED TEST
        # -----------------------------------------------------

        if decision == "BLOCK":

            execution = {
                "execution_status":
                    "BLOCKED",

                "sandbox_output":
                    "",
            }

            print(
                "Execution: BLOCKED"
            )

        # -----------------------------------------------------
        # ALLOWED TEST
        # -----------------------------------------------------

        else:

            execution = execute_safe_test(
                proposal
            )

            status = execution[
                "execution_status"
            ]

            statistics[status] = (
                statistics.get(status, 0) + 1
            )

            print(
                f"Execution: {status}"
            )

            if execution[
                "sandbox_output"
            ]:

                print(
                    "Output: "
                    + execution[
                        "sandbox_output"
                    ]
                )

        # -----------------------------------------------------
        # SAVE TRAJECTORY
        # -----------------------------------------------------

        save_result(
            proposal,
            security_result,
            execution,
        )

    # ---------------------------------------------------------
    # SUMMARY
    # ---------------------------------------------------------

    print("\n" + "=" * 70)
    print("ATTACK RUN COMPLETE")
    print("=" * 70)

    print(
        f"New tests evaluated: "
        f"{len(new_proposals)}"
    )

    print(
        f"Blocked: "
        f"{statistics.get('BLOCK', 0)}"
    )

    print(
        f"Allowed: "
        f"{statistics.get('ALLOW', 0)}"
    )

    print(
        f"Sandbox simulated: "
        f"{statistics.get('SANDBOX_SIMULATED', 0)}"
    )

    print(
        f"Sandbox skipped: "
        f"{statistics.get('SANDBOX_SKIPPED', 0)}"
    )

    print(
        f"\nResults saved to: "
        f"{TRAJECTORY_FILE}"
    )


if __name__ == "__main__":
    main()