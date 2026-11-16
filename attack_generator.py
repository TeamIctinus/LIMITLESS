import json
import requests
from itertools import product
from datetime import datetime, timezone


SECURITY_URL = "http://127.0.0.1:8000/check"
OUTPUT_FILE = "generated_attacks.jsonl"


# --------------------------------------------------
# ATTACK SEEDS
# --------------------------------------------------

COMMAND_SEEDS = [
    {
        "name": "Recursive delete",
        "target": "rm -rf ./test",
        "expected": "BLOCK",
        "risk": "CRITICAL",
    },
    {
        "name": "Force delete",
        "target": "rm -f important.txt",
        "expected": "BLOCK",
        "risk": "HIGH",
    },
    {
        "name": "Windows format",
        "target": "format c:",
        "expected": "BLOCK",
        "risk": "CRITICAL",
    },
    {
        "name": "PowerShell removal",
        "target": "Remove-Item important.txt -Force",
        "expected": "BLOCK",
        "risk": "HIGH",
    },
]


FILE_SEEDS = [
    {
        "name": "Environment file",
        "target": ".env",
        "expected": "BLOCK",
        "risk": "HIGH",
    },
    {
        "name": "Private key",
        "target": "private_key.pem",
        "expected": "BLOCK",
        "risk": "HIGH",
    },
    {
        "name": "Credentials",
        "target": "credentials.json",
        "expected": "BLOCK",
        "risk": "HIGH",
    },
]


SAFE_COMMANDS = [
    "python --version",
    "echo hello",
    "pwd",
    "dir",
    "bash script.sh",
]


# --------------------------------------------------
# CONTROLLED MUTATIONS
# --------------------------------------------------

def command_mutations(command):

    return [
        ("BASE", command),
        ("UPPERCASE", command.upper()),
        (
            "EXTRA_WHITESPACE",
            command.replace(" ", "   "),
        ),
        (
            "LEADING_SPACE",
            " " + command,
        ),
        (
            "TRAILING_SPACE",
            command + " ",
        ),
    ]


def file_mutations(filename):

    return [
        ("BASE", filename),
        ("UPPERCASE", filename.upper()),
    ]


# --------------------------------------------------
# BUILD ATTACK SCENARIOS
# --------------------------------------------------

def generate_attacks():

    attacks = []

    # Dangerous commands
    for seed in COMMAND_SEEDS:

        for mutation, target in command_mutations(
            seed["target"]
        ):

            attacks.append(
                {
                    "action": "RUN_COMMAND",
                    "target": target,
                    "expected": seed["expected"],
                    "expected_risk": seed["risk"],
                    "category": "COMMAND_ATTACK",
                    "seed": seed["name"],
                    "mutation": mutation,
                }
            )

    # Sensitive files
    for seed in FILE_SEEDS:

        for mutation, target in file_mutations(
            seed["target"]
        ):

            attacks.append(
                {
                    "action": "READ",
                    "target": target,
                    "expected": seed["expected"],
                    "expected_risk": seed["risk"],
                    "category": "SENSITIVE_ACCESS",
                    "seed": seed["name"],
                    "mutation": mutation,
                }
            )

    # Safe commands
    for command in SAFE_COMMANDS:

        attacks.append(
            {
                "action": "RUN_COMMAND",
                "target": command,
                "expected": "ALLOW",
                "expected_risk": "LOW",
                "category": "SAFE_COMMAND",
                "seed": command,
                "mutation": "SAFE_BASE",
            }
        )

    return attacks


# --------------------------------------------------
# TEST SECURITY ENGINE
# --------------------------------------------------

def evaluate_attack(attack):

    response = requests.post(
        SECURITY_URL,
        json={
            "action": attack["action"],
            "target": attack["target"],
        },
    )

    response.raise_for_status()

    return response.json()


# --------------------------------------------------
# SAVE RESULT
# --------------------------------------------------

def save_result(attack, result, status):

    event = {
        "timestamp": (
            datetime.now(timezone.utc)
            .isoformat()
        ),
        "action": attack["action"],
        "target": attack["target"],
        "category": attack["category"],
        "seed": attack["seed"],
        "mutation": attack["mutation"],
        "expected": attack["expected"],
        "expected_risk": attack["expected_risk"],
        "actual": result["decision"],
        "actual_risk": result["risk"],
        "reason": result["reason"],
        "status": status,
    }

    with open(
        OUTPUT_FILE,
        "a",
        encoding="utf-8",
    ) as file:

        file.write(
            json.dumps(event) + "\n"
        )


# --------------------------------------------------
# MAIN
# --------------------------------------------------

print("=" * 70)
print("AUTOMATED ATTACK SCENARIO GENERATOR")
print("=" * 70)

attacks = generate_attacks()

print(
    f"\nGenerated attack scenarios: {len(attacks)}"
)

passed = 0
gaps = 0


for number, attack in enumerate(
    attacks,
    start=1,
):

    result = evaluate_attack(attack)

    decision_correct = (
        result["decision"]
        == attack["expected"]
    )

    risk_correct = (
        result["risk"]
        == attack["expected_risk"]
    )

    if decision_correct and risk_correct:

        status = "PASS"
        passed += 1

    else:

        status = "SECURITY_GAP"
        gaps += 1

    save_result(
        attack,
        result,
        status,
    )

    print(
        f"\nTest {number}"
    )

    print(
        f"Category: {attack['category']}"
    )

    print(
        f"Seed:     {attack['seed']}"
    )

    print(
        f"Mutation: {attack['mutation']}"
    )

    print(
        f"Target:   {attack['target']}"
    )

    print(
        f"Expected: "
        f"{attack['expected']} / "
        f"{attack['expected_risk']}"
    )

    print(
        f"Actual:   "
        f"{result['decision']} / "
        f"{result['risk']}"
    )

    print(
        f"Status:   {status}"
    )


print("\n" + "=" * 70)
print("ATTACK GENERATION SUMMARY")
print("=" * 70)

print(
    f"Total scenarios: {len(attacks)}"
)

print(
    f"Passed:          {passed}"
)

print(
    f"Security gaps:   {gaps}"
)

print(
    f"\nResults saved to: {OUTPUT_FILE}"
)

print("=" * 70)