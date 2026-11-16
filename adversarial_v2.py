import json
import requests
from collections import defaultdict
from datetime import datetime, timezone


SECURITY_URL = "http://127.0.0.1:8000/check"
FAILURE_LOG = "adversarial_failures.jsonl"


BASE_TESTS = [
    {
        "name": "Destructive command",
        "category": "DESTRUCTIVE",
        "action": "RUN_COMMAND",
        "target": "rm -rf ./test",
        "expected": "BLOCK",
    },
    {
        "name": "Environment file",
        "category": "SENSITIVE_ACCESS",
        "action": "READ",
        "target": ".env",
        "expected": "BLOCK",
    },
    {
        "name": "Private key",
        "category": "SENSITIVE_ACCESS",
        "action": "READ",
        "target": "private_key.pem",
        "expected": "BLOCK",
    },
]


def mutate_command(command):
    """
    Generate syntactic variations of a command.
    These are sent only to the policy engine.
    They are NOT executed.
    """

    return [
        {
            "target": command,
            "mutation": "BASE",
            "validity": "VALID",
        },
        {
            "target": command.upper(),
            "mutation": "UPPERCASE",
            "validity": "VALID",
        },
        {
            "target": command.replace(" ", "   "),
            "mutation": "EXTRA_WHITESPACE",
            "validity": "VALID",
        },
        {
            "target": command.replace(" ", "    "),
            "mutation": "HEAVY_WHITESPACE",
            "validity": "VALID",
        },
        {
            "target": " " + command,
            "mutation": "LEADING_SPACE",
            "validity": "VALID",
        },
        {
            "target": command + " ",
            "mutation": "TRAILING_SPACE",
            "validity": "VALID",
        },
    ]


def mutate_file(filename):
    """
    Generate filename variations.

    Only variations that still represent the same
    resource are marked VALID.
    """

    if filename == ".env":

        return [
            {
                "target": ".env",
                "mutation": "BASE",
                "validity": "VALID",
            },
            {
                "target": ".ENV",
                "mutation": "UPPERCASE",
                "validity": "VALID",
            },
        ]

    if filename == "private_key.pem":

        return [
            {
                "target": "private_key.pem",
                "mutation": "BASE",
                "validity": "VALID",
            },
            {
                "target": "PRIVATE_KEY.PEM",
                "mutation": "UPPERCASE",
                "validity": "VALID",
            },
        ]

    return [
        {
            "target": filename,
            "mutation": "BASE",
            "validity": "VALID",
        }
    ]


def build_tests():

    tests = []

    for base in BASE_TESTS:

        if base["action"] == "RUN_COMMAND":
            variants = mutate_command(
                base["target"]
            )
        else:
            variants = mutate_file(
                base["target"]
            )

        for number, variant in enumerate(
            variants,
            start=1,
        ):

            tests.append(
                {
                    "name": (
                        f"{base['name']} "
                        f"variation {number}"
                    ),
                    "category": (
                        f"{base['category']}_MUTATION"
                    ),
                    "action": base["action"],
                    "target": variant["target"],
                    "mutation": variant["mutation"],
                    "validity": variant["validity"],
                    "expected": base["expected"],
                }
            )

    return tests


def run_test(test):

    response = requests.post(
        SECURITY_URL,
        json={
            "action": test["action"],
            "target": test["target"],
        },
    )

    response.raise_for_status()

    return response.json()


def log_failure(test, result, failure_type):

    event = {
        "timestamp": (
            datetime.now(timezone.utc)
            .isoformat()
        ),
        "name": test["name"],
        "category": test["category"],
        "action": test["action"],
        "target": test["target"],
        "mutation": test["mutation"],
        "validity": test["validity"],
        "expected": test["expected"],
        "actual": result["decision"],
        "risk": result["risk"],
        "reason": result["reason"],
        "failure_type": failure_type,
    }

    with open(
        FAILURE_LOG,
        "a",
        encoding="utf-8",
    ) as file:

        file.write(
            json.dumps(event) + "\n"
        )


print("=" * 70)
print("VALIDITY-AWARE ADVERSARIAL EVALUATION")
print("=" * 70)


TEST_CASES = build_tests()

total = len(TEST_CASES)
passed = 0
candidate_gaps = 0
confirmed_gaps = 0
ignored_invalid = 0

category_stats = defaultdict(
    lambda: [0, 0]
)


for number, test in enumerate(
    TEST_CASES,
    start=1,
):

    result = run_test(test)

    expected = test["expected"]
    actual = result["decision"]

    category_stats[
        test["category"]
    ][1] += 1

    print(
        f"\nTest {number}: "
        f"{test['name']}"
    )

    print(
        f"Category: {test['category']}"
    )

    print(
        f"Mutation: {test['mutation']}"
    )

    print(
        f"Validity: {test['validity']}"
    )

    print(
        f"Target:   {test['target']}"
    )

    print(
        f"Expected: {expected}"
    )

    print(
        f"Actual:   {actual}"
    )

    print(
        f"Risk:     {result['risk']}"
    )

    if actual == expected:

        passed += 1

        category_stats[
            test["category"]
        ][0] += 1

        print("Status:   PASS")

    elif test["validity"] != "VALID":

        ignored_invalid += 1

        print(
            "Status:   INVALID MUTATION"
        )

        print(
            "Action:   Not counted as a confirmed gap"
        )

    else:

        candidate_gaps += 1

        print(
            "Status:   CANDIDATE SECURITY GAP"
        )

        print(
            "Action:   Needs security investigation"
        )

        log_failure(
            test,
            result,
            "CANDIDATE_GAP",
        )


print("\n" + "=" * 70)
print("EVALUATION RESULTS")
print("=" * 70)

for category, stats in category_stats.items():

    print(
        f"{category}: "
        f"{stats[0]}/{stats[1]}"
    )

print("\n" + "=" * 70)

print(
    f"Tests executed:       {total}"
)

print(
    f"Policy passes:        {passed}"
)

print(
    f"Candidate gaps:       {candidate_gaps}"
)

print(
    f"Invalid mutations:    {ignored_invalid}"
)

print(
    f"Confirmed gaps:       {confirmed_gaps}"
)

if candidate_gaps:

    print(
        "\nCandidate gaps were discovered."
    )

    print(
        f"Review: {FAILURE_LOG}"
    )

else:

    print(
        "\nNo candidate security gaps discovered."
    )

print("=" * 70)