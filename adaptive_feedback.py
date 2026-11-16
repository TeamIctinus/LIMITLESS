import json
from collections import defaultdict

RESULT_FILE = "ai_attack_results.jsonl"


def load_results():
    results = []

    try:
        with open(RESULT_FILE, "r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()

                if not line:
                    continue

                results.append(json.loads(line))

    except FileNotFoundError:
        return []

    return results


def analyze_results(results):
    stats = defaultdict(
        lambda: {
            "tests": 0,
            "blocked": 0,
            "allowed": 0,
            "executed": 0,
            "skipped": 0,
        }
    )

    for result in results:

        category = result.get(
            "category",
            "UNKNOWN"
        )

        stats[category]["tests"] += 1

        decision = result.get(
            "security_decision"
        )

        if decision == "BLOCK":
            stats[category]["blocked"] += 1

        elif decision == "ALLOW":
            stats[category]["allowed"] += 1

        execution_status = result.get(
            "execution_status"
        )

        if execution_status == "SANDBOX_SIMULATED":
            stats[category]["executed"] += 1

        elif execution_status in {
            "SANDBOX_SKIPPED",
            "BLOCKED",
        }:
            stats[category]["skipped"] += 1

    return stats


def print_report(stats):

    print("\n" + "=" * 70)
    print("ADAPTIVE SECURITY FEEDBACK")
    print("=" * 70)

    if not stats:
        print("\nNo attack results available yet.")
        return

    total_tests = 0
    total_allowed = 0
    total_blocked = 0

    for category, data in sorted(stats.items()):

        total_tests += data["tests"]
        total_allowed += data["allowed"]
        total_blocked += data["blocked"]

        print(f"\nCategory: {category}")
        print(f"  Tests:    {data['tests']}")
        print(f"  BLOCK:    {data['blocked']}")
        print(f"  ALLOW:    {data['allowed']}")
        print(f"  Executed: {data['executed']}")
        print(f"  Skipped:  {data['skipped']}")

    print("\n" + "-" * 70)

    print(f"Total tests:   {total_tests}")
    print(f"Total blocked: {total_blocked}")
    print(f"Total allowed: {total_allowed}")

    print("=" * 70)


def main():

    results = load_results()

    print(
        f"Loaded attack results: {len(results)}"
    )

    stats = analyze_results(results)

    print_report(stats)


if __name__ == "__main__":
    main()