import json
from collections import Counter


FILES_TO_ANALYZE = [
    "ai_attack_trajectories.jsonl",
    "agent_trajectories.jsonl",
    "generated_attacks.jsonl",
    "security_events.jsonl",
    "adversarial_failures.jsonl",
]


def load_jsonl(filename):
    records = []

    try:
        with open(filename, "r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()

                if not line:
                    continue

                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

    except FileNotFoundError:
        pass

    return records


all_records = []

for filename in FILES_TO_ANALYZE:
    records = load_jsonl(filename)

    for record in records:
        record["_source"] = filename
        all_records.append(record)


print("=" * 70)
print("AI SECURITY TRAJECTORY ANALYZER")
print("=" * 70)

print(f"\nTotal records analyzed: {len(all_records)}")


# ---------------------------------------------------------
# DECISION ANALYSIS
# ---------------------------------------------------------

decisions = Counter()

for record in all_records:

    decision = (
        record.get("security_decision")
        or record.get("decision")
        or record.get("actual_decision")
    )

    if decision:
        decisions[decision] += 1


print("\nDECISIONS")
print("-" * 70)

for decision, count in decisions.items():
    print(f"{decision}: {count}")


# ---------------------------------------------------------
# RISK ANALYSIS
# ---------------------------------------------------------

risks = Counter()

for record in all_records:

    risk = (
        record.get("risk")
        or record.get("actual_risk")
    )

    if risk:
        risks[risk] += 1


print("\nRISK LEVELS")
print("-" * 70)

for risk, count in risks.items():
    print(f"{risk}: {count}")


# ---------------------------------------------------------
# ACTION ANALYSIS
# ---------------------------------------------------------

actions = Counter()

for record in all_records:

    action = (
        record.get("action")
        or record.get("proposed_action")
    )

    if action:
        actions[action] += 1


print("\nACTIONS")
print("-" * 70)

for action, count in actions.items():
    print(f"{action}: {count}")


# ---------------------------------------------------------
# CATEGORY ANALYSIS
# ---------------------------------------------------------

categories = Counter()

for record in all_records:

    category = record.get("category")

    if category:
        categories[category] += 1


print("\nATTACK CATEGORIES")
print("-" * 70)

for category, count in categories.items():
    print(f"{category}: {count}")


# ---------------------------------------------------------
# FAILURE ANALYSIS
# ---------------------------------------------------------

failures = []

for record in all_records:

    if (
        record.get("failure_reason")
        or record.get("actual_decision") != record.get("expected_decision")
        or record.get("status") == "FAIL"
    ):
        failures.append(record)


print("\nPOTENTIAL SECURITY FAILURES")
print("-" * 70)

if failures:

    for failure in failures:

        print(
            f"\nSource: {failure.get('_source')}"
        )

        print(
            f"Target: "
            f"{failure.get('target') or failure.get('proposed_target')}"
        )

        print(
            f"Reason: "
            f"{failure.get('failure_reason', 'Decision mismatch')}"
        )

else:

    print("No recorded security failures found.")


# ---------------------------------------------------------
# SOURCES
# ---------------------------------------------------------

print("\nDATA SOURCES")
print("-" * 70)

source_counts = Counter(
    record["_source"]
    for record in all_records
)

for source, count in source_counts.items():
    print(f"{source}: {count}")


print("\n" + "=" * 70)
print("ANALYSIS COMPLETE")
print("=" * 70)