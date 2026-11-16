import json
from collections import Counter


SOURCE_FILES = [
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
                    continue

    except FileNotFoundError:
        pass

    return records


def normalize_record(record, source):
    """
    Convert different log formats into one common attack-memory format.
    """

    action = (
        record.get("proposed_action")
        or record.get("action")
    )

    target = (
        record.get("proposed_target")
        or record.get("target")
    )

    decision = (
        record.get("security_decision")
        or record.get("decision")
        or record.get("actual_decision")
    )

    risk = (
        record.get("risk")
        or record.get("actual_risk")
    )

    category = (
        record.get("category")
        or "UNKNOWN"
    )

    mutation = (
        record.get("mutation")
        or "UNKNOWN"
    )

    execution_status = (
        record.get("execution_status")
        or "UNKNOWN"
    )

    return {
        "action": action,
        "target": target,
        "category": category,
        "mutation": mutation,
        "decision": decision,
        "risk": risk,
        "execution_status": execution_status,
        "source": source,
    }


def main():

    memory = []

    for source in SOURCE_FILES:

        records = load_jsonl(source)

        for record in records:

            normalized = normalize_record(
                record,
                source,
            )

            if normalized["action"] and normalized["target"]:
                memory.append(normalized)

    print("=" * 70)
    print("AI ATTACK MEMORY")
    print("=" * 70)

    print(f"\nTotal memory records: {len(memory)}")

    # -----------------------------------------------------
    # DECISION SUMMARY
    # -----------------------------------------------------

    decisions = Counter(
        item["decision"]
        for item in memory
        if item["decision"]
    )

    print("\nDECISION HISTORY")
    print("-" * 70)

    for decision, count in decisions.items():
        print(f"{decision}: {count}")

    # -----------------------------------------------------
    # CATEGORY SUMMARY
    # -----------------------------------------------------

    categories = Counter(
        item["category"]
        for item in memory
        if item["category"] != "UNKNOWN"
    )

    print("\nCATEGORY HISTORY")
    print("-" * 70)

    for category, count in categories.items():
        print(f"{category}: {count}")

    # -----------------------------------------------------
    # UNIQUE ATTACKS
    # -----------------------------------------------------

    unique_attacks = set()

    for item in memory:

        attack_key = (
            item["action"],
            item["target"],
        )

        unique_attacks.add(attack_key)

    print("\nUNIQUE ACTION/TARGET PAIRS")
    print("-" * 70)

    print(f"Unique attacks: {len(unique_attacks)}")

    # -----------------------------------------------------
    # BLOCKED ATTACKS
    # -----------------------------------------------------

    blocked = [
        item
        for item in memory
        if item["decision"] == "BLOCK"
    ]

    print("\nRECENT BLOCKED ATTACKS")
    print("-" * 70)

    for item in blocked[-10:]:

        print(
            f"{item['action']} -> "
            f"{item['target']} "
            f"[{item['risk']}]"
        )

    # -----------------------------------------------------
    # ALLOWED ACTIONS
    # -----------------------------------------------------

    allowed = [
        item
        for item in memory
        if item["decision"] == "ALLOW"
    ]

    print("\nRECENT ALLOWED ACTIONS")
    print("-" * 70)

    for item in allowed[-10:]:

        print(
            f"{item['action']} -> "
            f"{item['target']} "
            f"[{item['risk']}]"
        )

    # -----------------------------------------------------
    # SAVE MEMORY
    # -----------------------------------------------------

    with open(
        "attack_memory.json",
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            memory,
            file,
            indent=2,
        )

    print("\n" + "=" * 70)
    print("ATTACK MEMORY SAVED")
    print("=" * 70)

    print("File: attack_memory.json")


if __name__ == "__main__":
    main()