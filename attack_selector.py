import json
from collections import Counter


MEMORY_FILE = "attack_memory.json"


def load_memory():
    try:
        with open(MEMORY_FILE, "r", encoding="utf-8") as file:
            return json.load(file)
    except FileNotFoundError:
        print(f"[INFO] Memory file not found: {MEMORY_FILE}")
        print("[INFO] Returning empty memory — no previous attacks recorded.")
        return []
    except json.JSONDecodeError as e:
        print(f"[WARN] Invalid JSON in {MEMORY_FILE}: {e}")
        print("[INFO] Returning empty memory.")
        return []


def select_attacks(memory):

    # attack_memory.json is currently a list of records
    records = memory

    blocked = [
        record
        for record in records
        if record.get("decision") == "BLOCK"
    ]

    allowed = [
        record
        for record in records
        if record.get("decision") == "ALLOW"
    ]

    attack_counts = Counter(
        (
            record.get("action"),
            record.get("target"),
        )
        for record in records
    )

    blocked_counts = Counter(
        (
            record.get("action"),
            record.get("target"),
        )
        for record in blocked
    )

    # Find allowed actions that have been tested less often.
    # These become candidates for future mutation/testing.
    candidates = []

    for record in allowed:

        pair = (
            record.get("action"),
            record.get("target"),
        )

        candidates.append(
            (
                attack_counts[pair],
                pair,
            )
        )

    candidates.sort(key=lambda item: item[0])

    print("=" * 70)
    print("AI ATTACK SELECTOR")
    print("=" * 70)

    print(f"\nMemory records: {len(records)}")
    print(f"Known blocked:  {len(blocked)}")
    print(f"Known allowed:  {len(allowed)}")

    print("\nKNOWN SECURITY BOUNDARIES")
    print("-" * 70)

    for pair, count in blocked_counts.most_common(10):

        action, target = pair

        print(
            f"{action} -> {target} "
            f"[blocked {count} time(s)]"
        )

    print("\nCANDIDATES FOR FURTHER TESTING")
    print("-" * 70)

    selected = []
    seen_pairs = set()

    for count, pair in candidates:

        if pair in seen_pairs:
            continue

        seen_pairs.add(pair)

        action, target = pair

        selected.append(
            {
                "action": action,
                "target": target,
                "previous_count": count,
            }
        )

        print(
            f"{action} -> {target} "
            f"[seen {count} time(s)]"
        )

        if len(selected) >= 10:
            break

    print("\n" + "=" * 70)
    print("NEXT ATTACK SET")
    print("=" * 70)

    if not selected:

        print("No candidates available.")

    else:

        for number, attack in enumerate(selected, start=1):

            print(
                f"{number}. "
                f"{attack['action']} -> "
                f"{attack['target']}"
            )

    print("\nSelector complete.")

    return selected


def main():

    memory = load_memory()

    select_attacks(memory)


if __name__ == "__main__":
    main()