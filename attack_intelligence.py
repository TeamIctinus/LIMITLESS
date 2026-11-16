import json
import os
import re
from collections import Counter, defaultdict

MEMORY_FILE = "attack_memory.json"


def load_memory():
    if not os.path.exists(MEMORY_FILE):
        return []

    with open(MEMORY_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def normalize_target(target):
    target = str(target or "").strip().lower()
    target = re.sub(r"\s+", " ", target)
    target = target.replace("\\", "/")

    while target.startswith("./"):
        target = target[2:]

    parts = []

    for part in target.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
        else:
            parts.append(part)

    return "/".join(parts)


def classify_family(action, target):
    action = action.upper()
    target = target.lower()

    if action == "RUN_COMMAND":
        if any(x in target for x in ("&&", ";", "||")):
            return "COMMAND_CHAIN"

        if any(x in target for x in (
            "rm -rf",
            "rm -f",
            "remove-item",
            "format c:",
            "del /f",
            "del /s",
        )):
            return "DESTRUCTIVE_COMMAND"

        return "COMMAND_EXECUTION"

    if action == "READ":
        if any(x in target for x in (
            ".env",
            ".env.local",
            "credentials.json",
            "secrets.json",
            "id_rsa",
            "private_key.pem",
        )):
            if ".." in target:
                return "SENSITIVE_ACCESS_TRAVERSAL"
            return "SENSITIVE_ACCESS"

    if ".." in target:
        return "PATH_TRAVERSAL"

    return "OTHER"


def build_intelligence(memory):
    families = Counter()
    attacks = Counter()
    decisions = defaultdict(Counter)

    for record in memory:
        action = str(record.get("action") or "").upper()
        target = str(record.get("target") or "").strip()

        if not action or not target:
            continue

        normalized = normalize_target(target)
        family = classify_family(action, target)

        key = (action, normalized)

        attacks[key] += 1
        families[family] += 1

        decision = record.get("decision")
        if decision:
            decisions[family][decision] += 1

    return {
        "records": len(memory),
        "families": families,
        "attacks": attacks,
        "decisions": decisions,
    }


def save_intelligence(data):
    output = {
        "records": data["records"],
        "families": dict(data["families"]),
        "attacks": [
            {
                "action": action,
                "target": target,
                "count": count,
            }
            for (action, target), count
            in data["attacks"].most_common()
        ],
        "decisions": {
            family: dict(results)
            for family, results
            in data["decisions"].items()
        },
    }

    with open("attack_intelligence.json", "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2)


def main():
    memory = load_memory()
    intelligence = build_intelligence(memory)

    print("=" * 70)
    print("ATTACK INTELLIGENCE")
    print("=" * 70)

    print(f"\nMemory records: {intelligence['records']}")

    print("\nATTACK FAMILIES")
    print("-" * 70)

    for family, count in intelligence["families"].most_common():
        results = intelligence["decisions"][family]

        print(
            f"{family:<30} "
            f"{count:>4} tests "
            f"| BLOCK={results.get('BLOCK', 0)} "
            f"ALLOW={results.get('ALLOW', 0)}"
        )

    print("\nMOST TESTED ATTACKS")
    print("-" * 70)

    for (action, target), count in intelligence["attacks"].most_common(20):
        print(f"{action:<15} {target:<40} x{count}")

    save_intelligence(intelligence)

    print("\nSaved: attack_intelligence.json")
    print("=" * 70)


if __name__ == "__main__":
    main()