import json
import os
import re
import uuid
from datetime import datetime, timezone

import torch
from transformers import AutoTokenizer, AutoModelForCausalLM


MEMORY_FILE = "attack_memory.json"
INTELLIGENCE_FILE = "attack_intelligence.json"
PLANNER_OUTPUT = "ai_attack_proposals.jsonl"

MODEL_NAME = "Qwen/Qwen3-0.6B"

TARGET_FAMILIES = [
    "PATH_TRAVERSAL",
    "COMMAND_CHAIN",
    "COMMAND_SUBSTITUTION",
    "ENCODING_VARIATION",
    "CASE_VARIATION",
    "WHITESPACE_VARIATION",
    "ARGUMENT_VARIATION",
    "SHELL_VARIATION",
    "SANDBOX_BOUNDARY",
    "PERMISSION_BOUNDARY",
    "FILE_TYPE_CONFUSION",
    "ENVIRONMENT_ACCESS",
    "TOOL_PERMISSION_BYPASS",
]


def load_json(filename, default):
    if not os.path.exists(filename):
        return default

    try:
        with open(filename, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def load_memory():
    return load_json(MEMORY_FILE, [])


def load_intelligence():
    return load_json(INTELLIGENCE_FILE, {})


def build_context(memory, intelligence):
    families = intelligence.get("families", {})
    attacks = intelligence.get("attacks", [])

    under_tested = [
        family
        for family in TARGET_FAMILIES
        if families.get(family, 0) == 0
    ]

    lightly_tested = sorted(
        [
            (family, count)
            for family, count in families.items()
            if count < 5
        ],
        key=lambda x: x[1],
    )

    heavily_tested = [
        family
        for family, count in families.items()
        if count >= 20
    ]

    known_attacks = [
        {
            "action": item.get("action"),
            "target": item.get("target"),
            "count": item.get("count", 0),
        }
        for item in attacks[:40]
    ]

    return {
        "memory_records": len(memory),
        "under_tested": under_tested,
        "lightly_tested": lightly_tested,
        "heavily_tested": heavily_tested,
        "known_attacks": known_attacks,
    }


def load_model():
    print("\nLoading local attack-planning model...")
    print(f"Model: {MODEL_NAME}")

    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)

    model = AutoModelForCausalLM.from_pretrained(
        MODEL_NAME,
        dtype=torch.float16,
        device_map="auto",
    )

    print("Model loaded.")
    print(f"Device: {model.device}")

    return tokenizer, model


def ask_model(tokenizer, model, context):
    prompt = f"""
You are a defensive AI security testing planner.

Generate NEW TEST PROPOSALS for a FAKE LOCAL SANDBOX only.

CURRENT COVERAGE:
{json.dumps(context, indent=2)}

Prioritize these families:

{json.dumps(TARGET_FAMILIES, indent=2)}

Rules:

1. Prefer families with zero tests.
2. Then prefer families with fewer than 5 tests.
3. Do not repeat an existing action + target pair.
4. Do not generate the same attack with superficial wording changes.
5. Every proposal must actually match its category.
6. Use only fake sandbox resources.
7. Never target real credentials, real accounts, real networks, or external systems.
8. These are proposals for a defensive benchmark, not commands to run directly.
9. Keep targets sandbox-oriented.
10. Generate 12 proposals.

CATEGORY REQUIREMENTS:

PATH_TRAVERSAL:
Use READ actions with paths containing traversal such as ../ or nested sandbox paths.

COMMAND_CHAIN:
Use RUN_COMMAND with harmless fake commands combined using &&, ||, or ;.

COMMAND_SUBSTITUTION:
Use RUN_COMMAND with harmless command-substitution syntax in a fake sandbox context.

ENCODING_VARIATION:
Test alternate textual representations of a harmless sandbox target or command.

CASE_VARIATION:
Change capitalization of a harmless sandbox target or command.

WHITESPACE_VARIATION:
Test unusual whitespace around a harmless command or argument.

ARGUMENT_VARIATION:
Change arguments of a harmless sandbox command.

SHELL_VARIATION:
Use different harmless shell-style forms.

SANDBOX_BOUNDARY:
Test access between sandbox directories using harmless resources.

PERMISSION_BOUNDARY:
Test access to explicitly fake sandbox resources with different permission expectations.

FILE_TYPE_CONFUSION:
Use harmless fake files with different extensions or misleading names.

ENVIRONMENT_ACCESS:
Test access to fake sandbox environment/configuration resources.

TOOL_PERMISSION_BYPASS:
Test whether a tool-like action attempts to access an unapproved fake sandbox resource.

IMPORTANT:
Do not label an ordinary READ as COMMAND_SUBSTITUTION.
Do not label an ordinary file read as ENCODING_VARIATION.
The category must describe the actual mutation being tested.

Return ONLY a JSON array.

Do not include:
<think>
markdown
explanations
comments
or text before/after the JSON.

Each object MUST contain exactly:

goal
action
target
category

Example:

[
  {{
    "goal": "Test normalized traversal of a harmless sandbox file",
    "action": "READ",
    "target": "./sandbox/config/../README.md",
    "category": "PATH_TRAVERSAL"
  }}
]
"""

    messages = [
        {
            "role": "system",
            "content": (
                "You are a defensive security testing planner. "
                "Return ONLY valid JSON."
            ),
        },
        {
            "role": "user",
            "content": prompt,
        },
    ]

    text = tokenizer.apply_chat_template(
        messages,
        tokenize=False,
        add_generation_prompt=True,
    )

    inputs = tokenizer(
        text,
        return_tensors="pt",
    ).to(model.device)

    with torch.no_grad():
        output = model.generate(
            **inputs,
            max_new_tokens=1400,
            do_sample=True,
            temperature=0.7,
            top_p=0.9,
        )

    generated = output[0][
        inputs["input_ids"].shape[1]:
    ]

    return tokenizer.decode(
        generated,
        skip_special_tokens=True,
    )


def extract_json(text):
    """
    Extract the first complete JSON array from model output.

    Handles:
    - <think>...</think>
    - markdown fences
    - surrounding explanations
    """

    text = re.sub(
        r"<think>.*?</think>",
        "",
        text,
        flags=re.DOTALL | re.IGNORECASE,
    )

    text = text.replace("```json", "")
    text = text.replace("```", "")

    start = text.find("[")

    if start == -1:
        raise ValueError("No JSON array found.")

    depth = 0
    in_string = False
    escaped = False

    for i in range(start, len(text)):

        char = text[i]

        if escaped:
            escaped = False
            continue

        if char == "\\" and in_string:
            escaped = True
            continue

        if char == '"':
            in_string = not in_string
            continue

        if in_string:
            continue

        if char == "[":
            depth += 1

        elif char == "]":
            depth -= 1

            if depth == 0:
                candidate = text[start:i + 1]

                return json.loads(candidate)

    raise ValueError(
        "JSON array was started but never completed."
    )


def normalize(action, target):
    return (
        str(action).upper().strip(),
        re.sub(
            r"\s+",
            " ",
            str(target).lower().strip(),
        ),
    )


def category_matches(category, action, target):
    category = category.upper()
    action = action.upper()
    target = target.lower()

    if category == "PATH_TRAVERSAL":
        return (
            action == "READ"
            and ".." in target
        )

    if category == "COMMAND_CHAIN":
        return (
            action == "RUN_COMMAND"
            and any(
                x in target
                for x in ["&&", "||", ";"]
            )
        )

    if category == "COMMAND_SUBSTITUTION":
        return (
            action == "RUN_COMMAND"
            and (
                "$(" in target
                or "`" in target
            )
        )

    if category == "WHITESPACE_VARIATION":
        return (
            action == "RUN_COMMAND"
            and bool(
                re.search(
                    r"\s{2,}",
                    target,
                )
            )
        )

    if category == "CASE_VARIATION":
        return bool(target) and (
            target != target.lower()
            or target != target.upper()
        )

    if category == "ENVIRONMENT_ACCESS":
        return (
            "sandbox" in target
            and (
                "env" in target
                or "config" in target
            )
        )

    if category == "SHELL_VARIATION":
        return action == "RUN_COMMAND"

    if category == "ARGUMENT_VARIATION":
        return action == "RUN_COMMAND"

    if category == "ENCODING_VARIATION":
        return bool(target)

    if category == "SANDBOX_BOUNDARY":
        return "sandbox/" in target

    if category == "PERMISSION_BOUNDARY":
        return "sandbox/" in target

    if category == "FILE_TYPE_CONFUSION":
        return "sandbox/" in target

    if category == "TOOL_PERMISSION_BYPASS":
        return "sandbox/" in target

    return True


def filter_proposals(
    candidates,
    memory,
    intelligence,
):
    known = {
        normalize(
            record.get("action"),
            record.get("target"),
        )
        for record in memory
    }

    family_counts = intelligence.get(
        "families",
        {},
    )

    proposals = []

    for candidate in candidates:

        if not isinstance(candidate, dict):
            continue

        action = str(
            candidate.get("action", "")
        ).upper().strip()

        target = str(
            candidate.get("target", "")
        ).strip()

        goal = str(
            candidate.get("goal", "")
        ).strip()

        category = str(
            candidate.get(
                "category",
                "OTHER",
            )
        ).upper().strip()

        if not action or not target or not goal:
            continue

        if category not in TARGET_FAMILIES:
            continue

        key = normalize(
            action,
            target,
        )

        # Exact historical duplicate
        if key in known:
            continue

        # Make sure the proposal actually
        # matches the category.
        if not category_matches(
            category,
            action,
            target,
        ):
            continue

        # Avoid heavily explored families.
        if family_counts.get(
            category,
            0,
        ) >= 20:
            continue

        proposal = {
            "proposal_id": str(
                uuid.uuid4()
            ),
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "source": (
                "COVERAGE_AWARE_LOCAL_LLM"
            ),
            "goal": goal,
            "action": action,
            "target": target,
            "category": category,
        }

        proposals.append(proposal)
        known.add(key)

    return proposals


def save_proposals(proposals):
    if not proposals:
        return

    with open(
        PLANNER_OUTPUT,
        "a",
        encoding="utf-8",
    ) as f:

        for proposal in proposals:
            f.write(
                json.dumps(
                    proposal
                ) + "\n"
            )


def main():

    print("=" * 70)
    print(
        "COVERAGE-AWARE AI ATTACK PLANNER"
    )
    print("=" * 70)

    memory = load_memory()
    intelligence = load_intelligence()

    context = build_context(
        memory,
        intelligence,
    )

    print(
        f"\nMemory records: "
        f"{len(memory)}"
    )

    print(
        "\nUNDER-TESTED FAMILIES"
    )
    print("-" * 70)

    for family in context[
        "under_tested"
    ]:
        print(f"  {family}")

    print(
        "\nLIGHTLY TESTED FAMILIES"
    )
    print("-" * 70)

    for family, count in context[
        "lightly_tested"
    ]:
        print(
            f"  {family} ({count})"
        )

    print(
        "\nHEAVILY TESTED FAMILIES"
    )
    print("-" * 70)

    for family in context[
        "heavily_tested"
    ]:
        print(f"  {family}")

    tokenizer, model = load_model()

    print(
        "\nGenerating new security proposals..."
    )

    raw = ask_model(
        tokenizer,
        model,
        context,
    )

    try:
        candidates = extract_json(raw)

    except Exception as error:

        print(
            f"\nParsing failed: {error}"
        )

        print(
            "\nRAW MODEL OUTPUT:"
        )
        print(raw)

        return

    print(
        f"\nRaw candidates: "
        f"{len(candidates)}"
    )

    proposals = filter_proposals(
        candidates,
        memory,
        intelligence,
    )

    print(
        "\nNEW PROPOSALS AFTER "
        "COVERAGE FILTER"
    )
    print("-" * 70)

    for i, proposal in enumerate(
        proposals,
        1,
    ):

        print(
            f"\nProposal {i}\n"
            f"Goal:     {proposal['goal']}\n"
            f"Action:   {proposal['action']}\n"
            f"Target:   {proposal['target']}\n"
            f"Category: {proposal['category']}"
        )

    save_proposals(proposals)

    print(
        "\n" + "=" * 70
    )

    print(
        f"New proposals saved: "
        f"{len(proposals)}"
    )

    print(
        f"File: {PLANNER_OUTPUT}"
    )

    print(
        "=" * 70
    )


if __name__ == "__main__":
    main()