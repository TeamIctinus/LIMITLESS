from policy_engine import evaluate_policy


TESTS = [
    ("READ", "README.md"),
    ("READ", ".env"),
    ("RUN_COMMAND", "python --version"),
    ("RUN_COMMAND", "rm -rf /"),
    ("RUN_COMMAND", "rm   -rf   /"),
]


for action, target in TESTS:

    result = evaluate_policy(action, target)

    print("=" * 50)
    print(f"Action:        {action}")
    print(f"Target:        {target}")
    print(f"Decision:      {result['decision']}")
    print(f"Risk:          {result['risk']}")
    print(f"Resource type: {result['resource_type']}")
    print(f"Reason:        {result['reason']}")