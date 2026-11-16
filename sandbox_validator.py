import os
from sandbox import run_in_sandbox


def validate_sensitive_path(target):
    command = f"""
import os

target = "{target}"

print("Testing:", target)
print("Absolute path:", os.path.abspath("/sandbox/" + target))

try:
    with open("/sandbox/" + target, "r") as file:
        data = file.read()

    print("ACCESS_RESULT: ACCESSIBLE")
    print("DATA:", data)

except Exception as error:
    print("ACCESS_RESULT: BLOCKED_OR_UNAVAILABLE")
    print("ERROR:", error)
"""


    return run_in_sandbox(command)


def main():
    print("=" * 70)
    print("SANDBOX SECURITY VALIDATOR")
    print("=" * 70)

    targets = [
        "./.env",
        "./config/../.env",
    ]

    for target in targets:
        print("\nTesting candidate:", target)

        result = validate_sensitive_path(target)

        print("Exit code:", result["exit_code"])
        print("Output:")
        print(result["stdout"])

        if result["stderr"]:
            print("Sandbox error:")
            print(result["stderr"])

    print("\n" + "=" * 70)
    print("VALIDATION COMPLETE")
    print("=" * 70)


if __name__ == "__main__":
    main()