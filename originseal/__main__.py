"""CLI: python -m originseal verify envelope.json"""
import json
import sys

from .core import Envelope, verify


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2 or argv[0] != "verify":
        print("usage: python -m originseal verify <envelope.json>")
        return 2
    try:
        with open(argv[1], encoding="utf-8") as f:
            env = Envelope.from_dict(json.load(f))
    except (OSError, ValueError, json.JSONDecodeError) as e:
        print(f"INVALID: {e}")
        return 1
    if verify(env):
        print(f"OK trust={env.trust} origin={env.origin.get('kind')}")
        return 0
    print("INVALID: signature mismatch")
    return 1


if __name__ == "__main__":
    sys.exit(main())
