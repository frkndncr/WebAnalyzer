"""Write the dashboard's copy of the security-header advice (see utils/header_advice.py).

    python scripts/export_header_advice.py
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

OUTPUT = os.path.join(ROOT, "dashboard", "src", "lib", "headerAdvice.json")


def build():
    from utils.header_advice import HEADER_ADVICE
    return HEADER_ADVICE


if __name__ == "__main__":
    with open(OUTPUT, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(build(), handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    print(f"wrote {os.path.relpath(OUTPUT, ROOT)}")
