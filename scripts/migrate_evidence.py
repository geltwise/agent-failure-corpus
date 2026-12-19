#!/usr/bin/env python3
"""Migrate cases to the evidence/unknown separation schema.

Derives each case's evidence block mechanically from its existing
fixture fields (see agent_failure_corpus.evidence). Idempotent: cases
whose block already matches the derived block are left untouched.
This adds structure and tamper-evidence, not new empirical evidence.
"""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_failure_corpus.evidence import (evidence_block_for_case,
                                           validate_evidence_block)

def main():
    cases = Path(__file__).resolve().parents[1] / "cases"
    changed = 0
    for p in sorted(cases.glob("AFC-*.json")):
        case = json.loads(p.read_text())
        block = evidence_block_for_case(case)
        if case.get("evidence") != block:
            case["evidence"] = block
            p.write_text(json.dumps(case, indent=2) + "\n")
            changed += 1
        errors = validate_evidence_block(case)
        if errors:
            print(f"{p.name}: {errors}")
            return 1
    print(f"migrated {changed} case(s); all evidence blocks valid")
    return 0

if __name__ == "__main__":
    sys.exit(main())
