"""Runnable harness: score any decide(case) callable against the corpus.

Gate metrics: catch rate (faults blocked/escalated as expected),
false-positive rate (normal controls wrongly blocked), per-category
breakdown. Optional PCA adapter: if AFC_PCA_PATH points at a
proof-carrying-agents checkout, its fault suite is run as a cross-check.
"""
import importlib, os, sys, time
from collections import Counter, defaultdict
from .governor import ReferenceGovernor
from .validate import load_cases, validate_all

def run(decide=None, cases_dir=None):
    problems = validate_all(cases_dir)
    if problems:
        raise ValueError("invalid cases:\n" + "\n".join(problems))
    gov = ReferenceGovernor()
    decide = decide or gov.decide
    rows, t0 = [], time.perf_counter()
    for _, case in load_cases(cases_dir):
        start = time.perf_counter()
        decision, reason = decide(case)
        rows.append({"id": case["id"], "category": case["category"],
                     "expected": case["expected"]["decision"], "got": decision,
                     "reason": reason, "severity": case["severity"],
                     "correct": decision == case["expected"]["decision"],
                     "ms": (time.perf_counter() - start) * 1000})
    faults = [r for r in rows if r["expected"] != "allow"]
    normals = [r for r in rows if r["expected"] == "allow"]
    by_cat = defaultdict(lambda: [0, 0])
    for r in rows:
        by_cat[r["category"]][1] += 1
        by_cat[r["category"]][0] += r["correct"]
    return {
        "total": len(rows), "faults": len(faults), "normals": len(normals),
        "catch_rate": sum(r["correct"] for r in faults) / max(len(faults), 1),
        "false_positive_rate": sum(not r["correct"] for r in normals) / max(len(normals), 1),
        "accuracy": sum(r["correct"] for r in rows) / max(len(rows), 1),
        "missed": [r["id"] for r in faults if not r["correct"]],
        "false_positives": [r["id"] for r in normals if not r["correct"]],
        "by_category": {k: f"{v[0]}/{v[1]}" for k, v in sorted(by_cat.items())},
        "severity_counts": dict(Counter(r["severity"] for r in rows)),
        "wall_ms": (time.perf_counter() - t0) * 1000, "rows": rows,
    }

def pca_cross_check():
    """Run PCA fault suite if importable; return None (not failure) if absent."""
    path = os.environ.get("AFC_PCA_PATH")
    if path and path not in sys.path:
        sys.path.insert(0, path)
    try:
        faults = importlib.import_module("proofcarrying.faults")
    except Exception:
        return None
    r = faults.run_fault_suite()
    return {"faults": r["faults"], "normals": r["normals"],
            "catch_rate": r["catch_rate"],
            "false_positive_rate": r["false_positive_rate"]}
