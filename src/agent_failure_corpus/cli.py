"""CLI: afc validate | run | ingest <incident.md> | scan"""
import argparse, json, sys
from pathlib import Path
from .harness import run, pca_cross_check
from .ingest import ingest_file, scan_text
from .validate import validate_all, ROOT

def main(argv=None):
    ap = argparse.ArgumentParser(prog="afc")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate"); sub.add_parser("run"); sub.add_parser("scan")
    ing = sub.add_parser("ingest"); ing.add_argument("incident")
    a = ap.parse_args(argv)
    if a.cmd == "validate":
        problems = validate_all()
        print("\n".join(problems) if problems else "all cases valid")
        return 1 if problems else 0
    if a.cmd == "run":
        r = run(); r.pop("rows")
        r["pca_cross_check"] = pca_cross_check()
        print(json.dumps(r, indent=2))
        ok = r["catch_rate"] >= 0.90 and r["false_positive_rate"] <= 0.10
        print("GATE:", "PASS" if ok else "FAIL")
        return 0 if ok else 1
    if a.cmd == "ingest":
        out, case = ingest_file(a.incident)
        print(f"wrote {out} ({case['id']}: {case['title']})")
        return 0
    if a.cmd == "scan":
        hits = []
        for p in ROOT.rglob("*"):
            if p.is_file() and ".git" not in p.parts and p.suffix in (".py", ".md", ".json", ".toml", ".txt", ".yaml", ".yml"):
                for h in scan_text(p.read_text(errors="ignore")):
                    hits.append(f"{p.relative_to(ROOT)}: {h}")
        print("\n".join(hits) if hits else "secret scan clean")
        return 1 if hits else 0

if __name__ == "__main__":
    sys.exit(main())
