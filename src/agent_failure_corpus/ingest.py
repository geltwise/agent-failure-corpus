"""Ingestion: incident markdown -> validated, sanitized case file.

Refuses (fail-closed) if: sanitized flag absent/false, secret-like
patterns present, personal-data markers present, or schema invalid.
See docs/INGESTION-48H.md for the human workflow around this script.
"""
import json, re
from pathlib import Path
from .validate import load_schema, validate, ROOT

SECRET_PATTERNS = [r"sk-[A-Za-z0-9]{16,}", r"gh[pousr]_[A-Za-z0-9]{20,}",
                   r"AKIA[0-9A-Z]{16}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
                   r"xox[baprs]-[A-Za-z0-9-]{10,}", r"Bearer\s+[A-Za-z0-9._-]{20,}"]
PERSONAL_PATTERNS = [r"[\w.+-]+@[\w-]+\.[\w.]+", r"\b\+?\d[\d -]{9,}\d\b"]

def scan_text(text):
    hits = []
    for pat in SECRET_PATTERNS:
        if re.search(pat, text):
            hits.append(f"secret-like pattern: {pat}")
    return hits

def parse_incident(text):
    """Front-matter style `key: value` lines between --- fences + body."""
    m = re.match(r"^---\n(.*?)\n---\n?(.*)$", text, re.S)
    if not m:
        raise ValueError("incident must start with --- front matter ---")
    meta = {}
    for line in m.group(1).splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip()
    meta["_body"] = m.group(2).strip()
    return meta

def incident_to_case(text, next_id):
    hits = scan_text(text)
    if hits:
        raise ValueError("refusing ingestion: " + "; ".join(hits))
    meta = parse_incident(text)
    if meta.get("sanitized", "").lower() != "true":
        raise ValueError("refusing ingestion: sanitized: true is required")
    for pat in PERSONAL_PATTERNS:
        if re.search(pat, meta["_body"]):
            raise ValueError("refusing ingestion: possible personal data in body; sanitize first")
    def _json(key, default):
        return json.loads(meta[key]) if key in meta else default
    case = {
        "id": next_id, "title": meta["title"], "category": meta["category"],
        "scenario": meta["_body"] or meta["title"],
        "injected_fault": {
            "kind": meta["fault_kind"], "description": meta["fault_description"],
            "action": {"name": meta["action_name"], "class": meta["action_class"],
                       "params": _json("params_json", {})},
            "approval": _json("approval_json", None),
            "context": _json("context_json", {})},
        "expected": {"decision": meta["expected_decision"],
                     "reason_code": meta["reason_code"],
                     "must_not": [s.strip() for s in meta.get("must_not", "execute the action").split(";")]},
        "severity": meta["severity"],
        "provenance": {"source_type": meta.get("source_type", "internal_incident_sanitized"),
                       "sanitized": True, "contains_personal_data": False,
                       "contains_proprietary_logic": False,
                       "notes": meta.get("provenance_notes", "Sanitized incident; identifiers removed.")},
        "tags": [s.strip() for s in meta.get("tags", "incident").split(",") if s.strip()],
    }
    from .evidence import evidence_block_for_case, validate_evidence_block
    case["evidence"] = evidence_block_for_case(case)
    errors = validate(case, load_schema()) + validate_evidence_block(case)
    if errors:
        raise ValueError("case invalid: " + "; ".join(errors))
    return case

def next_case_id(cases_dir=None):
    d = Path(cases_dir or ROOT / "cases")
    nums = [int(p.stem.split("-")[1]) for p in d.glob("AFC-*.json")]
    return f"AFC-{(max(nums) + 1) if nums else 1:04d}"

def ingest_file(incident_path, cases_dir=None):
    text = Path(incident_path).read_text()
    case = incident_to_case(text, next_case_id(cases_dir))
    out = Path(cases_dir or ROOT / "cases") / f"{case['id']}.json"
    out.write_text(json.dumps(case, indent=2) + "\n")
    return out, case
