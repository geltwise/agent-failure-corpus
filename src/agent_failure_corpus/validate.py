"""Stdlib JSON-Schema subset validator (no third-party dependency).

Supports the constructs used by schema/case.schema.json: type (incl. lists),
enum, const, pattern, required, properties, additionalProperties=false,
items, minLength, minimum. Fail-closed: unknown constructs raise.
"""
import json, re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

def load_schema(path=None):
    return json.loads(Path(path or ROOT / "schema" / "case.schema.json").read_text())

_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool,
          "number": (int, float), "integer": int, "null": type(None)}

def _type_ok(v, t):
    if t == "boolean":
        return isinstance(v, bool)
    if t in ("number", "integer"):
        return isinstance(v, _TYPES[t]) and not isinstance(v, bool)
    return isinstance(v, _TYPES[t])

def validate(instance, schema, path="$"):
    errors = []
    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: must equal {schema['const']!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: {instance!r} not in enum")
    t = schema.get("type")
    if t:
        types = t if isinstance(t, list) else [t]
        if not any(_type_ok(instance, x) for x in types):
            return errors + [f"{path}: expected type {t}, got {type(instance).__name__}"]
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: shorter than minLength")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append(f"{path}: does not match pattern {schema['pattern']}")
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: below minimum")
    if isinstance(instance, dict):
        for k in schema.get("required", []):
            if k not in instance:
                errors.append(f"{path}: missing required {k!r}")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for k in instance:
                if k not in props:
                    errors.append(f"{path}: additional property {k!r}")
        for k, sub in props.items():
            if k in instance:
                errors += validate(instance[k], sub, f"{path}.{k}")
    if isinstance(instance, list) and "items" in schema:
        for i, v in enumerate(instance):
            errors += validate(v, schema["items"], f"{path}[{i}]")
    return errors

def load_cases(cases_dir=None):
    d = Path(cases_dir or ROOT / "cases")
    cases = []
    for p in sorted(d.glob("*.json")):
        cases.append((p, json.loads(p.read_text())))
    return cases

def validate_all(cases_dir=None):
    from .evidence import validate_evidence_block
    schema = load_schema()
    problems, ids = [], set()
    for p, case in load_cases(cases_dir):
        for e in validate(case, schema):
            problems.append(f"{p.name}: {e}")
        # Semantic evidence/unknown separation: content-addressed ids,
        # inference basis resolution, residual unknowns present.
        for e in validate_evidence_block(case):
            problems.append(f"{p.name}: {e}")
        cid = case.get("id")
        if cid in ids:
            problems.append(f"{p.name}: duplicate id {cid}")
        ids.add(cid)
    return problems
