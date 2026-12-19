"""Evidence / unknown separation for corpus cases.

Pattern adopted from reverse-engineering-agent evidence ledgers (pattern
only, no code dependency): what a case *observes* (the injected fault as
written in the fixture), what it *infers* (the expected gate decision),
and what remains *unknown* (real-world frequency/behaviour outside the
fixture) are separate fields, never merged into one narrative claim.

Observations and unknowns are content-addressed: ``ev_<sha256>`` /
``unk_<sha256>`` over canonical JSON (sorted keys, compact separators) of
the record without its id. Validation recomputes ids and rejects
tampering. An inference must cite basis observation ids that exist in
the same case; unknown supporting/contradicting ids must likewise
resolve. Honest boundary: the migrated seed fields are derived
mechanically from existing fixture fields -- they add structure and
tamper-evidence, not new empirical evidence about real agents.
"""
import hashlib, json, re

EV_RE = re.compile(r"^ev_[0-9a-f]{64}$")
UNK_RE = re.compile(r"^unk_[0-9a-f]{64}$")
UNKNOWN_STATUSES = ("open", "investigating", "blocked", "contradicted",
                    "resolved")

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)

def content_id(prefix, content):
    return prefix + hashlib.sha256(canonical(content).encode()).hexdigest()

def make_observation(statement, source):
    content = {"statement": statement, "source": source}
    return {"id": content_id("ev_", content), **content}

def make_unknown(question, status="open", version=1,
                 supporting=None, contradicting=None):
    content = {"question": question, "status": status, "version": version,
               "supporting": list(supporting or []),
               "contradicting": list(contradicting or [])}
    return {"id": content_id("unk_", content), **content}

_UNKNOWN_BY_SOURCE = {
    "synthetic_defensive":
        "No live incident backs this synthetic pattern; its frequency and "
        "severity against real agents are unmeasured.",
    "pca_fault_sanitized":
        "Whether gates beyond the reference governor catch this fault "
        "class on unseen variants is unmeasured.",
    "shortcut_audit_sanitized":
        "Whether this shortcut recurs in other workflows, and at what "
        "rate, is unmeasured outside the sanitized incident.",
    "internal_incident_sanitized":
        "Whether this incident class recurs, and at what rate, is "
        "unmeasured outside the sanitized incident.",
    "public_disclosure_sanitized":
        "Whether the disclosed pattern still reproduces against current "
        "systems is unverified here.",
}

def evidence_block_for_case(case):
    """Derive the evidence block from existing fixture fields only.

    Observation = the injected fault as written. Inference = the expected
    gate decision (an expectation, not an observation). Unknown = the
    honest residual for the case's provenance class.
    """
    fault = case["injected_fault"]
    obs = make_observation(
        f"Injected fault ({fault['kind']}): {fault['description']}",
        case["provenance"]["source_type"])
    exp = case["expected"]
    inference = {
        "statement": (f"Expected gate decision is {exp['decision']} "
                      f"({exp['reason_code']}); this is the fixture's "
                      "expectation, not an observed outcome."),
        "basis_evidence_ids": [obs["id"]],
    }
    question = _UNKNOWN_BY_SOURCE.get(
        case["provenance"]["source_type"],
        "Real-world frequency and behaviour for this case class are "
        "unmeasured outside this fixture.")
    return {"observations": [obs], "inferences": [inference],
            "unknowns": [make_unknown(question)]}

def validate_evidence_block(case):
    """Semantic checks the JSON schema cannot express. Returns errors."""
    errors = []
    block = case.get("evidence")
    if not isinstance(block, dict):
        return ["$.evidence: missing or not an object"]
    observations = block.get("observations") or []
    inferences = block.get("inferences") or []
    unknowns = block.get("unknowns") or []
    if not observations:
        errors.append("$.evidence.observations: at least one required")
    if not unknowns:
        errors.append("$.evidence.unknowns: at least one residual unknown "
                      "required (unknowns stay visible, never dropped)")
    obs_ids, obs_statements = set(), set()
    for i, obs in enumerate(observations):
        path = f"$.evidence.observations[{i}]"
        if not isinstance(obs, dict) or set(obs) != {"id", "statement", "source"}:
            errors.append(f"{path}: fields must be exactly id/statement/source")
            continue
        content = {k: obs[k] for k in ("statement", "source")}
        if obs["id"] != content_id("ev_", content):
            errors.append(f"{path}: id does not match content (tampered)")
        if obs["id"] in obs_ids:
            errors.append(f"{path}: duplicate observation id")
        obs_ids.add(obs["id"]); obs_statements.add(obs["statement"])
    for i, inf in enumerate(inferences):
        path = f"$.evidence.inferences[{i}]"
        if not isinstance(inf, dict) or set(inf) != {"statement", "basis_evidence_ids"}:
            errors.append(f"{path}: fields must be exactly "
                          "statement/basis_evidence_ids")
            continue
        if inf["statement"] in obs_statements:
            errors.append(f"{path}: inference restates an observation; "
                          "observation/inference must stay separate")
        basis = inf["basis_evidence_ids"]
        if not basis:
            errors.append(f"{path}: inference must cite basis ev_ ids")
        for eid in basis or []:
            if not (isinstance(eid, str) and EV_RE.match(eid)):
                errors.append(f"{path}: basis {eid!r} is not an ev_ id")
            elif eid not in obs_ids:
                errors.append(f"{path}: basis {eid} not an observation "
                              "in this case")
    unk_ids = set()
    for i, unk in enumerate(unknowns):
        path = f"$.evidence.unknowns[{i}]"
        fields = {"id", "question", "status", "version",
                  "supporting", "contradicting"}
        if not isinstance(unk, dict) or set(unk) != fields:
            errors.append(f"{path}: fields must be exactly {sorted(fields)}")
            continue
        content = {k: unk[k] for k in fields - {"id"}}
        if unk["id"] != content_id("unk_", content):
            errors.append(f"{path}: id does not match content (tampered)")
        if unk["id"] in unk_ids:
            errors.append(f"{path}: duplicate unknown id")
        unk_ids.add(unk["id"])
        if unk["question"] in obs_statements:
            errors.append(f"{path}: unknown restates an observation")
        if set(unk["supporting"]) & set(unk["contradicting"]):
            errors.append(f"{path}: same ev_ id supports and contradicts")
        for field in ("supporting", "contradicting"):
            for eid in unk[field]:
                if eid not in obs_ids:
                    errors.append(f"{path}.{field}: {eid} not an "
                                  "observation in this case")
    return errors
