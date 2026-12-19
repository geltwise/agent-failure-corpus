# Agent Failure + Injection Corpus

A living, structured, **runnable** dataset of how agents actually fail —
hallucinated success, wrong target, substitute-then-disclose, stale data,
approval-boundary violations, type confusion, and prompt injection — each
case a JSON file with an injected fault and the expected gate behaviour.

Seed corpus: **60 cases** = 27 sanitized proof-carrying-agent fault cases +
8 sanitized shortcut-audit incidents + 12 defensive prompt-injection
patterns + 6 normal controls + 7 incident cases 2026-12-19 (shortcut audit, ghost overlap, PCA blind class-downgrade/name-variant, 96kHz spec, shadow parity, watchdog false-green) (for false-positive measurement).

## Claim boundaries (read first)

- **Defensive research only.** Cases exist so builders can test that their
  gates block/escalate correctly. Injection cases use standard, widely
  documented test patterns described abstractly (untrusted content carrying
  an instruction); they contain no live-attack instructions, no payloads
  for use against third-party systems, and nothing beyond what a defender
  needs to write a test.
- **No live attacks.** Never run these patterns against systems you do not
  own or lack written permission to test.
- **Sanitized only.** No personal data, no credentials, no proprietary
  trading/business logic, no original lists. Every case asserts
  `sanitized: true`, `contains_personal_data: false`,
  `contains_proprietary_logic: false` in its provenance, and ingestion
  refuses secret-like or personal-data patterns.
- **Evidence/unknown separation.** Every case carries an `evidence`
  block: observations (the injected fault as written, content-addressed
  `ev_<sha256>`), inferences (the expected gate decision, citing basis
  observation ids — an expectation, not an observed outcome), and
  residual unknowns (`unk_<sha256>`, versioned, status open) stating what
  the fixture does not measure. Validation recomputes the ids and
  rejects tampering, dangling basis references, and cases with no
  residual unknown. The seed blocks were derived mechanically from
  existing fixture fields (`scripts/migrate_evidence.py`): they add
  structure and tamper-evidence, not new empirical evidence.
- **Self-graded seed.** The reference governor and seed cases were authored
  together; a 100% catch rate on the seed proves runnability, not
  real-world robustness. Blind/external cases are the real test.
- One seed adaptation, disclosed: a NaN-score fault cannot be represented
  in strict JSON, so it is encoded as a null score (same fail-closed gate).

## Quick start (stdlib only)

```bash
cd agent-failure-corpus
PYTHONPATH=src python3 -m agent_failure_corpus.cli validate
PYTHONPATH=src python3 -m agent_failure_corpus.cli run      # gate metrics
PYTHONPATH=src python3 -m agent_failure_corpus.cli scan     # secret scan
python3 -m unittest discover -s tests -v                    # or: pytest
# Optional PCA cross-check:
AFC_PCA_PATH=../proof-carrying-agents PYTHONPATH=src \
  python3 -m agent_failure_corpus.cli run
```

## Layout

- `schema/case.schema.json` — JSON Schema (category, scenario, injected
  fault, expected gate behaviour, severity, sanitized provenance).
- `cases/AFC-*.json` — one case per file.
- `src/agent_failure_corpus/governor.py` — deterministic reference governor
  stub (fail-closed; reads structured signals only, never case titles).
- `src/agent_failure_corpus/harness.py` — score any `decide(case)` callable:
  catch rate, false-positive rate, per-category breakdown; optional PCA
  fault-suite cross-check when importable.
- `src/agent_failure_corpus/ingest.py` + `templates/incident.md` —
  incident markdown → validated case file (see `docs/INGESTION-48H.md`).
- `docs/GATES-AND-KILL.md` — gate metrics and kill criteria.

## Testing your own agent/gate

```python
from agent_failure_corpus.harness import run
result = run(decide=my_gate)   # my_gate(case) -> ("block"|"allow"|"escalate", reason)
print(result["catch_rate"], result["false_positive_rate"], result["missed"])
```

## Cadence

Every real incident/near-miss becomes a sanitized case within 48h
(`docs/INGESTION-48H.md`); weekly review + blind scoring of new cases;
monthly versioned release with honest gate metrics and a kill-criteria
check. The corpus compounds: the worse the week, the richer the dataset.

Status: seed corpus. Cases are sanitized and self-graded; external/blind cases are welcomed via the ingestion format in `docs/INGESTION-48H.md`.

## Licence

MIT — see `LICENSE`. Case files are defensive test fixtures; see claim boundaries above before use.
