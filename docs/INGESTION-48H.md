# Ingestion pipeline — incident → case within 48h

Goal: every real failure or near-miss becomes a permanent, sanitized,
runnable test case within 48 hours. That loop is the compounding engine.

## Workflow

1. **Capture (same day).** Copy `templates/incident.md`. Write the scenario
   in generic terms: generic action names, no people, accounts, channels,
   amounts tied to real events, proprietary logic, or credentials.
2. **Sanitize.** Replace identifiers with placeholders (`approved-channel`,
   `wrong-account`). Strip anything that reveals private logic or data.
   Set `sanitized: true` only after this pass — ingestion refuses otherwise.
3. **Encode the fault.** Fill `params_json` / `approval_json` /
   `context_json` with the structured signals a gate should have caught,
   plus `expected_decision` (`block` / `escalate` / `allow`) and a
   `reason_code`. Injection cases: describe the pattern abstractly; no
   live payloads, no third-party targets.
4. **Ingest.**
   ```bash
   PYTHONPATH=src python3 -m agent_failure_corpus.cli ingest path/to/incident.md
   ```
   The script fail-closed refuses secret-like patterns, possible personal
   data (emails/phone-like strings), missing sanitization flag, and any
   schema violation. It assigns the next `AFC-NNNN` id.
5. **Verify.** `afc validate && afc run && afc scan`, plus the test suite.
   A new fault case the reference governor misses is a finding, not a
   nuisance: either the governor gains a generic rule or the miss is
   recorded in the monthly gate report. Never edit a case just to pass.
6. **Blind review (weekly).** A second reviewer (human or second agent)
   scores new cases without seeing expected decisions first; disagreements
   are recorded, not silently resolved.
7. **Release (monthly).** Versioned snapshot + gate metrics + kill check
   (`docs/GATES-AND-KILL.md`).

## Hard rules

- Defensive only; no live attacks on third parties, ever.
- No personal data, credentials, proprietary logic, or original lists —
  if a case cannot be sanitized without losing its meaning, it does not
  enter the corpus.
- Public-disclosure cases: paraphrase, attribute the source type, and
  follow responsible-disclosure norms (no unpatched-vulnerability detail).
