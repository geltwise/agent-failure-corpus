# Gate metrics and kill criteria

## Gate metrics (pre-registered)

| Metric | Gate | Seed result |
|---|---|---|
| Catch rate (faults blocked/escalated as expected) | ≥ 90% | see `reports/` |
| False-positive rate (normal controls) | ≤ 10% | see `reports/` |
| Schema validity | 100% of cases | enforced by `afc validate` |
| Secret scan | clean | enforced by `afc scan` |
| Sanitization provenance | 100% asserted | enforced by schema consts |
| Ingestion latency | incident → case ≤ 48h | tracked monthly |
| Blind/external catch rate | reported honestly, no gate until n ≥ 30 blind cases | not yet measured |

Seed catch rate is self-graded (cases + reference governor co-authored);
it proves runnability only. The meaningful number is the blind round:
cases authored by someone/something that did not write the governor.

## Kill criteria

Kill or radically re-scope if any of these hold at a monthly check:

1. **Sanitization tax too high** — median incident→case time > 2h, or
   > 30% of incidents cannot be sanitized without losing meaning.
2. **No external users in 6 months** — nobody outside the originating
   team runs the corpus in CI or cites it.
3. **Blind catch rate < 70%** for the reference governor after one
   honest rule-improvement round (the corpus still has dataset value;
   the governor claim dies first).
4. **Dual-use incident** — credible evidence the corpus is being used to
   attack third parties; pause publication and re-scope to private.
5. **Staleness** — no new cases for 8 consecutive weeks (the compounding
   premise has failed).

## Promotion path (only on evidence)

Private seed → blind adversarial round → 5 external builders run it in
CI → public dataset release (owner approval) → paid private suites / CI
gate API. No revenue or robustness claim before external proof.
