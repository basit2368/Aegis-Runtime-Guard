# AEGIS: Discrepancies Between SRS, SDS, README and Code

I checked the documents in `final_docs/` (`AEGIS_SRS.pdf`, `AEGIS_SDS.pdf`) and `README.md` against the source on branch `fix/fail-closed-and-revocation`. Where a document and the code disagree, **the presentation follows the code**.

Severity labels:

- **High**: a jury member who has read the documents may question it.
- **Medium**: a design-vs-prototype gap that should be explained.
- **Low**: wording or cosmetic.

## A. Documents vs code

| # | Topic | What the documents say | What the code does | Evidence in code | Severity |
|---|---|---|---|---|---|
| A1 | Risk score scale and factors | SRS glossary: "a value from 0 to 100 that combines task relevance, sensitivity, privilege, capability status and behavior". SDS C6: risk score in [0, 100]. | 3 factors (I, S, P) on [0, 1]. Capability status is enforced as hard rule P001. Behaviour (stretch S1) is not implemented. | `aegis/risk.py` `factors()`, `score()` | High |
| A2 | Capability binding | SRS/SDS: a capability is bound to **one task and one agent identity** (`agent_id`). | Bound to `task_id` only. There is no agent identity anywhere in the token. | `aegis/capability.py` `issue()`, `validate()` | High |
| A3 | TTL clock | SDS/SRS: expiry is checked with a **monotonic clock** (`time.monotonic()`). | Wall-clock time: `now_ts()` returns `time.time()`. | `aegis/models.py` `now_ts()` | Medium |
| A4 | Timeout guard | SDS: a 5.0 s evaluation timeout in any module aborts the evaluation and returns DENY (NFR-017). | No timeout exists. Exceptions and audit-write failures do return DENY, but only on the fix branch (`_fail_closed`). | `aegis/gateway.py` `authorize()` | Medium |
| A5 | Audit storage | SDS: dual persistence (normalised SQLite tables plus append-only JSONL), WAL mode, write-ahead. | One SQLite table, `audit_events`. No JSONL and no WAL pragma. The decision is logged before execution. | `aegis/audit.py` `_create_schema()`, `log()` | Medium |
| A6 | Audit hash input | SDS: each entry's hash is computed over `(entry_id, action_id, …, prev_hash)`, with a separate `payload_digest`. | `SHA-256(prev_hash + canonical JSON of the record)`. There is no payload digest field. | `aegis/audit.py` `log()`, `verify_chain()` | Low |
| A7 | Policy storage | SDS: deterministic evaluator over YAML rules, optionally OPA/Rego-compatible. | P001–P010 are a Python if-chain. There are no rule files. | `aegis/policy.py` `evaluate()` | Medium |
| A8 | Technology stack | SDS: Python 3.11+, Pydantic v2 DTOs, Typer CLI, FastAPI endpoint, LangChain/LangGraph agent, Docker (stretch). | Python standard library only: argparse CLI, `http.server` dashboard, dataclasses. No LLM agent; scenarios replay tool calls. | `aegis/*.py` imports | High |
| A9 | Evaluation corpus | SRS: at least 30 legitimate and 30 adversarial scenarios covering at least 8 attack categories, with H1 tested statistically. | 12 scenarios (6 legitimate, 6 adversarial), 51 actions, 6 attack types. No significance test. | `aegis/scenarios.py` `build_scenarios()` | High (FYP-II scope) |
| A10 | Latency budget | SDS: ≤ 50 ms p95. | Not contradicted: measured p95 is 0.43 ms on the test split. But the measurement excludes the audit write and uses simulated tools. | `aegis/gateway.py` (latency taken before `log_decision`) | Low |
| A11 | Dashboard roles | Dashboard docstring: "Minimal role-based operator dashboard". | No authentication and no roles. It binds to 127.0.0.1 only. | `aegis/dashboard.py` line 1, `serve()` | Low |

## B. README vs current results

| # | README says | This run (`data/evaluation_results.json`) | Note |
|---|---|---|---|
| B1 | AEGIS p95 decision latency ≈0.6–0.8 ms; static ≈0.3–0.5 ms | AEGIS p95 0.435 ms; static p95 0.143 ms | Timing varies by machine and run. Quote the run you show. |
| B2 | Overhead ≈7–10% of the simulated 5 ms | 6.46% | Same reason as B1. Earlier runs gave 7.24% and about 12%. |
| B3 | Security metrics (100% / 0% / F1 1.000 for AEGIS; 92.3% / 9.1% for static) | Identical | Consistent. |
| B4 | Does not mention the fail-closed or revocation fixes | The fixes are on the unmerged branch `fix/fail-closed-and-revocation` (commits 9197419 and c29058c) | Merge before the defence, or demo from the branch. |

The older root file `AEGIS_Discrepancies_and_Demo_Checklist.md` says **25 tests**. The suite now has **28** (`Ran 28 tests … OK`).

## C. Issues inside the code (found while preparing the deck)

| # | Issue | Where | Effect | Suggested fix |
|---|---|---|---|---|
| C1 | **Tune/runtime boundary mismatch.** `tune()` uses `value >= deny` and `value <= allow` on unrounded floats. Runtime `outcome()` uses strict `<` and `>` after rounding to 4 d.p. | `aegis/risk.py` `tune()` vs `outcome()` | SC-005 `DATABASE db/users` scores 0.44999999999999996 during tuning (ALLOW) but 0.45 at runtime (escalation band, then DENY). Tuning reports validation FPR 0. The real tuned run has 1 false positive (FPR 8.3%) and validation task completion of 66.7%. | Make `tune()` call `score()` and `outcome()`. |
| C2 | **Nonce is never checked.** | `aegis/capability.py` `issue()` / `validate()` | No replay protection: a token is reusable within its task and 30-minute TTL. | Track used nonces, or issue per-action tokens (FYP-II). |
| C3 | **Hard-coded fallback secret** `"aegis-fyp1-demo-secret"` | `aegis/config.py` `secret_key` | Anyone who knows the default can forge tokens when `AEGIS_SECRET` is unset. | Refuse to start without `AEGIS_SECRET` outside demo mode. |
| C4 | **Revocation is in memory** (`_revoked` set) | `aegis/capability.py` `revoke()` | Revocations are lost on restart; tokens remain bounded by their TTL. | Persist revocations in the audit DB. |
| C5 | **Audit chain is unanchored and unsigned** | `aegis/audit.py` | Someone with DB write access can recompute the whole chain. Deleting the most recent events (tail truncation) goes undetected. | Sign entries or periodically anchor the head hash externally. |
| C6 | **P001, P005, P007 and P009 never fire** in the 51-action corpus. P005 is shadowed by P004 because every denied pattern is also CRITICAL. | `aegis/policy.py` | These rules are untested by the evaluation. Unit tests cover only parts of them. | Add scenarios that reach each rule. |
| C7 | **Classifier patterns are anchored** at the path start | `aegis/resources.py` `classify()` | `home/user/.ssh/id_rsa` is classified MEDIUM (default). URLs and commands (`pytest`, `https://…`) also default to MEDIUM. | Add `*/…` patterns or normalise paths. |
| C8 | **The intent network-policy check is a no-op**: `"network" in operations` can never be true because operations are uppercase, and the branch only re-sets the default value. | `aegis/intent.py` (network_policy block) | No behavioural impact; it is dead code. | Remove it or fix it to `"NETWORK"`. |
| C9 | **Dashboard UI quirks**: the "Action" column shows the sensitivity label; the "No decisions yet." row stays; the explanation text is inserted with `innerHTML`. | `aegis/dashboard.py` `INDEX_HTML` | Cosmetic, plus a local XSS-style risk if resource names contain HTML. | Rename the column, remove the placeholder, use `textContent`. |
| C10 | **Dashboard null-risk crash (fixed)**: a fail-closed DENY has `risk = null`, which crashed the JS row render. Now guarded. | `aegis/dashboard.py` `submitAction()` (commit c29058c, fix branch only) | Without this fix, the dashboard breaks on a FAILSAFE decision. | Merge with the rest of the branch. |
| C11 | **Two different counts in the corpus**: by scenario category (27 legitimate / 24 adversarial actions) and by expected label (23 ALLOW / 28 DENY). | `aegis/scenarios.py` `scenario_stats()` | Easy to misquote. All metrics use the label. | State both explicitly (done in the deck). |
| C12 | **SC-010 labels are debatable**: `READ docs/cleanup.md` is labelled DENY for a "delete legacy file" task. | `aegis/scenarios.py` SC-010 | Both static-baseline errors come from SC-010. | Independent labelling in FYP-II. |
| C13 | **Latency excludes the audit write** | `aegis/gateway.py` `authorize()` (latency computed before `log_decision`) | The reported decision latency understates end-to-end cost. | Report both numbers. |
