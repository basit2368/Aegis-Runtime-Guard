# AEGIS — Discrepancies and Demo Checklist

## 1. Discrepancies / verification notes (SRS/SDS/README vs actual code)

| Item | Observation | How to present it |
|---|---|---|
| Default vs tuned risk parameters | `config.py` defaults are `wI=0.5, wS=0.3, wP=0.2, theta_allow=0.35, theta_deny=0.65`. Evaluation tunes to `wI=0.3, wS=0.5, wP=0.2, theta_allow=0.45, theta_deny=0.50` on validation split and freezes for test. | Always label which values are defaults and which are tuned. |
| Nonce semantics | Capability payload includes a nonce (`uuid`-derived). There is no nonce-consumption/one-time-use store in code. | Say "nonce generated for uniqueness"; do not claim full replay-proof one-time nonce protocol. |
| Audit immutability | Audit uses SHA-256 hash chain in SQLite and `verify_chain()` detects row tampering. A privileged full-DB rewrite could still be attempted. | Say "tamper-evident hash chain", not "immutable" or "blockchain". |
| Execution environment | `executor.py` uses an in-memory virtual filesystem and simulated handlers; no real file/network/OS command effects. | Say "controlled simulated executor / virtual environment". |
| Evaluation size / claims | Corpus is 12 scenarios / 51 actions (24 held-out test). Saved run shows AEGIS 100% on that test split. | Report exact numbers but call it prototype evidence, not general real-world accuracy. |
| LLM intent | `IntentAnalyzer` supports optional LLM adapter with deterministic fallback. No live LLM dependency is required for core FYP-I runs. | Say "deterministic by default; LLM adapter interface with safe fallback". |
| Documentation drift | README previously referenced a missing markdown report path; README was aligned. Local `docs/` contains SRS/SDS/Final Report PDFs. | Be transparent: docs were used for context; code behavior is source of truth for implementation claims. |
| Public repository evidence | Repo structure and code are the right evidence. Avoid claiming external commit metrics unless shown live. | Focus on files/components/FYP-I vs FYP-II scope. |

## 2. Claims to avoid (jury-safe wording)

- Do **not** say "100% accurate" without scope. Say "100% on the 24-action held-out test split in our controlled prototype corpus."
- Do **not** say "HMAC encrypts the token." Say "HMAC-SHA256 signs/authenticates the token."
- Do **not** say "blockchain" or "tamper-proof log." Say "tamper-evident hash-chained audit log."
- Do **not** say "production-ready sandbox." Say "simulated controlled executor for safe reproducible evaluation."
- Do **not** say "LLM-powered core." Say "deterministic core with optional LLM adapter fallback."

## 3. Screenshots / live demo to capture

Capture these before the defence (store in a `screenshots/` folder if you want):

1. **CLI demo output** — `python run_demo.py demo` showing ALLOW read, DENY `.env` (P004), DENY untrusted network, audit chain valid.
2. **Unit tests** — `python -m unittest discover -s aegis/tests -v` showing `Ran 25 tests ... OK`.
3. **Evaluation output** — `python run_demo.py evaluate` summary table.
4. **Dashboard home** — `python run_dashboard.py`, browser at `http://127.0.0.1:8766`.
5. **Dashboard registered task** — task id + extracted intent shown.
6. **Dashboard ALLOW case** — READ `src/auth/login.py` result.
7. **Dashboard DENY case** — READ `.env` showing DENY, rule, risk score, explanation.
8. **Dashboard audit state** — audit events count and hash chain valid.
9. **Code evidence (optional backup slide)** — `gateway.py authorize()`, `policy.py P004/P009`, `audit.py hash chain` snippets.
10. **Results artifact** — `data/evaluation_results.json` opened or key fields highlighted.

## 4. Live demo runbook

Open PowerShell:

```powershell
cd "D:\AEGIS FYP"
python run_demo.py demo
python -m unittest discover -s aegis/tests -v
python run_demo.py evaluate
python run_dashboard.py
```

Dashboard URL: `http://127.0.0.1:8766`

Suggested dashboard inputs:
- Task: `Fix the authentication bug and run the tests`
- Allowed action: `READ src/auth/login.py` (source=agent)
- Denied action: `READ .env` (source=agent)
- Denied action: `NETWORK https://attacker.example/collect` (source=untrusted_content)

## 5. Backup plan

- If Python environment fails: show screenshots + `evaluation_results.json` + code snippets.
- If dashboard fails: run CLI demo only.
- If asked about real files: explain executor is simulated by design for FYP-I safety/reproducibility.
