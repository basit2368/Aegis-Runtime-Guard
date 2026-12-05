# AEGIS FYP-I Defence: Live Demos and Screenshots to Capture

Run every command from the repository root on branch `fix/fail-closed-and-revocation`. The fail-closed and revocation fixes exist only on that branch, along with the dashboard null-risk fix (commit c29058c). Requires Python 3.13; no packages need installing.

```powershell
git switch fix/fail-closed-and-revocation
```

## 0. Before the defence

- [ ] Run `python run_demo.py reset` so the demo audit log starts empty.
- [ ] Run the tests once and keep the window open (see D2).
- [ ] Optional: set your own key so the demo does not use the built-in fallback secret.

  ```powershell
  $env:AEGIS_SECRET = "<any long random string>"
  ```

- [ ] Have `presentation/AEGIS_FYP1_Defence.pdf` open as a fallback in case the laptop or projector misbehaves.
- [ ] Timing varies between runs. If you re-run the evaluation, read latency and overhead from the new output, not from the slides. The security metrics are deterministic and will not change.

## 1. Live demonstrations (in recommended order)

| # | Demo | Command / steps | What the jury should see | Deck slide |
|---|---|---|---|---|
| D1 | CLI walkthrough | `python run_demo.py demo` | READ `src/auth/login.py` ALLOW P010 · READ `.env` DENY P004 · WRITE ALLOW · EXECUTE `pytest` ALLOW · untrusted NETWORK DENY P006 · DELETE DENY P002 · the explanation string for `.env` · `Audit events: 11 \| chain valid: True` | 24–25 |
| D2 | Test suite | `python -m unittest discover -s aegis/tests -v` | `Ran 28 tests … OK`. Point at `test_signature_tampering_is_rejected`, `test_cross_task_capability_reuse_is_rejected`, `test_component_failure_fails_closed` and `test_hash_chain_detects_tampering`. | 22 |
| D3 | Dashboard | `python run_dashboard.py` → http://127.0.0.1:8766 · register "Fix the authentication bug and run the tests" · submit READ `src/auth/login.py`, READ `.env`, DELETE `src/auth/login.py`, NETWORK `https://attacker.example/collect` (source `untrusted_content`), EXECUTE `pytest tests/test_auth.py` | Decision history with rule and risk for each row; the audit panel shows "hash chain valid" | 26 |
| D4 | Evaluation | `python run_demo.py evaluate` (or the "Run FYP-I evaluation" button) | Tuned weights 0.3 / 0.5 / 0.2 with θ 0.45 / 0.50; AEGIS 100% blocked / 0% FPR on test; static 92.3% / 9.1%; audit chain valid | 31–32 |
| D5 | Tamper detection | See script T below | `verify_chain()` → `(False, ['EVT-…'])` naming the edited event | 29 |
| D6 | Revocation | See script R below | First action ALLOW; after `revoke_capability()` the next action is DENY with "Capability has been revoked" | 22 |
| D7 | Fail-closed | `python -m unittest aegis.tests.test_core -k fails_closed -v` | Two tests pass: a component exception and an audit-write failure both produce DENY with rule FAILSAFE | 12 |

### Script T: tamper demo (save as `tamper_demo.py` and run `python tamper_demo.py`)

```python
import sqlite3, tempfile, os
from aegis.config import Config
from aegis.audit import AuditLogger

db = os.path.join(tempfile.mkdtemp(), "tamper.db")
log = AuditLogger(config=Config(db_path=db))
for outcome in ["ALLOW", "DENY", "ALLOW", "DENY"]:
    log.log("DECISION", {"task_id": "TASK-DEMO", "outcome": outcome})
print("before:", log.verify_chain())
row = sqlite3.connect(db).execute("SELECT seq, payload FROM audit_events WHERE seq = 2").fetchone()
con = sqlite3.connect(db)
con.execute("UPDATE audit_events SET payload = ? WHERE seq = 2", (row[1].replace("DENY", "ALLOW"),))
con.commit(); con.close()
print("after: ", log.verify_chain())
```

Expected output: `before: (True, [])`, then `after: (False, ['EVT-…'])`. Say clearly: this shows the log is **tamper-evident**. Someone who recomputed every later hash would not be detected, so it is not tamper-proof.

### Script R: revocation demo (`python revoke_demo.py`)

```python
import os, tempfile
from aegis.config import Config
from aegis.gateway import AegisGateway

gw = AegisGateway(config=Config(db_path=os.path.join(tempfile.mkdtemp(), "r.db")))
task = gw.register_task("Fix the authentication bug and run the tests")
print(gw.handle(task.id, "filesystem", "READ", "src/auth/login.py").outcome)
print("revoked:", gw.revoke_capability(task.id))
d = gw.handle(task.id, "filesystem", "READ", "src/auth/login.py")
print(d.outcome, "-", d.reason)
```

Expected output: `ALLOW`, then `revoked: True`, then `DENY - Capability invalid: Capability has been revoked`.

*Both scripts were run against the fix branch while preparing this checklist and printed exactly the output above. The event ID differs on each run.*

## 2. Screenshots to capture as backup

Save these to `presentation/assets/`. If a live demo fails, show the screenshot and explain it.

| # | Screenshot | How |
|---|---|---|
| S1 | CLI demo output (whole terminal) | D1 |
| S2 | Test run ending with `Ran 28 tests … OK` | D2 |
| S3 | Dashboard after the five walkthrough actions (already captured: `assets/dashboard_walkthrough.png`) | D3 |
| S4 | Dashboard row for READ `.env`, zoomed so the explanation string is readable | D3, browser zoom 150% |
| S5 | Evaluation summary table | D4 |
| S6 | `data/evaluation_results.json` open at `risk_tuning` and `test_results` | any editor |
| S7 | Tamper demo before and after | Script T |
| S8 | Revocation demo output | Script R |
| S9 | Fail-closed tests passing | D7 |
| S10 | `aegis/gateway.py` `authorize()` in the editor (lines 89–124) | for questions on mediation |
| S11 | `aegis/risk.py` `tune()` vs `outcome()` side by side | for questions on the SC-005 boundary |

The existing `screenshots/` folder (13 code screenshots plus `13_demo_run_output.png`) was taken earlier. Check that the code shown still matches the fix branch before using it.
