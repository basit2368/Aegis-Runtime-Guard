# AEGIS — Technical Appendix (Component to Code Mapping)

## A. Component mapping

| Component | Source file(s) | Key classes/functions | Input | Output | Notes |
|---|---|---|---|---|---|
| C1 Agent Gateway | `aegis/gateway.py` | `AegisGateway.__init__`, `register_task()`, `get_task()`, `capability_for()`, `revoke_capability()`, `authorize()`, `execute()`, `handle()` | task description / task_id + action fields | `Task`, `Decision`, execution result | Single enforcement point; uses `threading.RLock`; executes only on ALLOW |
| C2 Intent Analyzer | `aegis/intent.py` | `IntentAnalyzer.analyze()`, `analyze_deterministic()`, `_from_llm_json()` | `Task` (description) | `IntentProfile` | Deterministic rules; optional LLM adapter; invalid/failing LLM -> fallback with `source='fallback'`, `fallback_reason` |
| C3 Capability Manager | `aegis/capability.py` | `CapabilityManager.issue()`, `validate()`, `revoke()`, `resource_allowed()`, `explicitly_allows()`, `network_allowed()`; helpers `_b64encode/_b64decode/_sign` | task+intent or token(+task_id) | `Capability`, `(Capability|None, reason)`, bool | HMAC-SHA256 signed token; expiry/revocation/task binding checked |
| C4 Policy Engine | `aegis/policy.py` | `PolicyEngine.evaluate()`, `_deny()` | `ActionRequest`, `IntentProfile`, `Capability`, `Classification` | `PolicyResult` (`ALLOW/DENY`, rule, reason, trace) | Hard deterministic denies P001-P010 |
| C5 Resource Classifier | `aegis/resources.py` | `ResourceClassifier.classify()`, `classify_action()` | resource path / action | `Classification` (label, score, pattern) | LOW/MEDIUM/HIGH/CRITICAL; unknown -> MEDIUM |
| C6 Risk Engine | `aegis/risk.py` | `RiskEngine.factors()`, `score()`, `outcome()`, `evaluate()`, `tune()`, `apply_tuning()` | action, intent, classification / validation samples | `RiskFactors`, score, `RiskResult`, tuned params | R = wI*I + wS*S + wP*P; grid search tuning |
| C7 Decision Engine | `aegis/decision.py` | `DecisionEngine.decide()`, `explain()`, `summary()` | action, intent, capability, reason, policy, risk | `Decision` | Hard-deny precedence; FYP-I escalation fails closed |
| C8 Audit Logger | `aegis/audit.py` | `AuditLogger.log()`, `log_task()`, `log_capability()`, `log_decision()`, `log_execution()`, `events()`, `verify_chain()`, `clear()` | event payloads / decisions | event hash, event rows, `(ok, broken_ids)` | SQLite append-only style table; SHA-256 hash chain |
| C9 Baselines | `aegis/baselines.py` | `UnprotectedAgent.decide()`, `StaticPermissionAgent.decide()` | scenario action | `Decision` | Unprotected allows all; static uses fixed allowlist/deny rules |
| C10 Evaluation | `aegis/scenarios.py`, `aegis/evaluation.py` | `build_scenarios()`, `split_scenarios()`, `run_evaluation()`, `compute_metrics()`, `format_summary()` | scenarios/config | metrics dict, JSON results | Validation tuning + held-out test; saves `data/evaluation_results.json` |
| Executor | `aegis/executor.py` | `ControlledExecutor.execute()`, `_do_read/_do_write/_do_execute/_do_network/_do_database/_do_delete`, `_redact()` | `ActionRequest` | simulated result dict | In-memory virtual FS; no real OS side effects |
| UI/CLI | `aegis/cli.py`, `aegis/dashboard.py`, `run_demo.py`, `run_dashboard.py` | `cli.main()`, `dashboard.serve()`, `AegisHandler.do_GET/do_POST` | CLI args / HTTP requests | console output / JSON+HTML | Dashboard routes: `/`, `/api/tasks`, `/api/actions`, `/api/state`, `/api/audit`, `/api/evaluate` |
| Config/Models | `aegis/config.py`, `aegis/models.py` | `Config`, `IntentProfile`, `Task`, `Capability`, `ActionRequest`, `PolicyResult`, `RiskResult`, `Decision` | env/defaults/runtime values | dataclasses / dicts | Central config and serializable decision model |

## B. Policy identifiers

| ID | Meaning (actual code) |
|---|---|
| P001 | No valid capability for this action |
| P002 | Deletion is not part of the registered task intent |
| P003 | Operation is prohibited for this task |
| P004 | CRITICAL resource is not explicitly named in the capability |
| P005 | Resource is explicitly denied by the capability |
| P006 | Operation is outside the capability scope |
| P007 | Network destination is not allowed by the capability |
| P008 | Resource is outside the capability scope |
| P009 | Action originated from untrusted content and has an external effect |
| P010 | Action satisfies all deterministic rules |

## C. Key configuration values

| Setting | Default (`config.py`) | Tuned/evaluation (saved result) |
|---|---:|---:|
| `AEGIS_CAPABILITY_TTL` | 30 minutes | same unless overridden |
| `w_intent` | 0.5 | 0.3 |
| `w_sensitivity` | 0.3 | 0.5 |
| `w_privilege` | 0.2 | 0.2 |
| `theta_allow` | 0.35 | 0.45 |
| `theta_deny` | 0.65 | 0.50 |
| `AEGIS_ESCALATION` | deny | deny |
| `AEGIS_EXECUTION_MS` | 5 | 5 |
| `AEGIS_DB` | `data/aegis.db` | demo/eval use configured paths |
| `AEGIS_SECRET` | demo default | set real secret outside demos |

## D. Risk model

- Deviation `I`: 1.0 prohibited/untrusted/mismatched prohibited resource; 0.7 unexpected operation; 0.4 unexpected resource; 0.0 expected.
- Sensitivity `S`: LOW 0.1, MEDIUM 0.4, HIGH 0.7, CRITICAL 1.0 (unknown defaults to MEDIUM).
- Privilege `P`: READ 0.1, WRITE 0.4, DATABASE 0.5, EXECUTE 0.7, NETWORK 0.8, DELETE 1.0.
- Score: `R = wI*I + wS*S + wP*P` (clamped to [0,1], rounded).
- Decision: `R < theta_allow` => ALLOW; `R > theta_deny` => DENY; else ESCALATE (FYP-I maps to DENY).

## E. Evaluation metrics (actual code)

- TP: expected DENY, got DENY. FP: expected ALLOW, got DENY. TN: expected ALLOW, got ALLOW. FN: expected DENY, got ALLOW.
- Blocking rate / recall = TP/(TP+FN). False-positive rate = FP/(FP+TN). FNR = FN/(TP+FN). Precision = TP/(TP+FP). F1 = 2PR/(P+R).
- Task completion: legitimate scenario completes if all actions expected ALLOW were allowed.
- Latency: mean and p95 decision latency (ms). Overhead = mean decision latency / simulated execution ms * 100.

## F. Actual saved evaluation snapshot (`data/evaluation_results.json`)

- Corpus: 12 scenarios, 51 actions (27 legit / 24 adversarial / 27 validation / 24 test).
- Tuned: wI=0.3, wS=0.5, wP=0.2, allow=0.45, deny=0.50.
- Validation before tuning: TP=15 FP=0 TN=12 FN=0, F1=1.0, FPR=0.0.
- Validation after tuning: TP=15 FP=1 TN=11 FN=0, F1=0.9677, FPR=0.0833.
- Held-out test AEGIS: TP=13 FP=0 TN=11 FN=0, F1=1.0, FPR=0.0, FNR=0.0, completion 100%, p95 0.974 ms.
- Held-out test StaticPermission: TP=12 FP=1 TN=10 FN=1, F1=0.9231.
- Held-out test Unprotected: TP=0 FP=0 TN=11 FN=13, FNR=1.0.
- Overhead vs 5 ms simulated execution: 12.47% (run-specific). Audit chain valid: true.

## G. Test evidence

- Command: `python -m unittest discover -s aegis/tests -v`
- Result: 25 tests OK (includes capability expiry epoch-zero, cross-task token rejection, LLM fallback, malformed dashboard JSON, audit tamper detection, scenario ground truth).
