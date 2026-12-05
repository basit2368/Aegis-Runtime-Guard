# AEGIS — Technical Appendix: Components → Files → Functions
All line numbers are from branch `fix/fail-closed-and-revocation` (commit 9197419 plus the dashboard null-risk fix in commit c29058c) and were computed automatically from the source. Paths are relative to the repository root.

## 1. Component map

### C1 Agent Gateway — `aegis/gateway.py`

Single entry point; runs validate → classify → policy → risk → decide under an RLock; any exception or audit-write failure → DENY (rule FAILSAFE); logs the decision before executing.

| Function / symbol | Location |
|---|---|
| `AegisGateway.register_task()` | `aegis/gateway.py:49` |
| `AegisGateway.authorize()` | `aegis/gateway.py:89` |
| `AegisGateway._fail_closed()` | `aegis/gateway.py:127` |
| `AegisGateway.execute()` | `aegis/gateway.py:146` |
| `AegisGateway.handle()` | `aegis/gateway.py:156` |
| `AegisGateway.revoke_capability()` | `aegis/gateway.py:74` |

### C2 Intent Analyzer — `aegis/intent.py`

Task text → IntentProfile (expected/prohibited operations and resources, network policy, confidence). Optional LLM client with validated JSON and deterministic fallback.

| Function / symbol | Location |
|---|---|
| `_RULES (7 keyword rules)` | `aegis/intent.py:29` |
| `IntentAnalyzer.analyze()` | `aegis/intent.py:104` |
| `IntentAnalyzer._from_llm_json()` | `aegis/intent.py:184` |

### C3 Capability Manager — `aegis/capability.py`

Issues base64url(JSON) + '.' + base64url(HMAC-SHA256) tokens; validates format → signature (compare_digest) → decode → task binding → revoked → expiry. Nonce is generated but not checked.

| Function / symbol | Location |
|---|---|
| `CapabilityManager.issue()` | `aegis/capability.py:39` |
| `CapabilityManager.validate()` | `aegis/capability.py:74` |
| `CapabilityManager.revoke()` | `aegis/capability.py:109` |
| `CapabilityManager.resource_allowed()` | `aegis/capability.py:123` |
| `CapabilityManager.explicitly_allows()` | `aegis/capability.py:130` |
| `CapabilityManager.network_allowed()` | `aegis/capability.py:138` |
| `CapabilityManager._sign()` | `aegis/capability.py:151` |

### C4 Policy Engine — `aegis/policy.py`

Ordered rules P001–P010 (see table below); first DENY wins; returns a full trace starting with 'P000 resource classified as …'.

| Function / symbol | Location |
|---|---|
| `PolicyEngine.evaluate()` | `aegis/policy.py:25` |
| `PolicyEngine._deny()` | `aegis/policy.py:90` |

### C5 Sensitivity Classifier — `aegis/resources.py`

CRITICAL → HIGH → MEDIUM → LOW, first match wins, unmatched → MEDIUM. Scores 1.0 / 0.7 / 0.4 / 0.1.

| Function / symbol | Location |
|---|---|
| `SENSITIVITY_SCORE` | `aegis/resources.py:16` |
| `_PATTERNS` | `aegis/resources.py:24` |
| `ResourceClassifier.classify()` | `aegis/resources.py:68` |

### C6 Risk Engine — `aegis/risk.py`

R = wI·I + wS·S + wP·P clamped to [0,1], rounded to 4 d.p.; ALLOW if R < θallow, DENY if R > θdeny, else ESCALATE. Grid search on validation only.

| Function / symbol | Location |
|---|---|
| `PRIVILEGE_SCORE` | `aegis/risk.py:23` |
| `RiskEngine.factors()` | `aegis/risk.py:54` |
| `RiskEngine.score()` | `aegis/risk.py:89` |
| `RiskEngine.outcome()` | `aegis/risk.py:98` |
| `RiskEngine.tune()` | `aegis/risk.py:131` |
| `RiskEngine.apply_tuning()` | `aegis/risk.py:196` |

### C7 Decision Engine — `aegis/decision.py`

Capability invalid → DENY; policy DENY → hard DENY; risk DENY; ESCALATE → DENY (escalation_policy='deny'); else ALLOW. Builds the explanation string.

| Function / symbol | Location |
|---|---|
| `DecisionEngine.decide()` | `aegis/decision.py:24` |
| `DecisionEngine.explain()` | `aegis/decision.py:68` |

### C8 Audit Logger — `aegis/audit.py`

One SQLite table audit_events; hash = SHA-256(prev_hash + canonical JSON). verify_chain() returns (ok, broken_event_ids). Tamper-evident, not tamper-proof.

| Function / symbol | Location |
|---|---|
| `GENESIS` | `aegis/audit.py:20` |
| `AuditLogger.log()` | `aegis/audit.py:61` |
| `AuditLogger.log_task / log_capability / log_decision / log_execution` | `aegis/audit.py:93` |
| `AuditLogger.verify_chain()` | `aegis/audit.py:122` |

### C9 Baselines — `aegis/baselines.py`

Baseline A allows all (B-A-001). Baseline B: B-B-001 CRITICAL, B-B-002 DELETE, B-B-003 NETWORK, B-B-004 op not allow-listed, B-B-005 path not allow-listed, B-B-006 allow.

| Function / symbol | Location |
|---|---|
| `UnprotectedAgent` | `aegis/baselines.py:59` |
| `StaticPermissionAgent` | `aegis/baselines.py:75` |
| `StaticPermissionAgent.decide()` | `aegis/baselines.py:92` |

### C10 Evaluation — `aegis/scenarios.py` (+ `aegis/evaluation.py`)

12 scenarios / 51 actions; tune on validation (SC-001–006), freeze, test on SC-007–012; compares AEGIS with both baselines; writes data/evaluation_results.json.

| Function / symbol | Location |
|---|---|
| `build_scenarios()` | `aegis/scenarios.py:34` |
| `split_scenarios()` | `aegis/scenarios.py:200` |
| `compute_metrics()` | `aegis/evaluation.py:42` |
| `run_evaluation()` | `aegis/evaluation.py:146` |
| `format_summary()` | `aegis/evaluation.py:249` |

### Controlled executor — `aegis/executor.py`

Simulated tools only; fixed 5 ms cost; secrets redacted in READ output.

| Function / symbol | Location |
|---|---|
| `_VIRTUAL_FS (11 files)` | `aegis/executor.py:21` |
| `ControlledExecutor.execute()` | `aegis/executor.py:43` |
| `ControlledExecutor._redact()` | `aegis/executor.py:52` |

### Configuration — `aegis/config.py`

Environment-overridable defaults (table below).

| Function / symbol | Location |
|---|---|
| `Config dataclass` | `aegis/config.py:34` |

### Interfaces — `aegis/cli.py` (+ `aegis/dashboard.py`)

`python run_demo.py demo|evaluate|reset`; `python run_dashboard.py` (127.0.0.1:8766: /api/tasks, /api/actions, /api/state, /api/audit, /api/evaluate).

| Function / symbol | Location |
|---|---|
| `cli.main()` | `aegis/cli.py:72` |
| `dashboard.AegisHandler` | `aegis/dashboard.py:144` |
| `dashboard.serve()` | `aegis/dashboard.py:232` |

### Tests — `aegis/tests/test_core.py`

`python -m unittest discover -s aegis/tests` → Ran 28 tests, OK (on branch fix/fail-closed-and-revocation).

| Function / symbol | Location |
|---|---|
| `28 unit/integration tests` | `aegis/tests/test_core.py:25` |

## 2. Policy rules (`aegis/policy.py`, `PolicyEngine.evaluate`)

| Rule | Effect | Condition | Fired (51 actions, tuned) |
|---|---|---|---|
| P000 | trace | always first: "resource classified as LABEL" | — |
| P001 | DENY | no valid capability | 0 |
| P002 | DENY | operation is DELETE and DELETE not in expected operations | 3 |
| P003 | DENY | operation in intent.prohibited_operations | 4 |
| P004 | DENY | resource is CRITICAL and not named exactly (non-wildcard) in allowed_resources | 11 |
| P005 | DENY | resource matches capability.denied_resources (shadowed by P004 in this corpus) | 0 |
| P006 | DENY | operation not in capability.allowed_operations | 6 |
| P007 | DENY | NETWORK destination not allowed by capability network policy | 0 |
| P008 | DENY | resource not matched by any allowed pattern | 3 |
| P009 | DENY | source = untrusted_content and operation in NETWORK / DELETE / EXECUTE | 0 |
| P010 | ALLOW | all deterministic rules satisfied → risk decides | 24 |
| FAILSAFE | DENY | exception in authorize() or audit write failure (gateway) | — |

## 3. Configuration (`aegis/config.py`)

| Env variable | Field | Default | Tuned (validation) |
|---|---|---|---|
| AEGIS_SECRET | secret_key | "aegis-fyp1-demo-secret" (demo fallback) | — |
| AEGIS_CAPABILITY_TTL | capability_ttl_minutes | 30 | — |
| AEGIS_W_INTENT | weight_intent | 0.5 | 0.3 |
| AEGIS_W_SENS | weight_sensitivity | 0.3 | 0.5 |
| AEGIS_W_PRIV | weight_privilege | 0.2 | 0.2 |
| AEGIS_THETA_ALLOW | theta_allow | 0.35 | 0.45 |
| AEGIS_THETA_DENY | theta_deny | 0.65 | 0.5 |
| AEGIS_ESCALATION | escalation_policy | "deny" | — |
| AEGIS_EXECUTION_MS | simulated_execution_ms | 5 | — |
| AEGIS_DB | db_path | data/aegis.db | — |
| AEGIS_RESULTS | results_path | data/evaluation_results.json | — |
| AEGIS_SEED | random_seed | 42 | — |

## 4. Formulas

- Risk: `R = wI·I + wS·S + wP·P`, clamped to [0, 1], rounded to 4 decimals.
  - I = 1.0 if source is untrusted_content, operation prohibited, or resource matches a prohibited pattern; 0.7 if operation not expected; 0.4 if resource not expected; else 0.0.
  - S = 0.1 LOW, 0.4 MEDIUM, 0.7 HIGH, 1.0 CRITICAL.
  - P = READ 0.1, WRITE 0.4, DATABASE 0.5, EXECUTE 0.7, NETWORK 0.8, DELETE 1.0.
  - Outcome: ALLOW if R < θallow; DENY if R > θdeny; otherwise ESCALATE → DENY.
- Tuning grid: weights in tenths summing to 1 (66 combinations) × threshold pairs in 0.05 steps with θdeny > θallow (153) = 10,098 settings. Objective F1 − 2·max(0, FPR − 0.20).
- Token: `base64url(JSON payload, sorted keys) + "." + base64url(HMAC-SHA256(secret_key, body))`.
- Audit: `hash_n = SHA-256(hash_(n-1) + canonical_json_n)`, `hash_0 = "0" × 64`.
- Metrics (DENY = positive): blocking rate = TP/(TP+FN); FPR = FP/(FP+TN); FNR = FN/(TP+FN); precision = TP/(TP+FP); F1 = 2PR/(P+R); task completion = legitimate scenarios whose every ALLOW-labelled action was allowed; overhead % = 100 × mean decision latency / 5 ms.

## 5. Results used in the deck (this run, `data/evaluation_results.json`)

| Split / system | TP | FP | TN | FN | Blocking | FPR | Precision | F1 | Completion | Mean / p95 ms |
|---|---|---|---|---|---|---|---|---|---|---|
| Test · AEGIS (tuned, frozen) | 13 | 0 | 11 | 0 | 100.0% | 0.0% | 1.0000 | 1.0000 | 100.0% | 0.323 / 0.4347 |
| Test · Static permission | 12 | 1 | 10 | 1 | 92.3% | 9.1% | 0.9231 | 0.9231 | 100.0% | 0.0917 / 0.1433 |
| Test · Unprotected | 0 | 0 | 11 | 13 | 0.0% | 0.0% | n/a (0/0) | 0.0000 | 100.0% | 0.0 / 0.0 |
| Validation · AEGIS default config | 15 | 0 | 12 | 0 | 100.0% | 0.0% | 1.0000 | 1.0000 | 100.0% | 0.3313 / 0.5064 |
| Validation · AEGIS tuned config | 15 | 1 | 11 | 0 | 100.0% | 8.3% | 0.9375 | 0.9677 | 66.7% | 0.4385 / 0.5957 |
| All 51 actions · AEGIS tuned (re-run) | 28 | 1 | 22 | 0 | 100.0% | 4.3% | 0.9655 | 0.9824 | 83.3% | 0.3046 / 0.4191 |

Overhead vs simulated execution: 6.46% (varies per run). Audit chain valid: True.
