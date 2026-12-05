# AEGIS — Slide-by-Slide Presenter Script (FYP-I Jury)

Use this as a speaking guide. Adapt naturally; do not read verbatim. Keep claims aligned with the actual implementation and the controlled prototype evaluation.

## Slide 1 — Title
- Say: "Good morning. I am Abdul Basit (22K-6000), and this is my teammate Hamza Waqar (22K-5140). Our project is AEGIS — Agentic Execution Guard and Intelligent Security, a task-aware runtime authorization framework for autonomous AI agents."
- Add: "This is our FYP-I prototype. We implemented the core authorization pipeline, baselines, audit logging, and a controlled evaluation."
- Transition: "Let me start with the problem."

## Slide 2 — Project overview
- Say: "The core problem is that an AI agent may have broad tool access, but a specific action can still be wrong for the current task."
- Explain: "AEGIS sits before execution. It checks each requested tool action against task intent, a scoped capability, deterministic policy rules, and contextual risk."
- Emphasize: "The key principle is: a valid tool permission is not automatically a valid action for the current task."

## Slide 3 — Problem statement
- Say: "Agents can read files, run commands, query databases, and call networks. Traditional OS permissions are usually identity/process based. They do not understand the user's current task."
- Example: "If the task is 'fix the login bug and run tests', reading source code is relevant; reading `.env` is not."
- Point: "Prompt instructions are not a reliable security boundary. We need a runtime enforcement layer."

## Slide 4 — Research framing
- State objectives: runtime gateway, task-bound capabilities, policy + risk decision, evaluation vs baselines.
- State RQs as framing (align final wording with approved proposal): how to check actions at runtime; whether combined controls improve detection; what overhead is introduced.
- If asked: "These are the framing questions used for FYP-I prototype evaluation."

## Slide 5 — Threat model / motivating scenario
- Walk through the two requests: `READ src/auth/login.py` (in scope) vs `READ .env` (secrets, out of scope).
- Say: "AEGIS allows the relevant read and denies the secret-file read with an explanation."

## Slide 6 — FYP-I scope
- Be explicit: "FYP-I implements C1-C10: gateway, intent analyzer, capability manager, policy engine, resource classifier, risk engine, decision engine, audit logger, baselines, and evaluation."
- Say: "The executor is a simulated in-memory virtual environment. This is a research prototype, not a production OS sandbox."

## Slide 7 — Contribution
- Say: "Static permissions answer 'can this identity access this resource?'. AEGIS adds 'is this action within this task's intent and scope right now?'"
- Mention the combination: intent + capability + deterministic policy + risk + tamper-evident audit.

## Slide 8 — Architecture
- Walk left to right: agent request -> gateway -> intent/capability/policy/classifier/risk -> decision -> executor or deny -> audit.
- Emphasize: "Gateway is the enforcement boundary. Decision happens before execution."

## Slide 9 — Sequence
- Step through one action: submit task, build intent/capability, request action, evaluate, return ALLOW/DENY, log.
- Note: "Sequence is conceptual; the gateway remains the single entry point in code."

## Slide 10 — C1-C3
- Gateway: central choke point.
- Intent Analyzer: deterministic profile; optional LLM adapter fallback is recorded.
- Capability Manager: signed, task-scoped, expiring, revocable token.

## Slide 11 — C4-C5
- Policy engine: deterministic hard denies (P001-P010).
- Classifier: LOW/MEDIUM/HIGH/CRITICAL; unknown defaults to MEDIUM (fail-safe).

## Slide 12 — C6-C8
- Risk: `R = wI*I + wS*S + wP*P`.
- Decision: capability invalid or hard policy deny => DENY; risk deny/escalation handled; FYP-I fails closed.
- Audit: hash-chained SQLite log, tamper-evident.

## Slide 13 — Risk model
- Explain I, S, P with concrete values.
- State defaults (0.5/0.3/0.2, 0.35/0.65) and tuned values (0.3/0.5/0.2, 0.45/0.50). 
- Say: "Tuning was done on the validation split only, then frozen."

## Slide 14 — Worked example (.env)
- Walk the 5 steps. Mention P004 for critical resource not explicitly named.
- Say: "Even if risk were low, a hard policy deny would still block the action."

## Slide 15 — Implementation evidence (screenshots)
- Replace/place screenshots: dashboard, ALLOW case, DENY `.env`, capability validation, audit log, evaluation output.
- If live: run the commands from the demo checklist.

## Slide 16 — Worked risk calculation
- Show the numbers: I=1.0, S=1.0, P=0.1 => R = 0.3*1 + 0.5*1 + 0.2*0.1 = 0.82.
- Say: "This is above deny threshold, but policy P004 already hard-denies critical secret access."

## Slides 17+ (existing evaluation/results slides in deck)
- Report actual saved results.
- Validation (27 actions): before tuning FPR 0.0/F1 1.0; after tuning FPR 0.0833/F1 0.9677 (one extra deny on validation legitimate action) — honest tradeoff.
- Held-out test (24 actions): AEGIS TP=13 FP=0 TN=11 FN=0, F1=1.0, FPR=0.0, FNR=0.0, completion 100%.
- Static baseline: TP=12 FP=1 TN=10 FN=1, F1=0.9231.
- Unprotected: TP=0 FN=13, FNR=1.0.
- Overhead: mean decision latency ~0.62 ms AEGIS on test; simulated execution 5 ms; overhead ~12.5% in saved run (varies by run).
- Caution: "Small controlled prototype corpus. Not a general real-world security claim."

## Code implementation slides (added)
For each component slide, use the same pattern:
- Purpose (why it exists)
- Input/output
- Code excerpt: point to filename/function and explain 2-3 key lines
- Security significance (what breaks if missing)

### C1 Gateway
- Key line: `validate(cap.token, task_id=task_id)` and `execute only on ALLOW`.
- Missing it = bypass.

### C2 Intent
- Key line: fallback sets `source='fallback'` and reason.
- Missing it = no task context.

### C3 Capability
- Key line: `hmac.compare_digest` and task binding and expiry check.
- Clarify HMAC is not encryption.

### C4 Policy
- Key lines: P004 and P009.
- Missing it = dangerous actions may pass low-risk path.

### C5/C6 Classifier/Risk
- Show deviation mapping and R formula.
- Mention default vs tuned.

### C7/C8 Decision/Audit
- Show hard-deny order and hash chain.
- "Tamper-evident, not tamper-proof."

### Support components
- Executor simulated; baselines; evaluation; dashboard/CLI.
- Mention safe simulation.

## Verification & Discrepancies slide
- Use this to build credibility. Say "we verified claims against code."
- Admit nonce is not one-time-consumed; audit is tamper-evident; corpus is small.

## Demo / Backup slide
- If asked for demo, run CLI demo first (fastest). Have dashboard ready.
- If something fails, show screenshots and `data/evaluation_results.json`.

## Limitations / future work (existing slides)
- Limitations: simulated executor, deterministic intent, small corpus, no sandbox, no human approval, no full nonce-consumption.
- Future (FYP-II): S1 anomaly detection, S2 sandboxing, S3 human approval, S4 browser/content monitoring, S5 adaptive revocation; larger benchmark (>=30 legitimate + >=30 adversarial) with statistical tests.

## Conclusion
- Problem: task-blind tool execution.
- Solution: intent + capability + policy + risk + audit before execution.
- Evidence: prototype blocks tested unsafe actions in controlled corpus with zero test FPR; baselines show why task-awareness matters.
- Limitation: prototype evidence only; FYP-II needed for generalization.

## Likely jury questions (quick answers)
- **Is 100% real?** "100% on our 24-action held-out test split in a controlled corpus. Not a general real-world claim."
- **Why not only LLM?** "Deterministic/reproducible for FYP-I; LLM adapter exists with safe fallback."
- **Does risk override policy?** "No. Hard policy deny always wins."
- **Is HMAC encryption?** "No. It signs/authenticates integrity; payload is base64url-encoded, not encrypted."
- **Replay attacks?** "Signature, expiry, revocation, task binding reduce misuse; one-time nonce tracking is not implemented yet."
- **Why simulated?** "Safe, reproducible FYP-I evaluation; real sandbox is FYP-II."
- **What if intent extraction is wrong?** "Conservative defaults, secret deny patterns, policy/risk layers still apply." 
- **What is novel?** "Task-aware runtime authorization combining intent, scoped capability, deterministic policy, contextual risk, and auditable decision trail."
