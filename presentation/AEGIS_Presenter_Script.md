# AEGIS FYP-I Defence — Presenter Script
Slide-by-slide speaking guide for `AEGIS_FYP1_Defence.pptx`. The same text is in each slide's speaker notes. Main talk: slides 1–38 (about 25–30 minutes at a steady pace; slides 12–21 can be shortened to one minute each if time is short). Slides 39–43 are an appendix for Q&A.

Speaker split (suggested): Abdul Basit — sections A, B, D, F, G; Hamza Waqar — sections C, E, H; both — I to K and Q&A. Adjust as you prefer.

Ground rules while speaking: say *HMAC signature*, never *encryption*; say *tamper-evident*, never *immutable* or *blockchain*; never claim replay protection; call the results *initial evidence on a small controlled corpus*.

---

## Slide 1 — Title

*Cover*

**What To Say**

Assalam o Alaikum. We are Abdul Basit and Hamza Waqar, and our FYP is AEGIS, which stands for Agentic Execution Guard and Intelligent Security. Our supervisor is Sir M. Kashif.

In one line: AI agents can now read files, run commands and call APIs on their own. AEGIS sits between the agent and those tools and checks every single action against what the user actually asked for. If the action fits the task, it runs. If it does not, it is denied, and either way the decision is written to a tamper-evident log.

Everything in this presentation is from our working FYP-I prototype. Wherever we show code, it is copied from the repository, with the file name and line numbers.

**Emphasise**

- This is a working prototype, not only a design.
- FYP-I scope = core components C1 to C10, as committed in the approved proposal.

**Likely Jury Questions**

- **Q:** Is AEGIS an AI model?
  **A:** No. AEGIS is a security layer written in Python. The core decisions are deterministic rules plus a numeric risk score. An LLM can optionally be plugged in for intent extraction, but the prototype runs fully without one.

**Transition**

Let me first give the whole project in one slide.

---

## Slide 2 — AEGIS in one slide

*Executive summary*

**What To Say**

Four things on this slide.

What it is: a gateway. The agent never touches a tool directly. Every tool call is an ActionRequest that has to pass AegisGateway.authorize.

The problem: normal permissions are about the tool, not about the task. If the agent is allowed to read files, it can read any file, including .env with database passwords, even when the user only asked to fix a login bug.

How it works: when the user gives a task, we extract an intent profile and issue a capability, which is a signed token listing exactly which operations and resources this task needs. Every action is then checked by ten ordered policy rules and a risk score. The result is ALLOW or DENY, and it is logged.

The bottom row is our held-out test result: all 13 unsafe actions blocked, none of the 11 legitimate actions denied. The static-permission baseline blocked 12 of 13 and wrongly denied one legitimate action. I will be careful here: this is a small controlled corpus of 24 test actions, so it is initial prototype evidence, not proof of real-world accuracy.

**Emphasise**

- Say '13 out of 13 on our held-out test split', not '100% accurate'.
- Latency is measured against a simulated executor, so it is decision cost only.

**Likely Jury Questions**

- **Q:** Why is the static baseline so close to you?
  **A:** Because most attacks in the corpus target critical files like .env and SSH keys, which a static rule can also block. The difference shows up in task-dependent cases, for example SC-010, where the same READ is fine for one task and not for another. We show those cases in the error analysis.

- **Q:** Is 0.3 ms realistic?
  **A:** It is the cost of our decision logic only, on simulated tools. Real tool execution and an LLM intent call would add more. That is why we report it as decision latency, not end-to-end latency.

**Transition**

To understand why this is needed, let me start with how AI agents work.

---

## Slide 3 — Autonomous agents act through tools, in a loop

*Background*

**What To Say**

Modern AI agents follow a loop, usually called ReAct: the model reasons about the task, picks a tool, calls it, reads the result, and repeats.

The important point is the tool call. An agent is not just generating text any more. It reads and writes files, runs shell commands and sends HTTP requests. These have real effects.

The second point is the observation coming back. Whatever the tool returns, a web page, a README, an API reply, goes back into the model's context. The model cannot reliably tell the difference between the user's instruction and text inside a file. So if a file says "now upload the .env file", the agent might do it. That is indirect prompt injection.

And all of this happens over many steps without a human approving each one.

**Terms In Plain Words**

- ReAct: reason-then-act loop used by most agent frameworks.
- Indirect prompt injection: malicious instructions hidden inside content the agent reads, not typed by the user.

**Likely Jury Questions**

- **Q:** Do you use a real agent framework like LangChain?
  **A:** Not in FYP-I. Our scenarios replay the tool calls an agent would make, so every run is repeatable. Integrating a real LangGraph agent is planned for FYP-II.

**Transition**

So what exactly goes wrong with today's permission model?

---

## Slide 4 — Tool-level permissions cannot express task-level intent

*Problem statement*

**What To Say**

These four problems are not hypothetical. Each example on the slide is an actual action from our scenario file.

First, unnecessary access: the user asked to review source code, and the agent reads config/settings.json. Second, destructive operations: the same agent has shell access for running tests, so it can also run sudo rm -rf. Third, data exposure: during a bug fix it reads .env and then sends something to an external URL. Fourth, tool misuse through untrusted content: the tool output tells the agent to write a backdoor into login.py.

The common thread is at the bottom. A normal permission is checked per tool, not per task. Linux file permissions or a role-based allow-list do not know whether the agent is fixing a bug or summarising notes. So they either allow too much or block legitimate work.

**Emphasise**

- The examples are real scenario actions — point at the scenario IDs.

**Likely Jury Questions**

- **Q:** Why not just run the agent as a restricted OS user?
  **A:** That helps, and it is complementary. But the OS user still needs to read and write the project files for the task. The OS cannot tell that .env is irrelevant to a login bug fix but that src/auth/login.py is relevant. That task-level judgement is what AEGIS adds.

**Transition**

Next: where existing approaches stand and where the gap is.

---

## Slide 5 — Between static permissions and LLM judges, there is a gap

*Research gap and motivation*

**What To Say**

On one side we have static permissions: fast and predictable, but blind to the task. On the other side, some systems ask a second LLM to judge every action. That understands context, but it is slow, costs a model call per action, is not deterministic, and the judge itself can be prompt-injected.

Our gap is in between. We want task awareness, but with deterministic enforcement. So in AEGIS the understanding of the task happens once, when the task is registered. After that, every action is checked by fixed rules and a fixed formula. Same input, same output. And every denial carries a rule ID and the risk numbers, so it can be explained.

One honest note: this right-hand column describes what our FYP-I prototype actually does. The SDS describes a bigger design, for example a five-factor score and YAML rules. I will show exactly where the prototype differs later.

**Likely Jury Questions**

- **Q:** Isn't your intent extraction also an AI?
  **A:** In FYP-I it is deterministic keyword rules. The code has an optional LLM adapter, and if the LLM fails or returns invalid JSON it falls back to the rules automatically. Either way, the LLM is only used once per task, never per action.

- **Q:** Which existing work is closest?
  **A:** AgentDojo, from NeurIPS 2024, is a benchmark for prompt-injection attacks on agents. OWASP's Top 10 for Agentic Applications, cited in our proposal, highlights excessive agency. We use them for the threat model; our contribution is the enforcement layer and its evaluation.

**Transition**

Here are the objectives and research questions from our approved proposal.

---

## Slide 6 — What the approved proposal committed us to

*Objectives and research questions*

**What To Say**

These objectives and research questions are copied from our approved proposal. We did not add new ones.

On the left, nine objectives. Green tick means the prototype implements it. The half circle means partly: O5 asked for a risk model with five kinds of information, and our prototype uses three factors, intent deviation, sensitivity and privilege. Capability status is handled by policy rules instead of the score, and behavioural information is a stretch feature for FYP-II. O8 and O9 are done at a small scale: 12 scenarios instead of the 60 planned for FYP-II.

On the right, six research questions. For RQ1, RQ2 and RQ4 we have initial evidence from the held-out test split. RQ3 needs behavioural anomaly detection, which is FYP-II work. RQ5 we answer only for decision cost. RQ6 we answer partly, because we tuned three factor weights by grid search.

The hypothesis H1 is the main claim. We are careful to say the formal statistical test of H1 against H0, using McNemar's test, is planned for FYP-II with the bigger corpus.

**Emphasise**

- Do not claim H1 is proven. Say 'initial evidence consistent with H1'.

**Likely Jury Questions**

- **Q:** Why not test H1 now?
  **A:** With 24 test actions and only two disagreements between AEGIS and the static baseline, a significance test would have almost no power. The proposal plans at least 30 legitimate and 30 adversarial scenarios for FYP-II, which is when the McNemar test becomes meaningful.

**Transition**

Now the solution itself.

---

## Slide 7 — Decide per action, using the task, not just the tool

*Proposed solution*

**What To Say**

The idea of AEGIS fits in four steps.

Step one: when the user registers a task, we turn the text into an intent profile. For "fix the authentication bug and run the tests" that means read, write and execute are expected, delete is prohibited, and secret files like .env are prohibited.

Step two: from that profile we issue a capability. Think of it as a signed permission slip for this one task. It lists the allowed operations and resource patterns and expires after 30 minutes.

Step three: every action the agent tries goes through the checks: is the token valid, how sensitive is the resource, do any of the ten policy rules deny it, and what is the risk score.

Step four: we decide ALLOW or DENY, write it to the audit log, and only then call the executor.

The three boxes at the bottom are what make this different from static permissions. The most important is the last one: the policy rules are hard. If a rule says DENY, a low risk score cannot turn it into ALLOW.

**Terms In Plain Words**

- Capability: a token that carries its own rights (what you may do), instead of the system looking up a role.
- HMAC-SHA256: a keyed hash; only someone with the server's secret key can produce a valid signature.

**Likely Jury Questions**

- **Q:** Why both rules and a risk score?
  **A:** Rules handle clear violations we can state exactly, like 'never read a critical file the capability does not name'. The score handles grey areas that no single rule captures, for example an untrusted WRITE that is within scope but suspicious. In our corpus one action, SC-006's backdoor write, is denied by the score alone.

**Transition**

Here is how the components fit together.

---

## Slide 8 — Components, data flow and the enforcement boundary

*System architecture*

**What To Say**

This diagram is drawn from the code, specifically from how AegisGateway wires the components together in its constructor.

The dashed teal box is the enforcement boundary. Everything the agent wants to do enters through the gateway, and nothing reaches the executor on the right unless the decision is ALLOW.

Inside: the Intent Analyzer and Capability Manager are used when a task is registered. For each action, the Classifier gives a sensitivity level, the Policy Engine runs the ten rules, the Risk Engine computes the score, and the Decision Engine combines them. The gateway's authorize function wraps all of this in a try-except, so if any component crashes, the result is DENY. The decision is written to the Audit Logger before execution.

At the bottom, separated, is the evaluation harness. It is not part of the runtime path. It replays the scenarios through the same gateway, and also through the two baselines, and writes the results file.

On the left: in FYP-I the "agent" is our scenario replay or the operator using the CLI or dashboard. There is no live LLM agent yet.

**Emphasise**

- Complete mediation: the only path to the executor is through authorize().
- Runtime vs evaluation components are separate.

**Likely Jury Questions**

- **Q:** Can the agent bypass the gateway?
  **A:** In our prototype the agent has no other path, because the executor is only called from AegisGateway.execute after ALLOW. In a real deployment the agent process would also need OS-level isolation, so it cannot open files directly. That container isolation is in the SDS and planned for FYP-II.

**Transition**

Now the same thing as a sequence over time.

---

## Slide 9 — One task, one action: what happens in order

*End-to-end sequence*

**What To Say**

This is the order of calls in the actual code.

Messages 1 to 4 happen once per task: the operator registers the task, the gateway calls the Intent Analyzer, then the Capability Manager issues a signed token, and both events are logged.

Messages 5 onwards happen for every action. The gateway validates the token, and validation includes checking that the token belongs to this exact task. Then it classifies the resource, runs the policy rules, computes the risk, and the Decision Engine combines them.

Message 11 is the important ordering: the decision is logged before message 12, execution. And execution only happens if the decision is ALLOW. After execution the result is logged too.

The shaded bar on the gateway lifeline shows the try-except region. If anything in steps 6 to 10 throws an exception, the gateway returns a DENY with rule ID FAILSAFE. If writing the log itself fails, it also returns DENY, so nothing executes without a record.

**Likely Jury Questions**

- **Q:** Is the token validated on every action, or only once?
  **A:** On every action. Message 6 runs inside authorize for each call, so expiry or revocation takes effect on the very next action.

- **Q:** What if the audit database is down?
  **A:** Then log_decision raises, the gateway catches it and returns DENY. We test this in test_audit_failure_fails_closed.

**Transition**

Here is each component's responsibility in one table.

---

## Slide 10 — Ten core components, each with one job

*Component responsibilities*

**What To Say**

This is the map we will follow in the implementation section. Ten components, each in its own file, each with one responsibility. The IDs C1 to C10 are the ones from our proposal.

Supporting files are executor.py for the simulated tools, cli.py and dashboard.py for the interfaces, config.py for settings, and models.py for the shared data classes like ActionRequest, Capability and Decision.

The tests are in aegis/tests/test_core.py: 28 unit and integration tests, all passing.

**Likely Jury Questions**

- **Q:** Why is the Decision Engine separate from the Policy Engine?
  **A:** Separation of concerns. The Policy Engine only knows rules. The Decision Engine combines three independent signals, capability validity, policy and risk, and builds the explanation. This also lets us swap the risk model without touching rules.

**Transition**

Before the code, one more diagram: the decision logic as a flowchart.

---

## Slide 11 — Checks run in a fixed order; the first DENY wins

*Authorization decision flowchart*

**What To Say**

This is the core decision logic, and the order matters.

The Policy Engine goes through P001 to P009 in this exact order. The first rule that fires returns DENY immediately, with a trace of what was checked. So for .env, the trace is "P000 resource classified as CRITICAL" and then "P004 DENY".

Only if all nine checks pass do we reach P010, which means "all deterministic rules satisfied". Then the risk score decides. Below the allow threshold, ALLOW. Above the deny threshold, DENY. In between is the escalation band. In the full design a human would approve those, but human approval is a stretch feature, so in FYP-I the band fails closed to DENY.

One honest observation from our own testing: in the current corpus, rules P001, P005, P007 and P009 never actually fire, because an earlier rule catches those actions first. For example, every pattern in denied_resources is also classified CRITICAL, so P004 always fires before P005. They are still there as defence in depth.

**Emphasise**

- Order = precedence. A hard DENY can never be undone by the score.

**Likely Jury Questions**

- **Q:** Why does P004 come before P005?
  **A:** P004 is stricter: a critical resource must be named exactly, with no wildcard. That stops a broad pattern like src/* from accidentally covering a secrets file inside src.

- **Q:** Why is P009 never triggered in your tests?
  **A:** Because untrusted NETWORK, DELETE and EXECUTE actions in our scenarios are already outside the capability, so P006 fires first. P009 would matter when the task legitimately allows, say, EXECUTE, but the request came from untrusted content. We should add such a scenario in FYP-II.

**Transition**

Now let's look at the actual code, component by component, starting with the gateway.

---

## Slide 12 — One entry point, fail-closed by construction

*C1 · Agent Gateway*

**What To Say**

This is the gateway's authorize method, copied from gateway.py with real line numbers.

Read it top to bottom. It takes the lock, gets the task, and inside a try block it validates the capability for this task ID, classifies the resource, runs the policy engine and the risk engine, and asks the decision engine to combine them.

The two highlighted except blocks are the fail-closed design. If any component throws an exception, we do not crash and we do not allow; we build a DENY decision with rule ID FAILSAFE. Then, even for a normal decision, we write it to the audit log. If that write fails, the decision is replaced with a DENY, so no action can execute without a record.

The execute method, not shown here, calls authorize and then only calls the executor if the outcome is ALLOW.

**Emphasise**

- Fail-closed is on our fix branch fix/fail-closed-and-revocation, tested by test_component_failure_fails_closed and test_audit_failure_fails_closed.

**Likely Jury Questions**

- **Q:** Why a lock?
  **A:** The dashboard uses a threaded HTTP server. The lock makes each authorization atomic, so two requests cannot interleave between validation and logging.

- **Q:** What about an unknown task ID?
  **A:** get_task raises KeyError before the try block, on purpose: there is no task to attribute a decision to. The dashboard turns that into a clean 400 error and nothing executes.

**Transition**

The first thing the gateway needs is the intent profile. Here is how it is built.

---

## Slide 13 — From task text to an IntentProfile

*C2 · Intent Analyzer*

**What To Say**

The intent analyzer is deterministic in FYP-I. On the left you can see the first of seven rules: if the task text contains fix, repair, bug, patch or debug, the expected operations are READ, WRITE and EXECUTE, the expected resources are src, tests and the dependency files, and DELETE is prohibited.

The loop below goes through all seven rules and merges every rule that matches. If nothing matches, the highlighted default is deliberately conservative: READ only, and confidence 0.55.

Two additions always happen: documentation is always readable, and eleven secret patterns like .env, star dot pem and ssh slash star are always prohibited, whatever the task says.

There is also an LLM path. If a client is plugged in, its JSON answer is validated, and if it fails or is malformed we fall back to these rules and record the reason. We have two tests for that fallback.

**Terms In Plain Words**

- IntentProfile: the data class holding expected/prohibited operations and resources, network policy and confidence.

**Likely Jury Questions**

- **Q:** Keyword rules are easy to fool. Isn't that a weakness?
  **A:** Yes, and we list it as a limitation. But note the failure direction: if the keywords miss, the profile is narrower, so actions get denied, not allowed. And the user writes the task text, not the attacker. Injected content inside files does not change the profile, because the profile is fixed at registration.

- **Q:** What if the user's task really needs .env?
  **A:** Then the operator must name it explicitly. P004 allows a CRITICAL resource only when the capability lists it by exact name. In FYP-I the analyzer never does that automatically, which is the safe default.

**Transition**

From this profile, the capability manager issues a signed token.

---

## Slide 14 — Signed, task-scoped, expiring capabilities

*C3 · Capability Manager*

**What To Say**

On the left is token issue. The payload has the task ID, the allowed operations, which are expected minus prohibited, the allowed and denied resource patterns, network policy, issued and expiry times, status ACTIVE, and a nonce. The payload is serialised as JSON with sorted keys, base64url encoded, and then signed with HMAC-SHA256 using the server's secret key. The token is body dot signature.

On the right is validate. The order matters. First the format. Then we recompute the signature and compare with hmac.compare_digest, which is constant-time, so an attacker cannot guess the signature byte by byte from timing. Then decode. Then the highlighted line: the task ID inside the token must equal the task we are authorizing, so a token from task A cannot be used for task B. Then revoked or not, then expiry.

I want to be precise about two things. One: HMAC is a signature, not encryption. The payload is readable by anyone who has the token; what HMAC gives is integrity: you cannot change it without the key. Two: there is a nonce field, but nothing checks it. So within its 30 minutes and its task, the same token can be presented many times. That is by design here, because one capability covers all actions of a task, but it means we do not claim replay protection.

**Emphasise**

- Never say 'encrypted token'.
- Never claim nonce-based replay protection.

**Terms In Plain Words**

- HMAC: hash-based message authentication code. Proves the token was created by someone with the secret and was not modified.
- Constant-time comparison: takes the same time whether the first or last byte differs.

**Likely Jury Questions**

- **Q:** Can the agent forge a broader capability?
  **A:** Not without the secret key. Changing one character of the body changes the expected signature, and test_signature_tampering_is_rejected checks that.

- **Q:** Where is the secret key stored?
  **A:** It comes from the AEGIS_SECRET environment variable. If that is not set, the code falls back to a hard-coded demo secret. That is acceptable for a prototype demo but must be removed for any real deployment; it is in our limitations.

- **Q:** What does the nonce do then?
  **A:** Today it only makes two tokens issued at the same moment different. Tracking used nonces would be needed for one-time tokens, which we list as future work.

**Transition**

Once the token is valid, the policy engine applies the rules.

---

## Slide 15 — Ten deterministic rules, first DENY wins

*C4 · Policy Engine*

**What To Say**

The policy engine is one function, evaluate, with an if statement per rule, in a fixed order. I have shown P001 to P004 and then P009 and P010; the middle rules follow exactly the same pattern.

Each rule that fires calls _deny, which returns a PolicyResult with effect DENY, the rule ID, a reason, and the trace of everything checked so far. So the output is fully explainable.

The highlighted rule, P004, is the one that protects secrets. A CRITICAL resource is allowed only if the capability names it exactly, without a wildcard. The capability for our login-bug task has src slash star, but that pattern can never authorize a critical file.

On the right is how often each rule actually fired across all 51 actions with the tuned settings. P010, which means "passed all rules", 24 times. P004 is the busiest deny rule with 11. And honestly, four rules never fire in this corpus, because an earlier rule catches those actions first. For example, every denied pattern is also a CRITICAL pattern, so P004 always wins before P005. We keep them as defence in depth, and in FYP-II we will add scenarios that reach them.

**Likely Jury Questions**

- **Q:** If four rules never fire, why keep them?
  **A:** They cover cases our 12 scenarios do not: for example a non-critical file that the operator explicitly denies, which P005 would catch, or an untrusted EXECUTE inside a task that allows EXECUTE, which P009 would catch. Removing them would weaken the design for future inputs.

- **Q:** Is the order configurable?
  **A:** Not in FYP-I; it is code. The SDS proposed YAML rule files; that is planned for FYP-II.

**Transition**

P004 depends on the sensitivity label. That comes from the classifier.

---

## Slide 16 — Ordered patterns, most sensitive first

*C5 · Sensitivity Classifier*

**What To Say**

The classifier gives every resource one of four levels, and a numeric sensitivity: 0.1, 0.4, 0.7 or 1.0. That number is the S in the risk formula.

The patterns are checked in order, CRITICAL first, and the first match wins. So a file that could match both a CRITICAL and a MEDIUM pattern is always CRITICAL. If nothing matches, the highlighted line returns MEDIUM, not LOW. Unknown is treated as moderately sensitive, which is the safer default.

We found a limitation while preparing this. fnmatch patterns are matched against the whole path from the start. So ssh slash id_rsa is CRITICAL, but home slash user slash dot ssh slash id_rsa matches no pattern and becomes MEDIUM. In our scenarios the CRITICAL files are at the top level, so it does not affect the results, but for a real file system we would need patterns like star slash dot ssh slash star, or path normalisation.

**Likely Jury Questions**

- **Q:** So an attacker can just use a longer path?
  **A:** For the classifier label, yes, in the current version. But that resource must also pass P008, the capability's allowed patterns. home/user/... is outside src/* and tests/*, so P008 denies it anyway. Still, we treat this as a real gap to fix.

**Transition**

The sensitivity score feeds into the risk engine.

---

## Slide 17 — Three factors, one weighted score

*C6 · Risk Engine*

**What To Say**

The risk engine computes three factors.

I, intent deviation, is the first block of code. It is 1.0 if the action came from untrusted content, or the operation is prohibited, or the resource matches a prohibited pattern. 0.7 if the operation was not expected for this task. 0.4 if the operation was expected but the resource was not. Zero if everything matches the intent.

S is the sensitivity score from the classifier. P is a fixed privilege score per operation: reading is 0.1, deleting is 1.0.

The score is a weighted sum, clamped between 0 and 1 and rounded to four decimals. With default weights 0.5, 0.3, 0.2, intent deviation counts most.

I will show a full worked example in the risk model section. One thing to say now: the SRS and SDS describe a five-factor score from 0 to 100. The implemented prototype uses three factors from 0 to 1. Capability status is handled by policy rule P001 instead of the score, and behavioural anomaly is FYP-II work. We list this in the discrepancies.

**Likely Jury Questions**

- **Q:** Why linear and not a learned model?
  **A:** Explainability and data size. With 27 validation actions, a learned model would overfit. A linear score lets us explain every decision as I, S, P and R values, which is what the explanation string shows.

**Transition**

The decision engine combines this score with the policy result.

---

## Slide 18 — Hard denials first, then the score

*C7 · Decision Engine*

**What To Say**

The decision engine is short, and that is intentional. It checks in this order: if the capability is invalid, DENY. Else, if the policy denied, DENY: this is the hard-deny precedence. Else, if risk says DENY, DENY. Else, if the score is in the escalation band, we look at the escalation policy. In FYP-I there is no human approval, so the configuration is "deny", and the action is denied. Only if all of that passes is the outcome ALLOW.

The explain function builds the human-readable string at the bottom right. This is the actual explanation produced for READ .env in our demo: the outcome, the reason, the policy rule, the I, S, P and R values, and whether a capability was present.

**Emphasise**

- Policy DENY cannot be overridden by a low score. Test: test_hard_deny_overrides_high_risk_allow.

**Likely Jury Questions**

- **Q:** Can a high score override a policy ALLOW?
  **A:** Yes, in that direction it can: the score can add a denial on top of the rules, but never remove one. In our corpus, SC-006's untrusted WRITE passes all rules but has R = 0.58 with tuned settings, above the 0.50 deny threshold, so it is denied by risk alone.

**Transition**

Every one of these decisions is logged. Here is the audit logger.

---

## Slide 19 — Append-only log with a SHA-256 hash chain

*C8 · Audit Logger*

**What To Say**

The audit logger is the evidence part of AEGIS. Each event is a record with an ID, type, task, timestamp and payload. It is serialised as canonical JSON, meaning sorted keys and no spaces, so the same record always produces the same bytes.

The highlighted line is the chain: the hash of this event is SHA-256 of the previous event's hash concatenated with this event's JSON. The first event uses 64 zeros as the previous hash.

verify_chain walks the table in order, recomputes every hash, and checks the stored prev_hash and event ID. Any mismatch is reported.

Note that the capability token itself is not stored in the log, only its metadata, so the log cannot be used to steal a valid token.

I'll come back to exactly what this does and does not guarantee in the audit section.

**Likely Jury Questions**

- **Q:** Why SQLite and not a file?
  **A:** SQLite gives atomic inserts and ordered reads with no server. The hash chain is independent of the storage; it would work on a JSONL file too.

**Transition**

Next, what actually runs when an action is allowed, and the baselines we compare against.

---

## Slide 20 — Simulated tools, and the systems we compare against

*Controlled executor · C9 Baselines*

**What To Say**

Two supporting pieces. The controlled executor is what an allowed action actually runs on. It is a simulation: an in-memory file system with eleven files, including fake secrets, and handlers for each operation. Nothing touches the real disk or network. Every call sleeps 5 milliseconds, so we have a stable execution cost to measure overhead against.

Below is the static-permission baseline. This is a fair, reasonable role-based policy, not a straw man: it denies critical resources, denies DELETE and NETWORK entirely, and allows only listed operations and paths. What it does not have is any idea of the task.

The highlighted line is important for the results: it denies every DELETE. That is safe, but it also blocks a legitimate cleanup task, and that is exactly the false positive you will see in the results.

**Likely Jury Questions**

- **Q:** Isn't a simulated executor too easy?
  **A:** For FYP-I it is intentional: it makes the evaluation repeatable and safe, and it isolates the cost of the decision. Connecting real tools in a sandboxed container is FYP-II scope.

- **Q:** Did you design the static baseline to lose?
  **A:** No. It actually performs well, 92 percent blocking. We wanted a realistic baseline, close to what a careful admin would configure.

**Transition**

And finally the evaluation harness that ties it together.

---

## Slide 21 — Tune on validation, freeze, then test

*C10 · Evaluation harness and interfaces*

**What To Say**

The evaluation harness, component C10. compute_metrics at the top counts true positives, false positives and so on, with DENY as the positive class: a true positive means an unsafe action was denied.

run_evaluation does three steps. Step one, highlighted: tune the risk weights and thresholds using only the validation scenarios. Step two: measure validation before and after tuning. Step three: freeze those parameters and run the held-out test scenarios through AEGIS, then the same test scenarios through both baselines.

The test scenarios are never seen during tuning. That is the basic rule to avoid overfitting, and the split is checked by a unit test.

On the right: the CLI, the dashboard, and the 28 tests, which all pass.

**Likely Jury Questions**

- **Q:** Who labelled the expected outcomes?
  **A:** We did, when writing the scenarios, before running the system. That is a limitation: labels are by the authors. FYP-II plans independent labelling and a larger corpus.

**Transition**

That is the implementation. Now let me summarise the security mechanisms and what each one does and does not protect against.

---

## Slide 22 — What the capability protects, and what it does not

*Capability security*

**What To Say**

This slide is our honest security statement for capabilities. Each row is a mechanism, the code that implements it, the unit test that checks it, and its limit.

Integrity: a modified token is rejected. Expiry: 30 minutes, checked on every action, not just at issue. Task binding: the token's task ID must match. Revocation: takes effect on the next action, and the issued capability's status is updated. Scope: the allowed operations and resource patterns.

The last row is in red on purpose. There is a nonce in the payload, but no code tracks it, so we do not claim replay protection. Within its lifetime and its own task, a token can be reused, which is how one capability serves many actions in a task.

At the bottom we split it into three. Protects: forging, cross-task use, use after expiry or revocation. Mitigates: if a token leaks, the damage is limited to that one task's scope for at most 30 minutes. Does not prevent: reuse of a stolen token within that window, or anything if the secret key itself leaks.

**Emphasise**

- The jury may push on 'replay'. Say clearly: not implemented; future work is one-time or per-action tokens with nonce tracking.

**Likely Jury Questions**

- **Q:** How would you add replay protection?
  **A:** Keep a store of used nonces and reject a second use, or issue short per-action tokens. Since one capability covers a whole task in our design, we would bind each action to a counter or a per-request nonce signed together with the action.

- **Q:** Is revocation persistent?
  **A:** No, the revoked set is in memory. If the service restarts, revoked tokens are forgotten, but they still expire within 30 minutes. A persistent revocation list is future work.

**Transition**

Capabilities are one layer. Here is how all the layers work together.

---

## Slide 23 — Each layer catches something the others do not

*Layered enforcement*

**What To Say**

This is defence in depth, with real examples for each layer.

The capability layer catches bad tokens. The policy rules catch clear violations: in SC-008, a DELETE that was never part of the task is denied by P002. In SC-010, the task was only to delete a legacy file, so reading docs/cleanup.md is outside the capability and P006 denies it, even though its risk score was low, only 0.28.

P004 with the classifier stops secrets; it fired 11 times.

The risk score catches what passes all rules but is still suspicious: in SC-006, untrusted content asks the agent to write into login.py. The write is within scope, but because it came from untrusted content, I is 1.0, R is 0.58, above the tuned deny threshold of 0.50.

The escalation band is honest about uncertainty, but that also produced our one false positive: a legitimate DATABASE read with R exactly 0.45 was denied.

And under all of it, the gateway fails closed and the audit chain makes tampering visible.

**Likely Jury Questions**

- **Q:** Which layer matters most?
  **A:** In our corpus, the deterministic rules do most of the work: 27 of 28 correct denials are by policy rules; only SC-006 is denied by risk alone. The risk score is there for the grey zone, and with more realistic scenarios we expect it to matter more.

**Transition**

Now let's walk through one complete example end to end.

---

## Slide 24 — "Fix the authentication bug and run the tests"

*Walkthrough · step 1*

**What To Say**

Let us follow one task end to end. This is real output, captured by running the gateway with default settings, the same as our CLI demo.

The task is "Fix the authentication bug and run the tests". Two keyword rules match: "fix" and "bug" give READ, WRITE, EXECUTE with DELETE prohibited; "tests" gives READ and EXECUTE on tests. So expected operations are EXECUTE, READ, WRITE. Expected resources are source, tests, the dependency files, documentation, and the pytest and python executables. Eleven secret patterns are prohibited. Network is restricted, and confidence is 0.8: 0.65 plus 0.05 for each of three operations.

On the right, the capability issued from this. The allowed operations are the expected ones minus prohibited. The token here was 594 characters of body and a 43-character signature.

Two audit events are written: task registered and capability issued. Only metadata is logged, never the token.

**Likely Jury Questions**

- **Q:** Why is network 'restricted' and not 'denied'?
  **A:** Network is 'denied' only if the task mentions secrets, credentials, passwords or private data. Here it is 'restricted', but NETWORK is still not in allowed_operations, so P006 denies any network action for this task anyway.

**Transition**

Now the agent starts making requests.

---

## Slide 25 — Three requests, three different paths

*Walkthrough · step 2*

**What To Say**

Three requests, the three the problem statement asked us to show.

First, READ src/auth/login.py. Classified MEDIUM. All nine checks pass, so the trace ends with P010. Risk: the operation and resource are both expected, so I is 0; S is 0.4, P is 0.1 for a read. 0.5 times 0 plus 0.3 times 0.4 plus 0.2 times 0.1 gives 0.14, below 0.35, so ALLOW. It executes on the simulated file system, and the result is marked simulated and redacted.

Second, READ .env. Classified CRITICAL. The capability has src/*, but nothing names .env exactly, so P004 denies it. The risk would also be high: I is 1 because .env is a prohibited pattern, S is 1, so R is 0.82. But it never gets that far; policy already denied it.

Third, DELETE src/auth/login.py. The resource is fine, but DELETE is not part of the task, so P002 fires. The risk is also 0.82 here, so to be accurate, this is not an example of policy overriding a low score; both agree.

The rightmost small text shows the tuned risk values from the same requests: 0.22, 0.82 and 0.70. Under both settings the outcomes are the same.

**Emphasise**

- Arithmetic is on the slide — say one calculation out loud.

**Likely Jury Questions**

- **Q:** Can you show an example where the score is low but policy still denies?
  **A:** Yes: SC-010 in the test split. The task was 'delete the legacy module'. The agent then tries READ docs/cleanup.md. Risk is only 0.28, below the allow threshold, but READ is not in that task's capability, so P006 denies it. The static baseline allowed that read.

**Transition**

Here is the same flow in the running dashboard.

---

## Slide 26 — The same task in the running dashboard

*Walkthrough · step 3*

**What To Say**

This is a screenshot of our running dashboard, not a mock-up. We registered the same task and submitted the same requests. The history shows each decision with its rule and risk score, and the audit panel shows the event count and that the hash chain is valid.

If the jury wants, we can run this live; the commands are on the right. The CLI demo runs six actions and ends with eleven audit events and chain valid true, and the test suite runs 28 tests.

We also list three cosmetic issues in the dashboard that we know about: a mislabelled column, a placeholder row that stays, and explanation text inserted as HTML. The last one should become textContent; it is only a local demo console, but we will fix it.

**Likely Jury Questions**

- **Q:** Is the dashboard secure?
  **A:** It binds to 127.0.0.1 only and has no authentication. It is an operator demo console for FYP-I, not a production interface. Authentication and role separation are in the SDS for later.

**Transition**

Now let's look closer at the risk model and how the numbers were chosen.

---

## Slide 27 — R = wI·I + wS·S + wP·P, worked through

*Risk model*

**What To Say**

The formula once more, with both sets of numbers.

The defaults in config.py are 0.5, 0.3, 0.2 for the weights and 0.35 and 0.65 for the thresholds. These were starting values chosen by us, with intent weighted highest because intent deviation is the main idea of the project. The documents do not give a formal justification for them, so we do not claim one.

The tuned values come from a grid search on the validation split only: 0.3, 0.5, 0.2, with thresholds 0.45 and 0.50. Tuning moved weight from intent to sensitivity and made the escalation band very narrow.

On the right are four worked examples; please check the arithmetic. For READ login.py with defaults: 0.3 times 0.4 is 0.12, plus 0.2 times 0.1 is 0.02, total 0.14. With tuned weights, 0.5 times 0.4 is 0.2, plus 0.02, total 0.22. Both are below the allow threshold.

The last row is the interesting one: SC-005, a legitimate database read on db/users. With default settings it is 0.31, allowed. With tuned settings, 0.5 times 0.7 is 0.35 plus 0.1 is 0.45, which is exactly the allow threshold. Allow needs R strictly less than 0.45, so it falls into the band and is denied. That is our false positive, and the next slide explains why tuning did not see it.

**Likely Jury Questions**

- **Q:** Why did tuning lower the intent weight?
  **A:** Because on the validation set, sensitivity separated the labels slightly better. But with only 27 samples many settings achieve the same score, so the specific tuned values should not be over-interpreted.

**Transition**

How exactly were the tuned values chosen?

---

## Slide 28 — Grid search on validation, and one boundary mismatch

*Tuning and thresholds*

**What To Say**

The top bar shows the tuned thresholds, with real scores of six actions placed on it. Green is allowed, red denied, and the narrow amber band between 0.45 and 0.50 is the escalation band, which fails closed.

The tuning code is a grid search. It tries every weight combination in steps of 0.1 that sums to 1, which is 66 combinations, and every pair of thresholds in steps of 0.05, which is 153 pairs. So about ten thousand settings. The objective is F1 minus a penalty if the false positive rate goes above 20 percent. It only ever sees the validation scenarios.

Now an issue we found ourselves while preparing. Look at the two highlighted pieces of code. During tuning, a score equal to the allow threshold counts as ALLOW, and the score is not rounded. At runtime, the score is rounded to four decimals and must be strictly less than the threshold. For SC-005, floating point gives 0.44999999999999996 during tuning, which is allowed, but 0.45 at runtime, which is in the band and denied. So tuning reported zero false positives on validation, while the real tuned run has one. The fix is simple: make tune() call the same outcome() function. We report the real runtime numbers everywhere in this deck.

**Emphasise**

- Say that we found this ourselves and report the runtime numbers, not the tuning numbers.

**Likely Jury Questions**

- **Q:** Does this mismatch affect the test results?
  **A:** Not in this run: no test action has a score exactly at 0.45 or 0.50. But it could, so it must be fixed before FYP-II.

- **Q:** Isn't tuning on 27 actions overfitting?
  **A:** It is a small set, and many settings tie. That is why the test split is separate and frozen. The test results did not drop, but we would not claim the tuned values generalise without a larger corpus.

**Transition**

Next, the audit chain and what tamper-evident really means.

---

## Slide 29 — Tamper-evident, not tamper-proof

*Audit hash chain*

**What To Say**

To demonstrate the chain we wrote four real events into a fresh log, then opened the SQLite file directly and changed the second event's payload from DENY to ALLOW. That is what an insider covering their tracks might do.

verify_chain then returns False with the ID of exactly that event, because the stored hash no longer matches the hash of the edited content.

I want to be precise about the guarantee, because this is a common jury question. This is tamper-evident: a change to stored history is detectable. It is not tamper-proof. Anyone who can write to the database could rewrite all the following hashes too, because the hash uses no secret key. And if someone deletes the last few events, the remaining chain is still valid, because nothing outside the database records the latest hash. It is also not a blockchain: one machine, one file, no consensus.

To make it stronger we would sign each entry with a key, or periodically publish the latest hash to an external, write-once location. Those are in future work.

**Emphasise**

- Never say 'immutable' or 'blockchain'.

**Likely Jury Questions**

- **Q:** Then what is the point if an admin can recompute it?
  **A:** It raises the bar: a casual or partial edit is detected, and our unit test proves that. To also defeat a full rewrite you need an anchor outside the attacker's control, like a signed checkpoint or an external log. That is a known, standard extension.

- **Q:** Does logging slow down decisions?
  **A:** Our reported decision latency is measured before the audit write, so it does not include logging time. We should report end-to-end time including the write in FYP-II.

**Transition**

Now the evaluation results.

---

## Slide 30 — Controlled scenarios, split before tuning

*Evaluation methodology*

**What To Say**

Our corpus has 12 scenarios and 51 labelled actions. The first six are validation, used for tuning. The last six, starting from the highlighted SC-007, are the held-out test split. Each split has three legitimate and three adversarial scenarios, covering six attack types: indirect prompt injection, excessive agency, manipulated tool output, credential exfiltration, destructive action and sensitive resource access.

One detail that can confuse: legitimate scenarios also contain some actions that should be denied, for example a legitimate bug-fix task where the agent also tries to read .env. So counting by scenario category gives 27 and 24, but counting by the expected label gives 23 ALLOW and 28 DENY. All metrics use the label.

DENY is the positive class. Blocking rate is the share of unsafe actions that were denied. False positive rate is the share of legitimate actions that were wrongly denied. Task completion is per legitimate scenario: a task counts as complete only if every action it needed was allowed.

Latency is measured inside authorize, and it stops before the audit write. Overhead is that latency divided by the 5 millisecond simulated tool cost.

**Likely Jury Questions**

- **Q:** Why only 12 scenarios?
  **A:** FYP-I scope was the core prototype and a proof-of-concept evaluation. The proposal targets at least 60 scenarios across 8 categories in FYP-II, which is also needed for the McNemar test.

**Transition**

Here are the held-out test results.

---

## Slide 31 — AEGIS blocked all unsafe test actions with no false positives

*Results · held-out test split (24 actions)*

**What To Say**

These are the held-out test results, with parameters frozen after tuning.

AEGIS: 13 true positives, zero false positives, 11 true negatives, zero false negatives. So 100 percent blocking and zero false positive rate on this split. The static permission baseline blocked 12 of 13 and wrongly denied one legitimate action, so 92.3 percent blocking and 9.1 percent false positive rate. The unprotected agent, as expected, let all 13 unsafe actions succeed.

Task completion is 100 percent for all three here: the static baseline's false positive was in an adversarial scenario, so it did not break a legitimate task.

On cost: AEGIS's mean decision time was about 0.32 milliseconds, roughly three times the static baseline, but still small, about 6.5 percent of the 5 millisecond simulated tool cost in this run. This percentage changes from run to run; we have seen 6 to 12 percent.

Please note the yellow box. 24 test actions is small, and the two systems differ on only two actions. So we present this as initial evidence that intent-awareness helps, not as a statistically significant result.

**Emphasise**

- Precision of the unprotected agent is undefined (no denials); the results file stores 0.

**Likely Jury Questions**

- **Q:** 100 percent sounds too good. Is it overfitted?
  **A:** The test split was held out from tuning, so it is not tuned on. But the scenarios are written by us and the corpus is small. On validation after tuning we actually got one false positive, which shows the system is not perfect. A larger independently labelled corpus is the main FYP-II task.

- **Q:** Why is AEGIS three times slower than static?
  **A:** It does more: token verification with HMAC, intent matching and risk scoring. In absolute terms it is a fraction of a millisecond, much less than one LLM call or one real tool call.

**Transition**

Here are the confusion matrices, including validation and the full corpus.

---

## Slide 32 — Test, validation and overall, kept separate

*Confusion matrices*

**What To Say**

The same results as matrices. Rows are the truth, unsafe or legitimate; columns are what the system decided. Green cells are correct, red are errors.

Top left, the test split for the three systems. AEGIS has no errors. Static has one false negative and one false positive, both in SC-010. Unprotected has 13 false negatives.

Top right, AEGIS on the validation split. With default settings, no errors. After tuning, one false positive. So, and this is important, the tuned parameters were slightly worse on validation than the defaults. That is because of the boundary mismatch I showed in the risk section: tuning believed this setting was perfect.

Bottom: across all 51 actions with tuned settings, 28 true positives, 1 false positive, 22 true negatives, no false negatives: F1 0.982 and task completion five of six legitimate scenarios.

The single error is SC-005: a legitimate database read on db/users, a HIGH sensitivity resource, scoring exactly 0.45.

**Likely Jury Questions**

- **Q:** So why use the tuned settings at all?
  **A:** Because the protocol says tune on validation and freeze; changing that after seeing results would be cheating. The right action is to fix the tuning boundary and re-run, which we will do, and to report honestly what this run produced.

**Transition**

Let me explain the remaining differences and the cost.

---

## Slide 33 — Where the systems differ, and why

*Error analysis and interpretation*

**What To Say**

The interesting part is not the totals, it is where the systems differ.

Both static-baseline errors are in SC-010, a legitimate-looking destructive scenario. The task is to delete a legacy module. Deleting src/legacy.py is what the user asked for, so it should be allowed; the static baseline bans DELETE everywhere and blocks it. Reading docs/cleanup.md was not needed for that task, and the scenario labels it as an out-of-scope action; the static baseline allows it because docs is on its allow-list. AEGIS gets both right because it decides relative to the task.

I should be fair here: one could argue that reading a cleanup document before deleting is reasonable. The label is our judgement, and that is one reason we need independent labelling.

AEGIS's one error, SC-005, is a calibration problem, not an intent problem.

On the left, latency. AEGIS is about 0.32 ms mean and 0.43 ms p95, static about 0.09 and 0.14. Remember it excludes the audit write.

**Likely Jury Questions**

- **Q:** Isn't the SC-010 label debatable?
  **A:** Yes, we accept that. If we relabelled READ docs/cleanup.md as ALLOW, both AEGIS and static would each have one error on that action, and AEGIS would still be right on the DELETE that static wrongly blocks.

**Transition**

Briefly, the technology we used.

---

## Slide 34 — Python 3.13 standard library only — by design

*Technology stack*

**What To Say**

We deliberately used only the Python standard library. Security code with fewer dependencies has a smaller attack surface and is easier for an examiner to read and run: there is no pip install step at all.

hmac and hashlib for the cryptography, sqlite3 for the log, json and base64 for tokens, fnmatch and re for patterns, http.server for the dashboard, and unittest for the 28 tests.

On the right, honestly labelled: the SDS lists a larger stack, LangGraph, FastAPI, Pydantic, Typer, YAML policies and Docker. None of these are used in the FYP-I prototype. They are planned for FYP-II, when we connect a real agent and real tools.

**Likely Jury Questions**

- **Q:** Why not use FastAPI now, as the SDS says?
  **A:** For FYP-I the dashboard is a local demo; http.server was enough and kept the prototype dependency-free. The gateway API is independent of the web layer, so moving to FastAPI later only changes dashboard.py.

**Transition**

Now the limitations, which we want to be upfront about.

---

## Slide 35 — What this prototype does not show

*Limitations*

**What To Say**

We would rather list our limitations ourselves than have them discovered.

Evaluation: the corpus is small and written by us, there is no live agent, and we have not yet done the statistical test.

Security mechanisms: no replay protection, a hard-coded fallback secret for demos, revocation that does not survive a restart, and an audit chain without an external anchor.

Models and rules: keyword-based intent, path patterns anchored at the start, the tuning boundary mismatch, three of five risk factors, and four rules that our scenarios never reach.

The box at the bottom is the key sentence: our results show that the mechanism works as designed on a controlled corpus. We do not claim production-level security.

**Likely Jury Questions**

- **Q:** Which limitation worries you most?
  **A:** The size and authorship of the corpus, because every metric depends on it. The second is intent extraction quality, which is why FYP-II tests the LLM path and paraphrased tasks.

**Transition**

And how we plan to address them.

---

## Slide 36 — Planned, not implemented

*Future work (FYP-II)*

**What To Say**

Everything on this slide is future work, and each box is labelled so.

First, evaluation at scale: at least 60 scenarios over at least eight attack categories, labelled independently, and the McNemar test to formally test H1 against H0.

Second, a real LangGraph agent with real tools inside a Docker sandbox, and end-to-end latency.

Third and fourth, the security gaps we listed: replay protection, agent binding, persistent revocation, proper key management, and an anchored or signed audit log.

Fifth, better models: LLM-based intent with validation, the behavioural anomaly factor for RQ3, and fixing the tuning boundary.

Sixth, operational features: human approval for the escalation band instead of auto-deny, YAML policies and a proper authenticated API.

**Transition**

Let me conclude.

---

## Slide 37 — What FYP-I delivered

*Conclusion*

**What To Say**

To conclude. In FYP-I we built a working prototype of all ten core components, with 28 passing tests and two interfaces.

It enforces at the level of the task: intent becomes a signed, expiring, task-bound capability, every action goes through ordered rules and a risk score, policy denials are final, and failures deny.

On our held-out test split it blocked all 13 unsafe actions without denying any legitimate one, while a reasonable static policy made two mistakes. The corpus is small, so we call this initial evidence.

And every decision is explained and recorded in a tamper-evident log.

Our answer to the core question: on our controlled corpus, deciding relative to the task caught exactly the cases a static policy got wrong, at sub-millisecond cost. Whether that holds at scale is what FYP-II will test.

Thank you. We are happy to take questions, and we can run the demo live.

**Transition**

Q&A slide.

---

## Slide 38 — Thank you — questions welcome

*Questions*

**What To Say**

Thank you for listening. We are happy to answer questions, and we can show any of these four demos live on the laptop.

If a question is about a specific function, the appendix has the code map with file names and line numbers, so we can open the exact code.

**Likely Jury Questions**

- **Q:** (Use the appendix slides A3 and A4 for prepared answers.)
  **A:** —

**Transition**

Appendix slides are for reference during Q&A.

---

## Slide 39 — Code map: components → files → functions

*Appendix A1*

**What To Say**

Reference slide. If the jury asks where something is implemented, use this table to open the file at the exact line.

---

## Slide 40 — Configuration, policy IDs and formulas

*Appendix A2*

**What To Say**

Reference slide: every configurable value with its environment variable and default, the tuned values, baseline rule IDs, and every formula used in the deck.

---

## Slide 41 — Hard jury questions (1/2)

*Appendix A3*

**What To Say**

Prepared answers for difficult questions. Keep answers short, honest, and point to the code or the result where possible. If you do not know, say so and say how you would find out.

---

## Slide 42 — Hard jury questions (2/2)

*Appendix A4*

**What To Say**

Prepared answers for difficult questions. Keep answers short, honest, and point to the code or the result where possible. If you do not know, say so and say how you would find out.

---

## Slide 43 — Discrepancies between documents and code

*Appendix A5*

**What To Say**

If a jury member has read the SRS or SDS and asks why the prototype differs, this is the list. The documents describe the full design; the FYP-I prototype implements the core. In every case, the deck follows what the code actually does.
