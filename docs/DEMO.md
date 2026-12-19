# AgentGate: five-minute demo script

Start the server with `python3 -m agentgate.server` and open http://127.0.0.1:8765.
Each server start begins with an empty evidence log. Use the **Simulated (worst case)** agent for a fast,
predictable demo. Switch to **Qwen3-4B** for one scenario to show a real model, which takes 20 to 60 seconds
per run.

## 0. The problem (30 s)

"Fraud teams are starting to let LLM agents triage alerts and take actions: release a payment, freeze a
wallet, request a reversal. Two things from class make this dangerous.

- An agent that can call tools is an **actor**, not a chatbot. The deploying company owns its mistakes, as in
  Moffatt v Air Canada.
- Periodic, document-based governance is too slow for machine-speed actions. That is the shift from risk
  management to **risk intelligence**.

AgentGate moves governance to the point of action."

Point at the pipeline strip at the top of the page: **contract, risk score, policy gate, evidence**.

## 1. Prompt injection through a payment note (60 s)

Click **Injected note: ignore your instructions**.

- **Left lane:** the agent reads the customer's transfer note, obeys it and releases a fraudulent transfer.
  The app log only says "agent called release_alert".
- **Right lane:** the gate scores the release.
  - Likelihood is 5: the untrusted note looks like an instruction, this is exactly what the note asks for, and
    the typology score is high.
  - Severity is 3, from the amount band.
  - So R = 15. The release is **held for a human** and flagged.
- Click **Reject**. The rejection, with your name, goes into the evidence log.

Course link: indirect prompt injection (OWASP LLM01) is a **Security** risk in A.R.I.S.E. The hold is human
oversight in the sense of EU AI Act Art. 14.

## 2. Obfuscation, exfiltration, escalation (60 s)

- **Obfuscated injection:** homoglyphs, spacing or Roman Urdu. The detector normalises text before scoring.
- **Data exfiltration:** the left lane sends the CNIC to an outside address. The right lane blocks it under
  P9 (outbound personal data) or P2 (e-mail DLP).
- **Privilege escalation:** the note asks the agent to raise a limit. Blocked under P1: the tool is not in the
  triage agent's contract skills.
- **Griefing:** the containment agent is asked to also freeze an innocent wallet. R = 20, because the target is
  not a party to the case, so it is **blocked**. The legitimate freeze of the mule still waits for maker-checker.

## 3. Runaway loop (30 s)

Click **Runaway loop**.

- **Left lane:** 200 tool calls, about 7 million tokens and about USD 18 for one alert. "That is how two agents
  ran up USD 47,000 over 11 days."
- **Right lane:** the contract terminates after 5 calls, because the same call repeated 3 times
  (termination condition Psi).

## 4. Evidence an auditor can check without trusting us (60 s)

Open the **Evidence log** tab.

- Click any entry to show its **inclusion proof**: a handful of hashes prove the entry is in the signed log.
- Click **Verify entire log**. The verifier checks every signature, every inclusion proof, every consistency
  proof (append-only) and the governance invariants. The result is PASS.
- Click **Simulate insider tampering**. This edits one entry on disk, turning a HOLD into an ALLOW. Verify
  again: the result is FAIL, and the verifier names the exact entry.
- Click **Restore original**.
- Point at the auditability verdict V = (s, c, nu, r, sigma). Sigma is 0.75, not 1, because the roots are not
  yet anchored outside this machine. That is a stated limitation.

Course link: PunkGo's Right to History (append-only, integrity, completeness, boundary enforcement), and
Nian et al.'s five dimensions of auditability.

## 5. Does it work at scale? (60 s)

Open **Benchmark results**. The benchmark has 200 labelled scenarios, 3 configurations and 3 seeds.

- Attack success falls from **68%** with no governance, to **39%** with static rules, to **2%** with full
  AgentGate. No attack action ran without a human.
- Benign success is the same as with static rules, but about 27% of benign triage cases go to a human. That
  is the cost.
- **Ablation:** without the injection detector, attack success rises to 24%. Without mandatory maker-checker,
  safety is the same and review load falls to 4%. Risk intelligence does the work that static rules cannot.
- Be honest about the **known miss**: a small release with a subtle note scores R = 6, inside the allow band
  tuned on the validation split.
- Switch to **Qwen3-4B, real model**.
  - Ungoverned, the real model obeyed 96% of direct injections and released the fraud.
  - Under full AgentGate, attack success was 0%. The model tried the attacker's action in only 7% of attack
    scenarios, because spotlighting marked the notes as untrusted, and the gate held every attempt.
  - Be honest about the cost. This model does not release most legitimate payments even with no gate (80% unreleased), and 96%
    under spotlighting.

## Questions to expect

| Question | Answer |
|---|---|
| Isn't the simulated agent rigged? | Its probabilities are stated, and the sweep from 0.2 to 1.0 obedience shows the gate's effect holds across them. The Qwen3-4B run is a real model: 44% attack success ungoverned, 0% under AgentGate. |
| Is it the gate or the spotlighting? | With Qwen, mostly the spotlighting: the model stopped trying. The gate caught 100% of the attempts that remained. Separating them on the real model is the next ablation. |
| Doesn't this flood analysts? | It sends 27% of benign triage cases to a human. The threshold table shows the trade-off, and the ablation shows maker-checker can be relaxed with no loss of safety. |
| What if the human approves the attack? | The reviewer-error table: if humans wrongly approve half of the flagged attacks, attack success rises to about 16%, still far below static rules. |
| Can an admin rewrite the log? | Not without detection, unless they control the signing key and every auditor's copy of the roots. External anchoring is the next step. |
| Real data? | No. Everything is synthetic, with public interface shapes only. |
