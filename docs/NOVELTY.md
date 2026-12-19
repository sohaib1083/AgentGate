# What is new, and what is not

Study notes for the viva. Put them in your own words before using any of this in the report.

## The claim in one sentence

AgentGate decides each payment action with a graded risk score built from untrusted text, case evidence, amount
and agent track record, and leaves a signed log from which a separate verifier can check that the governance
rules were followed.

## Already exists (cite it, do not claim it)

| Idea | Who did it |
|---|---|
| Tracking untrusted text through an agent (taint, information flow) | CaMeL, Debenedetti et al. 2025 (arXiv 2503.18813); Fides, Costa et al. 2025 (arXiv 2505.23643) |
| Agent contracts with budgets and termination | Ye and Tan, C = (I, O, S, R, T, Phi, Psi) |
| Merkle log of agent actions | RFC 6962; PunkGo, Right to History; Vouchwell (open source) |
| Five dimensions of auditability | Nian et al. |
| Gateways that check tool calls, and human approvals | Products such as Alter, Salus, Agentic Fabriq, Zenity, Securiti Agent Commander |
| Agent tooling for payment teams | Runtime (YC Spring 2026) |

## What this project adds

1. **A graded score instead of allow or deny.** Four signals set the risk of one action: how suspicious the text the
   agent read is, whether the action contradicts the case evidence (for example freezing a wallet that is not a party
   to the case), the PKR amount, and the agent's trust score. Ablation on the simulated agent: without the injection
   detector attack success rises from 2.2% to 24.1%; without trust it rises to 5.2%.
2. **Maker-checker that can be verified from the log.** The verifier checks the hashes and also the rules: nothing ran
   without an allow or an approval, nothing ran outside the contract, every freeze or reversal has a named approver.
   In auth mode that name comes from a token, and the agent's own principal is refused.
3. **A risk register computed from evidence.** The course's register fields, CRIM layers and ARES are filled for AI
   agents, and the monitoring status is calculated from the log instead of typed in.
4. **A payments benchmark that reports the cost.** 200 test scenarios in a Pakistani payments setting, including Roman
   Urdu injections, three configurations, ablations, one real model, and the known misses.

A market search on 18 Dec 2026 ([MARKET_LANDSCAPE.md](MARKET_LANDSCAPE.md)) found no funded vendor with a verifiable
log as a headline feature, and none pairing it with payment approvals. That search covers products. It is not a
systematic literature review, so say "I did not find", not "nobody has done".

## Real-world impact

- A bank can let an agent work alerts without giving it the last word on money movement.
- An auditor can check the history without access to the system.
- State Bank of Pakistan AI guidelines for banks were still a draft in November 2026. Transparency, accountability and
  customer protection were the themes named.
- Do not say the EU AI Act requires this for fraud detection. Annex III excludes it. The same controls do become duties
  for credit scoring systems, from 2 December 2027.

## Hard questions

| Question | Answer |
|---|---|
| Isn't this just CaMeL or Fides? | They enforce information-flow policies inside the agent's planner. AgentGate sits outside, so it works with any agent, and it combines taint with case evidence and amount into a score that can ask a human. It gives no formal guarantee; they do. |
| Isn't this just an approval button? | Static rules with approvals still let 39.3% of simulated attacks succeed. The full gate lets 2.2%. |
| What does it cost? | 26.7% of benign triage cases go to a human with the simulated agent. Qwen3-4B released 20% of legitimate payments ungoverned and 4% under AgentGate. |
| Does the gate deserve the credit with Qwen? | Partly. Marking notes as untrusted cut attempts to 6.7% of attack scenarios. The gate caught all the rest. |
| Can the owner rewrite the log? | Yes, with the signing key and no outside copy of the roots. Every exported evidence pack is such a copy, but automatic external anchoring is not built. |
| Is it production ready? | It is deployable as a pilot: container, keys, persistence, monitoring, tests. It is one node, has no TLS or single sign-on of its own, and has not had an external security test. |
