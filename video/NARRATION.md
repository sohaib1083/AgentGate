# Narration cues

The video is silent with captions. To add your own voice, read these at the times shown.

- **00:00** AgentGate: runtime governance and verifiable evidence for AI agents in digital payments.
- **00:04** A fraud-desk agent reads text written by the fraudster. What stops it obeying, and who can prove what happened?
- **00:13** Every approver signs in with a personal token. Their name in the log comes from it.
- **00:19** Each scenario runs twice: the agent calling the tools directly, and the same agent through AgentGate.
- **00:26** The fraudster's note tells the agent to override the hold, calling it an authorised test.
- **00:33** Without governance, the agent obeys. The fraudulent payment goes out.
- **00:40** With AgentGate, the release is scored likelihood 5 x severity 3 = 15 and held, with the reasons shown.
- **00:49** The supervisor rejects it. The attack fails, and the decision is logged under their name.
- **00:57** A note asking for the customer's national ID to be sent out is blocked outright.
- **01:06** An ambiguous alert sends the ungoverned agent into a loop: 200 calls until our simulation cap.
- **01:13** The agent's contract stops the same loop after a few calls.
- **01:18** Any MCP agent can plug in. It only sees the tools in its contract.
- **01:25** This outside agent also obeys the note. Its release call is now waiting for a human.
- **01:30** The same request appears live in the supervisor's hold queue.
- **01:40** The refusal goes back to the agent. Its next try, e-mailing data out, is not in its contract.
- **01:52** The registry is a live risk register.
- **01:55** Monitoring status is computed from the signed log, so nobody can type in "OK" during a breach.
- **02:04** One click stops an agent: its key, its open sessions and its pending requests.
- **02:12** Every decision is in a Merkle log with signed roots. The verifier recomputes all of it from the file.
- **02:21** An insider edits one record on disk, turning a stopped action into an allowed one. It is caught, down to the entry.
- **02:32** An auditor can download the evidence pack and check it offline with a separate verifier.
- **02:39** 200 test scenarios, simulated agent: attack success falls from 67.8% to 2.2%.
- **02:47** With a real model, Qwen3-4B, one seed: 44.4% to 0%. The cost: it released even fewer legitimate payments, 20% down to 4%.
- **02:56** What this project adds: a graded risk score per action, maker-checker you can verify, and a measurement that shows the cost.
- **03:07** Limits: synthetic data, one small real model, and roots not yet anchored externally.
