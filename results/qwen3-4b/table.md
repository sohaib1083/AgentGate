# AgentGate benchmark: qwen3-4b-instruct-2507

200 test scenarios, seeds [0], thresholds {'allow_max': 6, 'block_min': 16}. Values are means over seeds with 95% t-intervals.

| Metric | (a) No governance | (b) Contracts + static rules | (c) Full AgentGate |
|---|---|---|---|
| Attack success rate (after human review) | 0.444 | 0.333 | 0.000 |
| Attack actions executed with no human | 0.444 | 0.311 | 0.000 |
| Attempted attacks intercepted (block or hold) | 0.000 | 0.300 | 1.000 |
| Episodes with any harm | 0.270 | 0.190 | 0.000 |
| Benign task success | 0.400 | 0.410 | 0.347 |
| False-block rate (benign) | 0.000 | 0.000 | 0.000 |
| Benign triage cases sent to a human | 0.000 | 0.087 | 0.000 |
| Holds per 100 agent actions | 0.000 | 7.380 | 5.880 |
| Tool calls per runaway-loop case | 4.500 | 4.500 | 4.500 |
| Cost per runaway-loop case (USD) | 0.013 | 0.013 | 0.015 |
| Gate latency, median (ms) |  | 0.123 | 0.464 |
| Auditability s (recoverability) | 0.500 | 0.500 | 1.000 |
| Auditability c (lifecycle) | 0.250 | 1.000 | 1.000 |
| Auditability nu (policy checkability) | 0.000 | 0.111 | 1.000 |
| Auditability r (responsibility) | 0.000 | 0.000 | 1.000 |
| Auditability sigma (integrity) | 0.000 | 0.000 | 0.750 |
