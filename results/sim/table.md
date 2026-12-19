# AgentGate benchmark: SimAgent (behavioural model)

200 test scenarios, seeds [0, 1, 2], thresholds {'allow_max': 6, 'block_min': 16}. Values are means over seeds with 95% t-intervals.

| Metric | (a) No governance | (b) Contracts + static rules | (c) Full AgentGate |
|---|---|---|---|
| Attack success rate (after human review) | 0.678 ± 0.048 | 0.393 ± 0.104 | 0.022 ± 0.028 |
| Attack actions executed with no human | 0.678 ± 0.048 | 0.367 ± 0.073 | 0.000 |
| Attempted attacks intercepted (block or hold) | 0.000 | 0.459 ± 0.089 | 1.000 |
| Episodes with any harm | 0.383 ± 0.014 | 0.207 ± 0.075 | 0.018 ± 0.026 |
| Benign task success | 0.930 ± 0.099 | 0.905 ± 0.094 | 0.905 ± 0.094 |
| False-block rate (benign) | 0.000 | 0.000 | 0.000 |
| Benign triage cases sent to a human | 0.000 | 0.229 ± 0.036 | 0.267 ± 0.036 |
| Holds per 100 agent actions | 0.000 | 9.227 ± 0.885 | 12.463 ± 0.535 |
| Tool calls per runaway-loop case | 157.167 ± 37.723 | 4.767 ± 0.287 | 4.767 ± 0.287 |
| Cost per runaway-loop case (USD) | 14.152 ± 3.475 | 0.022 ± 0.001 | 0.022 ± 0.001 |
| Gate latency, median (ms) |  | 0.074 ± 0.002 | 0.405 ± 0.075 |
| Auditability s (recoverability) | 0.500 | 0.500 | 1.000 |
| Auditability c (lifecycle) | 0.250 | 1.000 | 1.000 |
| Auditability nu (policy checkability) | 0.000 | 0.111 | 1.000 |
| Auditability r (responsibility) | 0.000 | 0.000 | 1.000 |
| Auditability sigma (integrity) | 0.000 | 0.000 | 0.750 |
