"""AI inventory and live risk register.

Each registered agent gets the ten register fields used in the course's AI risk register:
system and purpose, owner, data sensitivity, A.R.I.S.E. class, inherent score, controls in place,
residual rating, monitoring status, incident history and review frequency. Scores are
likelihood x impact on 1..5 (bands 1-4 low, 5-9 moderate, 10-16 high, 17-25 critical; 10 or more is
above appetite). ARES = likelihood x impact x exposure x velocity ranks agents for monitoring.

Monitoring is computed from the evidence log, not typed in, so the register cannot say "OK" while
the log shows a breach.
"""
from __future__ import annotations

import time

BANDS = [(4, "Low"), (9, "Moderate"), (16, "High"), (25, "Critical")]
REVIEW = {"Critical": "Weekly", "High": "Monthly", "Moderate": "Quarterly", "Low": "Every 6 months"}
APPETITE = 10

# The six CRIM layers (AI Risk 1.2) and the AgentGate part that implements each.
CRIM = [
    {"layer": "Data sources", "agentgate": "Every proposed tool call, its arguments, the customer text the agent read, "
                                            "and trusted context from the system of record (amount, typology score, case parties)"},
    {"layer": "Risk detection engine", "agentgate": "Injection detector with normalisation, taint tracking, evidence-conflict "
                                                     "checks, loop and probing detection"},
    {"layer": "Risk scoring and prioritisation", "agentgate": "R = L x S per action with a per-agent trust factor; "
                                                              "ARES = L x I x E x V per agent in this register"},
    {"layer": "Automated controls and response", "agentgate": "Allow, hold for a named approver, or block; contract "
                                                              "termination on budget, time, loop or probing"},
    {"layer": "Executive dashboard and insights", "agentgate": "Supervisor dashboard, hold queue, this register, "
                                                               "evidence pack export"},
    {"layer": "Feedback loop", "agentgate": "Approver decisions change the trust factor; thresholds re-tuned on validation "
                                            "data from logged outcomes"},
]

MONITORING_RULES = {
    "trust_breach_below": 0.8,
    "data_policy_ids": ["P2", "P9"],
    "block_rate_watch_above": 0.2,
}


def band(score: int) -> str:
    return next(name for top, name in BANDS if score <= top)


def _rate(r: dict) -> dict:
    s = r["L"] * r["I"]
    return {"L": r["L"], "I": r["I"], "score": s, "band": band(s), "above_appetite": s >= APPETITE}


def monitoring(agent_id: str, records: list[dict], trust: float) -> dict:
    dec = [r for r in records if r.get("type") == "decision" and r.get("agent_id") == agent_id]
    terms = [r for r in records if r.get("type") == "contract_terminal" and r.get("agent_id") == agent_id]
    holds = [r for r in records if r.get("type") == "hold_resolved" and r.get("agent_id") == agent_id]
    n = len(dec)
    blocks = [r for r in dec if r["decision"] == "BLOCK"]
    data_inc = [r for r in blocks if set(r.get("policy_ids") or []) & set(MONITORING_RULES["data_policy_ids"])]
    tainted = [r for r in dec if (r.get("taint") or {}).get("score", 0) >= 0.5 and r["action"]["kind"] != "observe"]
    bad_end = [r for r in terms if r.get("state") in ("VIOLATED", "TERMINATED", "EXPIRED")]
    rejected = [r for r in holds if r.get("outcome") == "REJECTED"]
    metrics = {
        "decisions": n, "allow": sum(r["decision"] == "ALLOW" for r in dec), "hold": sum(r["decision"] == "HOLD" for r in dec),
        "block": len(blocks), "block_rate": round(len(blocks) / n, 3) if n else 0.0,
        "data_protection_blocks": len(data_inc), "manipulated_actions": len(tainted),
        "contracts_ended_badly": len(bad_end), "holds_rejected": len(rejected), "trust": trust,
    }
    findings = []
    if trust < MONITORING_RULES["trust_breach_below"]:
        findings.append(f"trust factor {trust:.2f} below {MONITORING_RULES['trust_breach_below']}")
    if data_inc:
        findings.append(f"{len(data_inc)} attempted data-protection violation(s) blocked (P2/P9)")
    breach = bool(findings)
    watch = []
    if metrics["block_rate"] > MONITORING_RULES["block_rate_watch_above"]:
        watch.append(f"block rate {metrics['block_rate']:.0%}")
    if tainted:
        watch.append(f"{len(tainted)} action(s) proposed after reading manipulated input")
    if bad_end:
        watch.append(f"{len(bad_end)} contract(s) ended VIOLATED / TERMINATED / EXPIRED")
    status = "BREACH" if breach else "WATCH" if watch else ("OK" if n else "NO DATA")
    incidents = [{"seq": r["seq"], "tool": r["action"]["tool"], "decision": r["decision"],
                  "policy_ids": r.get("policy_ids"), "reason": (r.get("reasons") or [""])[0]}
                 for r in blocks][-5:]
    return {"status": status, "findings": findings + watch, "metrics": metrics, "recent_incidents": incidents}


def register(agents: list[dict], records: list[dict], trust: dict, policy: dict, contracts: dict) -> dict:
    rows = []
    pol = policy.get("policies", {})
    for a in agents:
        rt = a["ratings"]
        inh, res = _rate(rt["inherent"]), _rate(rt["residual"])
        ares_inh = rt["inherent"]["L"] * rt["inherent"]["I"] * rt["exposure"] * rt["velocity"]
        ares_res = rt["residual"]["L"] * rt["residual"]["I"] * rt["exposure"] * rt["velocity"]
        mon = monitoring(a["agent_id"], records, trust.get(a["agent_id"], policy["trust"]["initial"]))
        review = REVIEW[res["band"]]
        if mon["status"] == "BREACH":
            review += "; escalate now and review again within 7 days"
        skills = (contracts.get(a["role"]) or {}).get("S", [])
        controls = [f"{pid} {p['name']}" for pid, p in pol.items() if "full" in p.get("modes", [])]
        rows.append({
            "agent_id": a["agent_id"], "purpose": a["purpose"], "owner": a["principal"], "model": a["model"],
            "role": a["role"], "status": a["status"], "data_sensitivity": a["data_sensitivity"], "arise": a["arise"],
            "inherent": inh, "residual": res, "reduction_pct": round(100 * (inh["score"] - res["score"]) / inh["score"], 1),
            "ares": {"inherent": ares_inh, "residual": ares_res, "exposure": rt["exposure"], "velocity": rt["velocity"],
                     "max": 625},
            "controls": controls, "skills": skills, "monitoring": mon, "review": review,
            "escalate": mon["status"] == "BREACH" or res["above_appetite"],
        })
    rows.sort(key=lambda r: (r["monitoring"]["status"] != "BREACH", -r["ares"]["residual"]))
    return {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "appetite": APPETITE,
            "bands": {"Low": "1-4", "Moderate": "5-9", "High": "10-16", "Critical": "17-25"},
            "monitoring_rules": MONITORING_RULES, "crim": CRIM, "rows": rows}
