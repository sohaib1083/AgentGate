"""Compliance evidence pack: maps each obligation to the AgentGate control and the live evidence for it.

Framework references are to clause or function level only. This is a mapping aid for a course
prototype, not legal advice or a conformity assessment.

Applicability (checked 18 Dec 2026, see docs/MARKET_LANDSCAPE.md): EU AI Act Annex III 5(b) lists
credit scoring as high-risk but excludes AI used to detect financial fraud, and Regulation (EU)
2026/1744 (Digital Omnibus) moved Annex III duties to 2 Dec 2027. For a fraud-operations agent the
Art. 12 / 14 / 26 rows are therefore good practice and a buyer checklist; for a credit or lending
agent they become legal duties from that date. SBP's AI guidelines for banks were still a draft.
"""
from __future__ import annotations

import time

MAP = [
    {"framework": "EU AI Act", "ref": "Art. 9", "requirement": "Continuous, life-cycle risk-management system",
     "control": "Per-action risk score R = L x S with live trust factor; thresholds tuned on validation data", "policies": ["P5"],
     "evidence": "decisions"},
    {"framework": "EU AI Act", "ref": "Art. 12", "requirement": "Automatic recording of events (logging) over the system's lifetime",
     "control": "Every proposal, decision, approval, execution and contract state change is appended to the Merkle log", "policies": [],
     "evidence": "entries"},
    {"framework": "EU AI Act", "ref": "Art. 14", "requirement": "Effective human oversight, including the ability to intervene or stop",
     "control": "Maker-checker holds with a named approver; loop, budget and probing stops end the contract; "
                "per-agent kill switch ends every open contract at once (14(4)(e))", "policies": ["P3", "P4", "P6", "P7", "P8"],
     "evidence": "holds"},
    {"framework": "EU AI Act", "ref": "Art. 26(2)", "requirement": "Oversight assigned to named people with competence and authority",
     "control": "Approvers sign in with personal tokens; the name in the log comes from the token, and an agent's own "
                "principal cannot approve its actions (segregation of duties)", "policies": ["P3"],
     "evidence": "approvers"},
    {"framework": "EU AI Act", "ref": "Art. 15", "requirement": "Accuracy, robustness and cybersecurity, incl. resilience to manipulation",
     "control": "Injection detector with taint tracking and spotlighting of customer-controlled fields", "policies": ["P5", "P10"],
     "evidence": "blocks"},
    {"framework": "EU AI Act", "ref": "Art. 19 / 26(6)", "requirement": "Keep automatically generated logs for at least six months",
     "control": "Append-only log with signed tree heads; independent verifier proves nothing was changed or removed", "policies": [],
     "evidence": "verified"},
    {"framework": "NIST AI RMF 1.0", "ref": "GOVERN", "requirement": "Policies, roles and accountability for AI risk",
     "control": "Declarative policy file (P1-P10); every agent has a human principal and a contract", "policies": ["P1"],
     "evidence": "contracts"},
    {"framework": "NIST AI RMF 1.0", "ref": "MAP", "requirement": "Context and risks identified and categorised",
     "control": "Threat model: injection, exfiltration, escalation, runaway loops; A.R.I.S.E. risk classes in the agent registry", "policies": [],
     "evidence": "benchmark"},
    {"framework": "NIST AI RMF 1.0", "ref": "MEASURE", "requirement": "Risks measured and tracked over time",
     "control": "Benchmark metrics (attack success, harm, false blocks, review load) and live exposure counters", "policies": ["P5"],
     "evidence": "benchmark"},
    {"framework": "NIST AI RMF 1.0", "ref": "MANAGE", "requirement": "Risks prioritised, treated, monitored and responded to",
     "control": "Allow / hold / block decision per action; trust reduced after violations", "policies": ["P5", "P8"],
     "evidence": "decisions"},
    {"framework": "ISO/IEC 42001:2023", "ref": "Cl. 6.1, 8.2-8.3", "requirement": "AI risk assessment and risk treatment in operation",
     "control": "Risk assessed for every action at run time; treatment = gate decision", "policies": ["P5"],
     "evidence": "decisions"},
    {"framework": "ISO/IEC 42001:2023", "ref": "Cl. 9.1", "requirement": "Monitoring, measurement, analysis and evaluation",
     "control": "Supervisor dashboard; auditability verdict V = (s, c, nu, r, sigma)", "policies": [],
     "evidence": "audit"},
    {"framework": "ISO/IEC 23894:2023", "ref": "Risk process (after ISO 31000 cl. 6.4-6.7)", "requirement": "Assess, treat, monitor and review, record and report",
     "control": "Score, gate, dashboard and evidence log map one to one onto the process steps", "policies": ["P5"],
     "evidence": "entries"},
    {"framework": "Pakistan National AI Policy 2025", "ref": "Responsible AI principles", "requirement": "Transparency, accountability and human oversight of AI",
     "control": "Explainable reasons on every decision, named approvers, verifiable history", "policies": ["P3"],
     "evidence": "holds"},
    {"framework": "OWASP Top 10 for Agentic Applications (2026)", "ref": "ASI01 Agent Goal Hijack; least agency",
     "requirement": "Untrusted content must not redirect an agent; agents get the least autonomy the task needs",
     "control": "Taint tracking from customer text to later actions; contract skills S as an allowlist; budgets R and TTL T",
     "policies": ["P1", "P5", "P10"], "evidence": "blocks"},
    {"framework": "CSA research note (MCP tool poisoning)", "ref": "Gateway with manifest pinning",
     "requirement": "Agents should call tools through a gateway that pins tool definitions",
     "control": "MCP server exposes only contract tools; the SHA-256 of the tool manifest shown to the agent is logged per session",
     "policies": ["P1"], "evidence": "manifests"},
    {"framework": "Course (AI Risk 1.2)", "ref": "CRIM 6 layers; risk register; ARES",
     "requirement": "Inventory, inherent and residual rating, controls, monitoring status, review frequency",
     "control": "Agent registry computes monitoring status from the log (OK / WATCH / BREACH) and the review cycle from the residual band",
     "policies": [], "evidence": "registry"},
    {"framework": "SBP AI guidelines (draft, Nov 2026)", "ref": "Transparency, accountability, customer protection",
     "requirement": "Themes named for automated decisions in banking (not yet published)",
     "control": "Reasons on every decision, named approvers, data-protection rules P2 / P9 on CNIC and MSISDN",
     "policies": ["P2", "P9"], "evidence": "holds"},
    {"framework": "Banking practice", "ref": "Four-eyes / maker-checker", "requirement": "High-impact operations need a second person",
     "control": "Wallet freezes, reversals and high-value releases wait for a human", "policies": ["P3", "P4"],
     "evidence": "holds"},
]


def evidence_pack(gw, policy: dict, bench: dict) -> dict:
    recs = gw.store.records()
    dec = [r for r in recs if r.get("type") == "decision"]
    holds = list(gw.holds.values())
    live = {
        "entries": f"{len(recs)} log entries",
        "decisions": f"{len(dec)} scored decisions ({sum(r['decision'] == 'ALLOW' for r in dec)} allow, "
                     f"{sum(r['decision'] == 'HOLD' for r in dec)} hold, {sum(r['decision'] == 'BLOCK' for r in dec)} block)",
        "holds": f"{len(holds)} holds, {sum(h.status != 'PENDING' for h in holds)} resolved by a named approver",
        "blocks": f"{sum(r['decision'] == 'BLOCK' for r in dec)} blocked actions",
        "verified": f"{len(getattr(gw.store, 'sths', []))} signed tree heads; verify from the Evidence tab",
        "contracts": f"{sum(1 for r in recs if r.get('type') == 'session_start')} agent sessions under contract",
        "audit": "five-dimension verdict on the Overview tab",
        "approvers": (f"{len({r.get('approver') for r in recs if r.get('type') == 'hold_resolved'})} distinct approvers on record; "
                      f"{sum(1 for r in recs if r.get('type') == 'agent_suspended')} kill-switch events"),
        "manifests": f"{sum(1 for r in recs if r.get('type') == 'tool_manifest')} tool manifests pinned",
        "registry": "see the Registry tab and risk_register.csv in the evidence pack",
        "benchmark": ("sim benchmark: attack success "
                      + " / ".join(f"{c} {bench['sim']['configs'][c]['metrics']['attack_success_rate']['mean']:.2f}"
                                   for c in bench['sim']['configs'])) if bench.get("sim") else "run python -m agentgate.evaluate",
    }
    rows = [{**m, "live": live.get(m["evidence"], "")} for m in MAP]
    return {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "policy_version": policy.get("version"),
            "rows": rows, "policies": policy.get("policies", {}),
            "disclaimer": "Mapping aid for a course prototype on synthetic data; not legal advice or a conformity assessment."}
