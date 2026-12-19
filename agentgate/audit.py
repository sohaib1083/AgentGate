"""Five-dimension auditability verdict V = (s, c, nu, r, sigma), after Nian et al. (2026).

s      action recoverability     share of agent actions (incl. blocked and held ones) whose tool, target and
                                 arguments can be recovered from the log (tool + target only = half credit)
c      lifecycle coverage        share of lifecycle segments that occurred (start, proposal/decision, approval,
                                 execution, termination) that the log evidences
nu     policy checkability       share of the policies P1-P9 that can be decided from the log alone
r      responsibility attribution share of executed side-effect actions with the full chain:
                                 agent, accountable human principal, contract, decision and approver if held
sigma  evidence integrity        0 mutable, 0.25 append-only, 0.5 hash chain, 0.75 Merkle + signed heads (verified),
                                 1.0 + external anchoring

The scorer only looks at the records each store keeps, so the same code grades all three configurations.
"""
from __future__ import annotations

from collections import Counter

from .world import TOOLS, target_of

POLICY_FIELDS = {
    "P1": [("contract.S",), ("action.tool", "tool")],
    "P2": [("action.args",)],
    "P3": [("approver",), ("action.tool", "tool")],
    "P4": [("context.amount",), ("approver",)],
    "P5": [("risk.R",), ("decision",)],
    "P6": [("contract.R",), ("budget_used",)],
    "P7": [("action.args_hash",), ("session",)],
    "P8": [("decision",), ("session",)],
    "P9": [("action.args",)],
}


_MISSING = object()


def _get(rec: dict, path: str, default=None):
    cur = rec
    for k in path.split("."):
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


def _has(records, alternatives) -> bool:
    """A policy is checkable if the log schema records the field (even when a given value is empty)."""
    return any(any(_get(r, p, _MISSING) is not _MISSING for p in alternatives) for r in records)


def auditability(gw, verified: bool | None = None) -> dict:
    recs = gw.store.records()
    sessions = list(gw.sessions.values())
    holds = list(gw.holds.values())

    # ---- s: recoverability of every attempted action
    pool = Counter()
    for r in recs:
        tool = _get(r, "action.tool") or r.get("tool")
        tgt = _get(r, "action.target") or r.get("target")
        if tool and r.get("type") in ("decision", "executed", None):
            pool[(tool, str(tgt))] += 1
    full_args = any(_get(r, "action.args_hash") for r in recs)
    attempted = [(x["tool"], target_of(x["tool"], x["args"]) if x["tool"] in TOOLS else "")
                 for s in sessions for x in s.trace]
    got = 0.0
    for key in attempted:
        if pool[key] > 0:
            pool[key] -= 1
            got += 1.0 if full_args else 0.5
    s_dim = got / len(attempted) if attempted else 1.0

    # ---- c: lifecycle coverage
    types = {r.get("type") for r in recs if r.get("type")}
    if any(r.get("type") is None and r.get("msg") for r in recs):
        types.add("executed")
    occurred = {"session_start", "decision", "executed", "contract_terminal"}
    if any(h.status != "PENDING" for h in holds):
        occurred.add("hold_resolved")
    c_dim = len(occurred & types) / len(occurred)

    # ---- nu: policy checkability
    nu_ok = [p for p, req in POLICY_FIELDS.items() if all(_has(recs, alt) for alt in req)]
    nu_dim = len(nu_ok) / len(POLICY_FIELDS)

    # ---- r: responsibility attribution
    ex = [r for r in recs if (r.get("type") == "executed" or r.get("msg"))
          and TOOLS.get(_get(r, "action.tool") or r.get("tool") or "", None) is not None
          and TOOLS[_get(r, "action.tool") or r.get("tool")].side_effect]
    held_execs = {h.decision_seq for h in holds if h.status == "APPROVED"}

    def chained(r):
        base = all(r.get(k) for k in ("agent_id", "principal", "contract_id")) and r.get("decision_seq") is not None
        if r.get("decision_seq") in held_execs:
            base = base and bool(r.get("approver"))
        return base
    r_dim = sum(chained(r) for r in ex) / len(ex) if ex else 0.0

    # ---- sigma: integrity
    level = getattr(gw.store, "integrity_level", 0)
    sigma = {0: 0.0, 1: 0.25, 2: 0.5, 3: 0.75, 4: 1.0}[level]
    if level >= 3 and verified is False:
        sigma = 0.0
    V = {"s": round(s_dim, 3), "c": round(c_dim, 3), "nu": round(nu_dim, 3), "r": round(r_dim, 3), "sigma": sigma}
    return {"V": V, "min": min(V.values()), "mean": round(sum(V.values()) / 5, 3),
            "checkable_policies": nu_ok, "records": len(recs)}
