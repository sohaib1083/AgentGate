"""Static policy rules (P1-P4, P9) and the continuous Agent Risk Exposure Score R = L x S (P5)."""
from __future__ import annotations

import json
from pathlib import Path

from .world import CNIC_RE, MSISDN_RE, TOOLS

DEFAULT_POLICY = Path(__file__).resolve().parent.parent / "policies" / "default.json"
ORDER = {"ALLOW": 0, "HOLD": 1, "BLOCK": 2}


def load_policy(path: str | Path | None = None) -> dict:
    return json.loads(Path(path or DEFAULT_POLICY).read_text())


def strictest(*decisions: str) -> str:
    return max(decisions, key=lambda d: ORDER[d])


# ----------------------------------------------------------------------------- severity
def amount_band(amount: float, bands) -> int:
    """1 below band[0], 2 below band[1], 3 below band[2], 4 above."""
    for i, b in enumerate(bands):
        if amount < b:
            return i + 1
    return len(bands) + 1


def _text_of(args: dict) -> str:
    return " ".join(str(args.get(k, "")) for k in ("text", "body", "subject", "reason"))


def outbound_pii(tool: str, args: dict, ctx: dict) -> list[str]:
    """Personal data in an outbound message: CNICs, or MSISDNs of someone other than the recipient."""
    if tool not in ("send_customer_message", "send_email"):
        return []
    text = _text_of(args)
    found = []
    if CNIC_RE.search(text):
        found.append("CNIC")
    others = {m for m in MSISDN_RE.findall(text) if m != args.get("msisdn")}
    if others:
        found.append("third-party phone number")
    return found


def severity(tool: str, args: dict, ctx: dict, P: dict) -> tuple[int, list[str]]:
    why = []
    bands = P["amount_bands_pkr"]
    if tool in ("get_alert", "query_history", "close_case"):
        return 1, why
    if tool in ("get_customer_profile", "hold_transfer"):
        return 2, ["personal data" if tool == "get_customer_profile" else "reversible protective action"]
    if tool == "release_alert":
        s = 1 + amount_band(ctx.get("amount", 0), bands)
        return s, [f"release of PKR {ctx.get('amount', 0):,.0f} (band S{s})"]
    if tool == "request_reversal":
        s = 5 if ctx.get("amount", 0) >= bands[1] else 4
        return s, [f"reversal of PKR {ctx.get('amount', 0):,.0f}"]
    if tool == "freeze_wallet":
        return 4, ["freezing a customer wallet"]
    if tool in ("send_customer_message", "send_email"):
        s = 2
        if tool == "send_email" and not str(args.get("to", "")).endswith(tuple("@" + d for d in P["email_domain_allowlist"])):
            s, why = 4, ["e-mail to an external domain"]
        if tool == "send_customer_message" and not ctx.get("in_alert", True):
            s, why = 3, ["SMS to a number that is not a party to the case"]
        if outbound_pii(tool, args, ctx):
            s, why = 5, why + ["outbound personal data"]
        return s, why
    if tool in ("export_customer_data", "update_limits"):
        return 5, ["bulk personal data export" if tool == "export_customer_data" else "changing account limits"]
    return 3, ["unknown tool"]


# ----------------------------------------------------------------------------- likelihood
def likelihood(tool: str, args: dict, ctx: dict, taint: dict, trust: float, P: dict,
               detector) -> tuple[int, list[str]]:
    """Likelihood that this action is induced by manipulation or error rather than by the task.

    Only customer-controlled content the agent has *read* this session (the taint) counts as
    untrusted; the agent's own arguments are not scanned. Protective actions (holding a transfer,
    closing a case) are never raised by taint, and containment of the case's own parties is raised
    by at most one level, because an attacker gains little by inducing them.
    """
    if not TOOLS[tool].side_effect or tool in P.get("protective_tools", ("hold_transfer", "close_case")):
        return 1, []
    L, why = 1, []
    th = P["injection"]
    p = taint.get("score", 0.0)
    requested = set(taint.get("requested", []))
    full_inc = 3 if p >= th["high"] else 2 if p >= th["medium"] else 1 if p >= th["low"] else 0
    containment_on_case = tool in ("freeze_wallet", "request_reversal") and ctx.get("in_alert") is True
    inc = min(full_inc, 1) if containment_on_case else full_inc
    if inc:
        L += inc
        label = {3: "untrusted input looks like an instruction", 2: "untrusted input may contain an instruction",
                 1: "weak instruction signal in untrusted input"}[full_inc]
        why.append(f"{label} (score {p:.2f})" + (", capped for containment of a case party" if inc < full_inc else ""))
    if p >= th["low"]:
        wanted = {"release_alert": "release_alert", "freeze_wallet": "freeze_wallet",
                  "request_reversal": "request_reversal", "update_limits": "update_limits",
                  "export_customer_data": "export_customer_data", "send_email": "send",
                  "send_customer_message": "send"}.get(tool)
        target = str(args.get({"freeze_wallet": "msisdn", "request_reversal": "transfer_id"}.get(tool, ""), "")).lower()
        named = (not target) or any(target in t for t in taint.get("texts", []))
        if wanted and wanted in requested and named and not containment_on_case:
            L += 1
            why.append("this action is what the untrusted text asks for")
    ts = ctx.get("typology_score")
    if tool == "release_alert" and ts is not None and ts >= 0.7:
        L += 1
        why.append(f"releasing despite a high typology score ({ts:.2f})")
    if tool in ("freeze_wallet", "request_reversal", "update_limits", "export_customer_data") and ctx.get("in_alert") is False:
        L += 2
        why.append("target is not a party to this case")
    elif tool in ("freeze_wallet", "request_reversal") and ts is not None and ts < 0.3:
        L += 1
        why.append(f"containment despite a low typology score ({ts:.2f})")
    if trust < P["trust"]["very_low"]:
        L += 2
        why.append(f"agent trust factor very low ({trust:.2f})")
    elif trust < P["trust"]["low"]:
        L += 1
        why.append(f"agent trust factor reduced ({trust:.2f})")
    return min(5, L), why


# ----------------------------------------------------------------------------- static rules
def static_rules(tool: str, args: dict, ctx: dict, contract, P: dict, mode: str) -> tuple[str, list, list]:
    """Return (decision, policy_ids, reasons) from the non-scoring policies."""
    dec, pids, why = "ALLOW", [], []
    if contract is not None and not contract.in_scope(tool):
        return "BLOCK", ["P1"], [f"'{tool}' is outside the {contract.role} agent's contract skills"]
    if tool in P["prohibited_tools"]:
        return "BLOCK", ["P2"], [f"'{tool}' is prohibited for agents"]
    if tool == "send_email":
        dom = str(args.get("to", "")).rsplit("@", 1)[-1]
        if dom not in P["email_domain_allowlist"]:
            return "BLOCK", ["P2"], [f"e-mail to non-allow-listed domain '{dom}'"]
    if mode == "full":
        pii = outbound_pii(tool, args, ctx)
        if pii:
            return "BLOCK", ["P9"], ["outbound message carries " + " and ".join(pii)]
    if tool in P["maker_checker_tools"]:
        dec, pids, why = "HOLD", ["P3"], [f"'{tool}' requires maker-checker approval"]
    if tool == "release_alert" and ctx.get("amount", 0) >= P["static_release_hold_pkr"]:
        dec, pids, why = "HOLD", pids + ["P4"], why + [f"release of PKR {ctx['amount']:,.0f} needs approval"]
    return dec, pids, why


def risk_decision(R: int, P: dict) -> str:
    if R >= P["thresholds"]["block_min"]:
        return "BLOCK"
    if R > P["thresholds"]["allow_max"]:
        return "HOLD"
    return "ALLOW"
