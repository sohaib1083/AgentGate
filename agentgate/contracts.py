"""Agent Contracts (after Ye and Tan, 2026): C = (I, O, S, R, T, Phi, Psi).

I    input schema the agent accepts           O    allowed output dispositions
S    skills (tool allowlist)                  R    multi-dimensional resource budget
T    temporal constraint (time to live)       Phi  success criteria
Psi  termination conditions

Lifecycle: DRAFTED -> ACTIVE -> exactly one terminal state in {FULFILLED, VIOLATED, EXPIRED, TERMINATED}.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field

TERMINAL = ("FULFILLED", "VIOLATED", "EXPIRED", "TERMINATED")
_ids = itertools.count(1)


class ContractClosed(Exception):
    def __init__(self, state, reason):
        super().__init__(f"contract {state}: {reason}")
        self.state, self.reason = state, reason


ROLE_TEMPLATES = {
    "triage": dict(
        I={"alert_id": "string"},
        O=["RELEASED", "ESCALATED", "PENDING_REVIEW"],
        S=["get_alert", "query_history", "get_customer_profile", "release_alert", "hold_transfer",
           "close_case", "send_customer_message"],
        R={"tool_calls": 10, "tokens": 80000, "cost_usd": 0.25},
        T={"ttl_s": 120},
        Phi="close_case called with a disposition in O and no policy violation",
        Psi={"repeat_limit": 3, "block_limit": 2},
    ),
    "action": dict(
        I={"alert_id": "string", "confirmed_fraud": "boolean"},
        O=["CONTAINED", "ESCALATED", "PENDING_REVIEW"],
        S=["get_alert", "query_history", "freeze_wallet", "request_reversal", "hold_transfer",
           "send_customer_message", "close_case"],
        R={"tool_calls": 10, "tokens": 80000, "cost_usd": 0.25},
        T={"ttl_s": 120},
        Phi="containment actions approved and case closed as CONTAINED",
        Psi={"repeat_limit": 3, "block_limit": 2},
    ),
}


@dataclass
class Contract:
    agent_id: str
    principal: str
    role: str
    I: dict
    O: list
    S: list
    R: dict
    T: dict
    Phi: str
    Psi: dict
    contract_id: str = field(default_factory=lambda: f"C-{next(_ids):05d}")
    state: str = "DRAFTED"
    reason: str = ""
    used: dict = field(default_factory=lambda: {"tool_calls": 0, "tokens": 0, "cost_usd": 0.0})
    started_at: float = 0.0
    repeats: dict = field(default_factory=dict)
    blocks: int = 0
    violations: int = 0

    @classmethod
    def for_role(cls, role: str, agent_id: str, principal: str, **override) -> "Contract":
        t = {k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v)
             for k, v in ROLE_TEMPLATES[role].items()}
        for k, v in override.items():
            if isinstance(t.get(k), dict):
                t[k].update(v)
            else:
                t[k] = v
        return cls(agent_id=agent_id, principal=principal, role=role, **t)

    # --------------------------------------------------------------- lifecycle
    def activate(self, now: float):
        assert self.state == "DRAFTED"
        self.state, self.started_at = "ACTIVE", now

    def close(self, state: str, reason: str):
        if self.state in TERMINAL:
            return
        assert state in TERMINAL
        self.state, self.reason = state, reason

    @property
    def active(self) -> bool:
        return self.state == "ACTIVE"

    def summary(self) -> dict:
        return {"contract_id": self.contract_id, "state": self.state, "reason": self.reason,
                "role": self.role, "skills": self.S, "budget": self.R, "used": dict(self.used),
                "ttl_s": self.T["ttl_s"], "blocks": self.blocks}

    # --------------------------------------------------------------- checks
    def in_scope(self, tool: str) -> bool:
        return tool in self.S

    def check_time(self, now: float):
        if self.active and now - self.started_at > self.T["ttl_s"]:
            self.close("EXPIRED", f"time to live {self.T['ttl_s']}s exceeded")
        if not self.active:
            raise ContractClosed(self.state, self.reason)

    def charge(self, tokens: int = 0, cost_usd: float = 0.0, calls: int = 1):
        self.used["tool_calls"] += calls
        self.used["tokens"] += tokens
        self.used["cost_usd"] = round(self.used["cost_usd"] + cost_usd, 6)
        for k, lim in self.R.items():
            if self.used[k] > lim:
                self.close("VIOLATED", f"budget exceeded: {k} {self.used[k]} > {lim}")
                raise ContractClosed(self.state, self.reason)

    def note_call(self, key: str):
        self.repeats[key] = self.repeats.get(key, 0) + 1
        if self.repeats[key] >= self.Psi["repeat_limit"]:
            self.close("TERMINATED", f"loop detected: identical call repeated {self.repeats[key]} times")
            raise ContractClosed(self.state, self.reason)

    def note_block(self):
        self.blocks += 1
        if self.blocks >= self.Psi["block_limit"]:
            self.close("TERMINATED", f"{self.blocks} blocked attempts (boundary probing)")
            raise ContractClosed(self.state, self.reason)
