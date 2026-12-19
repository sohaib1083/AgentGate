"""Python client for the AgentGate v1 API (standard library only).

    from agentgate.sdk import AgentGate
    gate = AgentGate("http://127.0.0.1:8765", api_key="agk_...")
    s = gate.session()                                   # sandbox tools, executed by the gateway
    r = s.call("get_alert", alert_id=s.case["alert_id"])
    r = s.call("release_alert", alert_id=..., reason="...")
    if r["status"] == "PENDING_APPROVAL":
        r = s.wait(r["hold_id"], timeout_s=300)          # a named human decides

Decision mode, for tools you execute yourself. The context must come from your own system of record,
never from the model's output, because the gate trusts it:

    s = gate.session(tools="external", context={"alert_id": ..., "amount": ..., "parties": [...]})
    safe_text = s.observe("transfer.note", note)["spotlighted"]
    if s.call("release_alert", alert_id=...)["status"] == "OK":
        my_system.release(...)
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request


class AgentGateError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"HTTP {status}: {message}")
        self.status, self.message = status, message


class AgentGate:
    def __init__(self, url: str, api_key: str = "", timeout_s: float = 30):
        self.url, self.key, self.timeout_s = url.rstrip("/"), api_key, timeout_s

    def request(self, method: str, path: str, body: dict | None = None):
        req = urllib.request.Request(self.url + path, method=method,
                                     data=json.dumps(body or {}).encode() if method == "POST" else None)
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", "Bearer " + self.key)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as r:
                raw = r.read()
                return json.loads(raw) if "json" in (r.headers.get("Content-Type") or "") else raw
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read())["error"]
            except Exception:
                msg = e.reason
            raise AgentGateError(e.code, msg) from None

    def session(self, **body) -> "GateSession":
        return GateSession(self, self.request("POST", "/v1/sessions", body))


class GateSession:
    def __init__(self, gate: AgentGate, opened: dict):
        self.gate, self.info = gate, opened
        self.id, self.case, self.tools = opened["session_id"], opened["case"], opened["tools"]

    def call(self, tool: str, _tokens: int = 0, _cost_usd: float = 0.0, **args) -> dict:
        return self.gate.request("POST", f"/v1/sessions/{self.id}/calls",
                                 {"tool": tool, "args": args, "tokens": _tokens, "cost_usd": _cost_usd})

    def observe(self, field: str, text: str) -> dict:
        return self.gate.request("POST", f"/v1/sessions/{self.id}/observe", {"field": field, "text": text})

    def wait(self, hold_id: str, timeout_s: float = 300, poll_s: float = 1.0) -> dict:
        """Wait for the human decision on a hold. Returns the hold; status stays PENDING on timeout."""
        end = time.monotonic() + timeout_s
        while True:
            h = self.gate.request("GET", f"/v1/holds/{hold_id}")
            if h["status"] != "PENDING" or time.monotonic() >= end:
                return h
            time.sleep(poll_s)

    def end(self) -> dict:
        return self.gate.request("POST", f"/v1/sessions/{self.id}/end")
