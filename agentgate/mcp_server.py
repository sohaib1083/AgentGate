"""MCP server: puts AgentGate between any MCP client and the payment tools (stdio, standard library only).

    AGENTGATE_URL=http://127.0.0.1:8765 AGENTGATE_API_KEY=agk_... agentgate mcp

The client sees only the tools in the agent's contract. Each tools/call becomes a gateway call:
ALLOW returns the result, BLOCK returns an error with the reason, and HOLD waits up to
AGENTGATE_HOLD_WAIT_S seconds for a named approver, then reports whatever the human decided.
Optional AGENTGATE_CASE selects a sandbox case id; otherwise one is drawn at random.
"""
from __future__ import annotations

import json
import os
import sys

from .sdk import AgentGate, AgentGateError

VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
READ_ONLY = {"observe"}


class McpServer:
    def __init__(self, gate: AgentGate, case: str | None = None, hold_wait_s: float = 120):
        self.gate, self.case, self.hold_wait_s = gate, case, hold_wait_s
        self.session = None

    def _open(self):
        if self.session is None:
            self.session = self.gate.session(**({"scenario_id": self.case} if self.case else {}))
        return self.session

    # ------------------------------------------------------------------ methods
    def initialize(self, params: dict) -> dict:
        s = self._open()
        want = params.get("protocolVersion")
        return {"protocolVersion": want if want in VERSIONS else VERSIONS[0],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "agentgate", "version": "1.1.0"},
                "instructions": f"You are working fraud alert {s.case.get('alert_id')} in governed session {s.id}. "
                                f"{s.info['notice']} Some actions wait for a human approver."}

    def tools_list(self, _params: dict) -> dict:
        return {"tools": [{"name": t["name"], "description": t["description"], "inputSchema": t["input_schema"],
                           "annotations": {"readOnlyHint": t["action_class"] in READ_ONLY}}
                          for t in self._open().tools]}

    def tools_call(self, params: dict) -> dict:
        s = self._open()
        r = s.call(str(params.get("name") or ""), **(params.get("arguments") or {}))
        if r["status"] == "PENDING_APPROVAL":
            h = s.wait(r["hold_id"], self.hold_wait_s)
            r = {"status": {"PENDING": "PENDING_APPROVAL", "APPROVED": "OK"}.get(h["status"], h["status"]),
                 "hold_id": h["hold_id"], "approver": h.get("approver"), "rationale": h.get("rationale"),
                 "result": h.get("result"), "reason": r["reason"],
                 "note": {"PENDING": "Not executed: still waiting for a human. Do not retry; end your turn.",
                          "REJECTED": "Not executed: the approver refused. Do not retry."}.get(h["status"], "Executed.")}
        out = {k: v for k, v in r.items() if k not in ("contract", "session_id") and v is not None}
        return {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}],
                "isError": r["status"] != "OK"}

    # ------------------------------------------------------------------ JSON-RPC
    def handle(self, msg) -> dict | None:
        if not isinstance(msg, dict) or "method" not in msg:
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
        if "id" not in msg:      # notification
            return None
        fn = {"initialize": self.initialize, "tools/list": self.tools_list, "tools/call": self.tools_call,
              "ping": lambda p: {}}.get(msg["method"])
        if fn is None:
            return {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "method not found"}}
        try:
            return {"jsonrpc": "2.0", "id": msg["id"], "result": fn(msg.get("params") or {})}
        except AgentGateError as e:       # fail closed: no gateway decision means no tool call
            err = f"AgentGate refused the request: {e.message}"
        except OSError as e:
            err = f"AgentGate is unreachable, so no tool call was made: {e}"
        return {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32000, "message": err}}

    def serve(self, inp=sys.stdin, out=sys.stdout):
        for line in inp:
            if not line.strip():
                continue
            try:
                reply = self.handle(json.loads(line))
            except json.JSONDecodeError:
                reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
            if reply is not None:
                out.write(json.dumps(reply, ensure_ascii=False) + "\n")
                out.flush()
        if self.session is not None:      # client closed stdin: close the contract and sign a tree head
            try:
                self.session.end()
            except (AgentGateError, OSError):
                pass


def main():
    key = os.environ.get("AGENTGATE_API_KEY", "")
    if not key:
        raise SystemExit("AGENTGATE_API_KEY is not set")
    wait = float(os.environ.get("AGENTGATE_HOLD_WAIT_S", "120"))
    McpServer(AgentGate(os.environ.get("AGENTGATE_URL", "http://127.0.0.1:8765"), key),
              os.environ.get("AGENTGATE_CASE") or None, wait).serve()


if __name__ == "__main__":
    main()
