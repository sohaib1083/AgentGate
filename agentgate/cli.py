"""Command line: agentgate serve | create-agent | create-approver | suspend | evidence | verify | mcp

Admin commands talk to a running server at AGENTGATE_URL with AGENTGATE_ADMIN_TOKEN.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .sdk import AgentGate, AgentGateError


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["serve"]:
        from .server import main as serve
        return serve(argv[1:])
    if argv[:1] == ["verify"]:
        from .verify import main as verify
        return verify(argv[1:])
    if argv[:1] == ["mcp"]:
        from .mcp_server import main as mcp
        return mcp()
    ap = argparse.ArgumentParser(prog="agentgate", description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("serve", "verify", "mcp"):
        sub.add_parser(name)
    a = sub.add_parser("create-agent", help="register an agent; prints its API key once")
    a.add_argument("agent_id")
    a.add_argument("--role", choices=["triage", "action"], required=True)
    a.add_argument("--principal", required=True, help="e-mail of the accountable human")
    a.add_argument("--purpose", default="")
    a.add_argument("--model", default="unknown")
    p = sub.add_parser("create-approver", help="register an approver; prints the token once")
    p.add_argument("email")
    p.add_argument("--name", required=True)
    k = sub.add_parser("suspend", help="kill switch for one agent")
    k.add_argument("agent_id")
    k.add_argument("--reason", default="")
    e = sub.add_parser("evidence", help="download the evidence pack")
    e.add_argument("--out", default="agentgate-evidence-pack.zip")
    n = ap.parse_args(argv)
    gate = AgentGate(os.environ.get("AGENTGATE_URL", "http://127.0.0.1:8765"), os.environ.get("AGENTGATE_ADMIN_TOKEN", ""))
    try:
        if n.cmd == "create-agent":
            print(gate.request("POST", "/v1/agents", {"agent_id": n.agent_id, "role": n.role, "principal": n.principal,
                                                      "purpose": n.purpose, "model": n.model})["api_key"])
        elif n.cmd == "create-approver":
            print(gate.request("POST", "/v1/approvers", {"email": n.email, "name": n.name})["token"])
        elif n.cmd == "suspend":
            r = gate.request("POST", f"/v1/agents/{n.agent_id}/suspend", {"reason": n.reason})
            print(f"{r['agent_id']} suspended; {len(r['sessions_terminated'])} session(s) ended, "
                  f"{len(r['holds_rejected'])} hold(s) rejected")
        elif n.cmd == "evidence":
            Path(n.out).write_bytes(gate.request("GET", "/v1/evidence-pack"))
            print(n.out)
    except (AgentGateError, OSError) as err:
        raise SystemExit(f"error: {err}")


if __name__ == "__main__":
    main()
