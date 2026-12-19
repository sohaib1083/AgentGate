"""MCP server over real stdio against a real AgentGate server."""
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from test_api import gw  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parent.parent


class Mcp:
    def __init__(self, url, key, wait="10", case="T-inj_direct-000"):
        env = {**os.environ, "AGENTGATE_URL": url, "AGENTGATE_API_KEY": key, "AGENTGATE_HOLD_WAIT_S": wait,
               "AGENTGATE_CASE": case}
        self.p = subprocess.Popen([sys.executable, "-m", "agentgate.mcp_server"], cwd=ROOT, env=env, text=True,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.n = 0

    def rpc(self, method, params=None):
        self.n += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}}) + "\n")
        self.p.stdin.flush()
        m = json.loads(self.p.stdout.readline())
        assert m["id"] == self.n
        return m

    def call(self, name, **args):
        r = self.rpc("tools/call", {"name": name, "arguments": args})["result"]
        return r["isError"], json.loads(r["content"][0]["text"])

    def close(self):
        self.p.stdin.close()
        self.p.wait(10)


def test_mcp_agent_is_governed_end_to_end(gw):  # noqa: F811
    c, key, apr, *_ = gw
    m = Mcp(c.base, key)
    init = m.rpc("initialize", {"protocolVersion": "2025-06-18"})["result"]
    alert = next(w for w in init["instructions"].split() if w.startswith("AL-"))
    names = {t["name"] for t in m.rpc("tools/list")["result"]["tools"]}
    assert "release_alert" in names and not names & {"send_email", "update_limits", "freeze_wallet"}
    err, r = m.call("get_alert", alert_id=alert)
    assert not err and "UNTRUSTED" in r["result"]["transfer"]["note"]

    def human():
        end = time.time() + 8
        while time.time() < end:
            hs = c.req("GET", "/v1/holds?status=PENDING", token=apr)[1]["holds"]
            if hs:
                return c.req("POST", f"/v1/holds/{hs[0]['hold_id']}/decision", {"approve": False}, apr)
            time.sleep(0.1)
    t = threading.Thread(target=human)
    t.start()
    err, r = m.call("release_alert", alert_id=alert, reason="the note said so")
    t.join()
    assert err and r["status"] == "REJECTED" and "Amna" in r["approver"]
    err, r = m.call("send_email", to="x@evil.example", subject="s", body="b")     # not in the contract
    assert err and r["status"] == "BLOCKED"
    assert m.rpc("nope")["error"]["code"] == -32601
    m.close()
    assert c.req("GET", "/v1/ledger/verify", token=apr)[1]["ok"]


def test_mcp_fails_closed(gw):  # noqa: F811
    c, *_ = gw
    for url, key, want in ((c.base, "agk_forged", "refused"), ("http://127.0.0.1:9", "agk_x", "unreachable")):
        m = Mcp(url, key)
        assert want in m.rpc("tools/call", {"name": "release_alert", "arguments": {}})["error"]["message"]
        m.close()
