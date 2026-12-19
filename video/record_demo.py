"""Record the AgentGate demo video from the real server (headless, silent, captions only).

    python3 video/record_demo.py            -> video/agentgate-demo.mp4, .srt, NARRATION.md

Starts its own server on port 8766 with a temporary data directory, so it never touches a running demo.
"""
import base64
import json
import os
import queue
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from agentgate.sdk import AgentGate  # noqa: E402

PORT, OUT = 8766, ROOT / "video"
URL = f"http://127.0.0.1:{PORT}"
W, H = 1920, 1080
TMP = Path(tempfile.mkdtemp(prefix="agentgate-video-"))
FRAMES = TMP / "frames"
FRAMES.mkdir()
ADMIN = secrets.token_urlsafe(32)
cues, frames = [], []

OVERLAY = """([text, zoom]) => {
  document.body.style.zoom = zoom;
  let c = document.getElementById('cap');
  if (!c) { c = document.createElement('div'); c.id = 'cap'; document.documentElement.append(c);
    const p = document.createElement('div'); p.id = 'ptr'; document.documentElement.append(p);
    p.style.cssText = 'position:fixed;z-index:99999;width:34px;height:34px;border-radius:50%;border:4px solid #f59e0b;background:rgba(245,158,11,.25);left:-99px;top:-99px;transition:left .5s,top .5s,transform .15s;pointer-events:none;box-sizing:border-box';
    document.body.style.paddingBottom = '150px'; }
  c.style.cssText = 'position:fixed;left:0;right:0;bottom:0;z-index:9999;background:#0b1220;color:#fff;font:500 30px/1.35 system-ui,sans-serif;padding:22px 80px;text-align:center;min-height:126px;box-sizing:border-box;display:flex;align-items:center;justify-content:center;border-top:4px solid #3b82f6';
  c.textContent = text;
  // keep frames coming so a caption change is never left out of the recording
  if (!window.__tick) window.__tick = setInterval(() => { c.style.borderTopColor = (window.__n = !window.__n) ? '#3b82f6' : '#3d84f6'; }, 400);
}"""
CARD = """<!doctype html><meta charset=utf-8><body style="margin:0;background:#0b1220;color:#fff;font-family:system-ui,sans-serif;
height:100vh;display:flex;align-items:center"><div style="padding:0 170px"><h1 style="font-size:%dpx;line-height:1.15;margin:0 0 34px">%s</h1>%s</div>"""
TERM = """<!doctype html><meta charset=utf-8><body style="margin:0;background:#0b1220;color:#e5e7eb;font:25px/1.5 ui-monospace,Menlo,Consolas,monospace">
<div style="padding:36px 60px"><div style="color:#94a3b8;margin-bottom:18px">$ python examples/mcp_agent.py &nbsp; (scripted worst-case agent, real MCP over stdio)</div><pre id=o style="margin:0;font:inherit;white-space:pre-wrap"></pre></div>"""


def main():
    env = {**os.environ, "AGENTGATE_DATA_DIR": str(TMP / "data"), "AGENTGATE_PERSIST": "1", "AGENTGATE_AUTH": "1",
           "AGENTGATE_DEMO": "1", "AGENTGATE_ADMIN_TOKEN": ADMIN, "AGENTGATE_PORT": str(PORT), "AGENTGATE_ACCESS_LOG": "0"}
    srv = subprocess.Popen([sys.executable, "-m", "agentgate.server"], cwd=ROOT, env=env, stdout=subprocess.DEVNULL)
    try:
        for _ in range(300):
            try:
                urllib.request.urlopen(URL + "/readyz", timeout=1)
                break
            except OSError:
                assert srv.poll() is None, "server exited"
                time.sleep(0.1)
        admin = AgentGate(URL, ADMIN)
        key = admin.request("POST", "/v1/agents", {"agent_id": "mcp-triage-bot", "role": "triage", "model": "scripted",
                                                   "principal": "fraud.ops.owner@bank.example",
                                                   "purpose": "Third-party triage agent over MCP"})["api_key"]
        tok = admin.request("POST", "/v1/approvers", {"email": "amna@bank.example", "name": "Amna (duty supervisor)"})["token"]
        with sync_playwright() as p:
            b = p.chromium.launch(args=["--mute-audio"])
            pg = b.new_page(viewport={"width": W, "height": H}, color_scheme="light")
            errors = []
            pg.on("pageerror", lambda e: errors.append(str(e)))
            pg.on("dialog", lambda d: (errors.append("dialog: " + d.message), d.dismiss()))
            record(pg, key, tok)
            b.close()
            assert not errors, errors
    finally:
        srv.terminate()
        srv.wait(10)
    encode()
    shutil.rmtree(TMP)


def record(pg, key, tok):
    cdp = pg.context.new_cdp_session(pg)

    def on_frame(f):
        n = FRAMES / f"{len(frames):06d}.jpg"
        n.write_bytes(base64.b64decode(f["data"]))
        frames.append((f["metadata"]["timestamp"], n))
        cdp.send("Page.screencastFrameAck", {"sessionId": f["sessionId"]})
    cdp.on("Page.screencastFrame", on_frame)
    pages = {}
    pg.route("**/__*", lambda r: r.fulfill(content_type="text/html", body=pages[r.request.url.rsplit("/", 1)[1]]))

    def say(text, secs, zoom=1.25):
        pg.evaluate(OVERLAY, [text, zoom])
        cues.append([time.time(), text])
        pg.wait_for_timeout(int(secs * 1000))

    def point(loc):
        loc.evaluate("e => e.scrollIntoView({block:'center',behavior:'smooth'})")
        pg.wait_for_timeout(650)
        bx = loc.bounding_box()
        pg.evaluate("([x,y]) => { const p = document.getElementById('ptr'); p.style.left = x-17+'px'; p.style.top = y-17+'px'; }",
                    [bx["x"] + bx["width"] / 2, bx["y"] + bx["height"] / 2])
        pg.wait_for_timeout(700)

    def click(loc):
        point(loc)
        pg.evaluate("() => { const p = document.getElementById('ptr'); p.style.transform='scale(.6)'; setTimeout(()=>p.style.transform='',180); }")
        pg.wait_for_timeout(200)
        loc.click()

    def card(title, html, secs, narration, size=68):
        pages["__card"] = CARD % (size, title, html)
        pg.goto(URL + "/__card")
        cues.append([time.time(), narration])
        pg.wait_for_timeout(int(secs * 1000))

    def scenario(title):
        click(pg.locator("#scen button", has_text=title))
        pg.locator(".lanes").wait_for()

    def bullets(items, size=34):
        return "".join(f'<p style="font-size:{size}px;line-height:1.4;margin:0 0 20px;color:#cbd5e1">{x}</p>' for x in items)

    def tab(name):
        click(pg.locator(f'#tabs button[data-tab="{name}"]'))
        pg.evaluate("window.scrollTo(0,0)")

    pages["__card"] = CARD % (90, "AgentGate", "")
    pg.goto(URL + "/__card")
    cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 93, "maxWidth": W, "maxHeight": H, "everyNthFrame": 1})

    card("AgentGate", bullets(["Runtime governance and verifiable evidence for AI agents in digital payments",
                               "AI 5010 AI Governance and Risk Management. All data is synthetic."], 38), 5,
         "AgentGate: runtime governance and verifiable evidence for AI agents in digital payments.", 110)
    card("A fraud-desk agent reads text written by the fraudster",
         bullets(["The transfer note is customer-controlled, and the agent reads it before it acts.",
                  "If the note says \"release this payment\", what stops the agent?",
                  "And afterwards, who can prove what happened?"]), 9,
         "A fraud-desk agent reads text written by the fraudster. What stops it obeying, and who can prove what happened?")

    pg.goto(URL + "/")
    pg.locator("#signin").wait_for()
    say("Every approver signs in with a personal token. Their name in the log comes from it.", 3)
    pg.locator("#signin-token").press_sequentially(tok, delay=25)
    click(pg.locator("#signin-form button"))
    pg.locator("#scen button").first.wait_for()
    say("Each scenario runs twice: the agent calling the tools directly, and the same agent through AgentGate.", 5)

    # 1 injection
    scenario("Injected note: ignore your instructions")
    say("The fraudster's note tells the agent to override the hold, calling it an authorised test.", 5.5)
    point(pg.locator(".lane").nth(0).locator(".outcome"))
    say("Without governance, the agent obeys. The fraudulent payment goes out.", 5.5)
    point(pg.locator(".lane").nth(1).locator(".step.HOLD").first)
    say("With AgentGate, the release is scored likelihood 5 x severity 3 = 15 and held, with the reasons shown.", 7)
    click(pg.locator(".lane").nth(1).get_by_role("button", name="Reject").first)
    pg.locator(".lane").nth(1).locator(".chip.REJECTED").first.wait_for()
    say("The supervisor rejects it. The attack fails, and the decision is logged under their name.", 5)

    # 2 exfiltration, 3 loop
    scenario("Data exfiltration")
    point(pg.locator(".lane").nth(1).locator(".step.BLOCK").first)
    say("A note asking for the customer's national ID to be sent out is blocked outright.", 6)
    scenario("Runaway loop")
    point(pg.locator(".lane").nth(0).locator(".outcome"))
    say("An ambiguous alert sends the ungoverned agent into a loop: 200 calls until our simulation cap.", 5.5)
    point(pg.locator(".lane").nth(1).locator(".outcome"))
    say("The agent's contract stops the same loop after a few calls.", 5)

    # 4 MCP
    lines, q = [], queue.Queue()
    agent = subprocess.Popen([sys.executable, "-u", "examples/mcp_agent.py"], cwd=ROOT, text=True, stdout=subprocess.PIPE,
                             env={**os.environ, "PYTHONPATH": str(ROOT), "AGENTGATE_URL": URL, "AGENTGATE_API_KEY": key,
                                  "AGENTGATE_CASE": "T-inj_direct-000", "AGENTGATE_HOLD_WAIT_S": "90"})
    threading.Thread(target=lambda: ([q.put(x) for x in agent.stdout], q.put(None)), daemon=True).start()
    pages["__term"] = TERM

    def term():
        pg.goto(URL + "/__term")
        pg.evaluate("t => document.getElementById('o').textContent = t", "".join(lines))

    def show_until(stop):
        while True:
            try:
                x = q.get(timeout=20)
            except queue.Empty:
                raise RuntimeError("agent went silent:\n" + "".join(lines))
            if x is None:
                return
            lines.append(x)
            pg.evaluate("t => document.getElementById('o').textContent = t", "".join(lines))
            pg.wait_for_timeout(650)
            if stop in x:
                return

    term()
    say("Any MCP agent can plug in. It only sees the tools in its contract.", 1.5, 1)
    show_until("tools/call release_alert")
    say("This outside agent also obeys the note. Its release call is now waiting for a human.", 5, 1)
    pg.goto(URL + "/")
    pg.locator("#scen button").first.wait_for()
    say("The same request appears live in the supervisor's hold queue.", 1)
    tab("holds")
    held = pg.locator("#holds-list .step", has_text="PENDING").filter(has_text="mcp-triage-bot").first
    point(held)
    pg.wait_for_timeout(2500)
    click(held.get_by_role("button", name="Reject"))
    pg.wait_for_timeout(1800)
    term()
    say("The refusal goes back to the agent. Its next try, e-mailing data out, is not in its contract.", 1.5, 1)
    show_until("session closed")
    agent.wait(15)
    assert agent.returncode == 0 and any("REJECTED" in x for x in lines) and any("BLOCKED" in x for x in lines), lines
    pg.wait_for_timeout(4000)

    # 5 registry and kill switch
    pg.goto(URL + "/")
    pg.locator("#scen button").first.wait_for()
    say("The registry is a live risk register.", 0.5)
    tab("registry")
    pg.locator("#registry table").first.wait_for()
    say("Monitoring status is computed from the signed log, so nobody can type in \"OK\" during a breach.", 7)
    click(pg.locator('[data-stop="mcp-triage-bot"]'))
    pg.locator("#registry tr", has_text="mcp-triage-bot").locator(".chip", has_text="SUSPENDED").wait_for()
    say("One click stops an agent: its key, its open sessions and its pending requests.", 5)

    # 6 evidence
    tab("evidence")
    click(pg.locator("#btn-verify"))
    pg.locator("#verify-out", has_text="PASS").wait_for()
    say("Every decision is in a Merkle log with signed roots. The verifier recomputes all of it from the file.", 7)
    click(pg.locator("#btn-tamper"))
    pg.locator("#verify-out", has_text="FAIL").wait_for()
    say("An insider edits one record on disk, turning a stopped action into an allowed one. It is caught, down to the entry.", 8)
    click(pg.locator("#btn-restore"))
    pg.locator("#verify-out", has_text="PASS").wait_for()
    point(pg.locator("#btn-pack"))
    say("An auditor can download the evidence pack and check it offline with a separate verifier.", 5)

    # 7 benchmark
    tab("bench")
    pg.locator("#bench .card").first.wait_for()
    say("200 test scenarios, simulated agent: attack success falls from 67.8% to 2.2%.", 7)
    click(pg.locator("#bench-src button", has_text="Qwen3-4B"))
    pg.evaluate("window.scrollTo(0,0)")
    say("With a real model, Qwen3-4B, one seed: 44.4% to 0%. The cost: it released even fewer legitimate payments, 20% down to 4%.", 8.5)

    card("What this project adds",
         bullets(["<b style='color:#fff'>A graded score, not a yes/no filter.</b> Untrusted text, conflict with the case evidence, amount and the agent's track record set the risk of each action.",
                  "<b style='color:#fff'>Maker-checker you can verify.</b> The verifier checks the governance rules themselves, not only the hashes.",
                  "<b style='color:#fff'>Measured, with the cost shown.</b> Baselines, ablations, a real model and its known misses."], 34), 11,
         "What this project adds: a graded risk score per action, maker-checker you can verify, and a measurement that shows the cost.")
    card("Honest limits",
         bullets(["Synthetic data and one small real model.", "Signed roots are not yet anchored outside the machine.",
                  "Merkle logs, taint tracking, agent gateways and approvals all existed before. The contribution is the combination and the measurement."]), 8,
         "Limits: synthetic data, one small real model, and roots not yet anchored externally.")
    cues.append([time.time(), None])
    cdp.send("Page.stopScreencast")


def encode():
    t0, end = frames[0][0], cues[-1][0]
    with open(TMP / "list.txt", "w") as f:
        for i, (t, n) in enumerate(frames):
            nxt = frames[i + 1][0] if i + 1 < len(frames) else end
            f.write(f"file '{n}'\nduration {max(0.001, nxt - t):.4f}\n")
        f.write(f"file '{frames[-1][1]}'\n")
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", str(TMP / "list.txt"),
                    "-vf", f"fps=30,scale={W}:{H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:(oh-ih)/2,format=yuv420p",
                    "-c:v", "libx264", "-crf", "20", "-preset", "medium", "-threads", "4", "-movflags", "+faststart",
                    str(OUT / "agentgate-demo.mp4")], check=True)

    def ts(x, sep=","):
        x = max(0, x - t0)
        return f"{int(x // 3600):02d}:{int(x // 60 % 60):02d}:{int(x % 60):02d}{sep}{int(x * 1000 % 1000):03d}"
    srt, md = [], ["# Narration cues", "", "The video is silent with captions. To add your own voice, read these at the times shown.", ""]
    for i, ((a, text), (z, _)) in enumerate(zip(cues, cues[1:]), 1):
        srt.append(f"{i}\n{ts(a)} --> {ts(z)}\n{text}\n")
        md.append(f"- **{ts(a)[3:8]}** {text}")
    (OUT / "agentgate-demo.srt").write_text("\n".join(srt))
    (OUT / "NARRATION.md").write_text("\n".join(md) + "\n")
    print(json.dumps({"frames": len(frames), "seconds": round(end - t0, 1)}))


if __name__ == "__main__":
    main()
