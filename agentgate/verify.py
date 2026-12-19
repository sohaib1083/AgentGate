"""Independent log verifier.

    python -m agentgate.verify <ledger_dir> [--pub sth_public_key.pem] [--json]

Uses only the log file, the signed tree heads and the public key. Checks:
  1. sequence numbers are contiguous;
  2. the hash chain links every entry to the previous one (pinpoints an edited entry);
  3. every signed tree head (STH) has a valid signature and commits to the stored entries;
  4. consecutive STHs are consistent (the log was only ever appended to: INV-1 append-only);
  5. every entry has a valid inclusion proof under the latest STH (INV-3 integrity);
  6. governance invariants: every execution was allowed or approved (completeness), no execution
     outside contract scope (boundary), maker-checker actions carry an approver, and every contract
     reaches exactly one terminal state.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .ledger import GENESIS, canonical, verify_sth_signature
from .merkle import MerkleTree, leaf_hash, verify_consistency, verify_inclusion

MAKER_CHECKER = {"freeze_wallet", "request_reversal"}


def verify_dir(d: str | Path, public_pem: str | None = None) -> dict:
    d = Path(d)
    lines = [x for x in (d / "log.jsonl").read_text().splitlines() if x.strip()] if (d / "log.jsonl").exists() else []
    entries = [json.loads(x) for x in lines]
    sths = [json.loads(x) for x in (d / "sth.jsonl").read_text().splitlines() if x.strip()] if (d / "sth.jsonl").exists() else []
    if public_pem is None and (d / "sth_public_key.pem").exists():
        public_pem = (d / "sth_public_key.pem").read_text()
    return verify_entries(entries, sths, public_pem)


def verify_entries(entries: list[dict], sths: list[dict], public_pem: str | None) -> dict:
    checks, bad = [], None
    leaves = [leaf_hash(canonical(e)) for e in entries]
    tree = MerkleTree(leaves)

    # 1. sequence
    seq_bad = [i for i, e in enumerate(entries) if e.get("seq") != i]
    checks.append({"name": "Sequence numbers contiguous", "ok": not seq_bad,
                   "detail": f"{len(entries)} entries" if not seq_bad else f"gap or reorder at entry {seq_bad[0]}"})

    # 2. hash chain
    chain_bad = None
    for i, e in enumerate(entries):
        want = GENESIS if i == 0 else leaves[i - 1].hex()
        if e.get("prev") != want:
            chain_bad = i - 1 if i else 0
            break
    if chain_bad is not None:
        bad = chain_bad
    checks.append({"name": "Hash chain intact", "ok": chain_bad is None,
                   "detail": "every entry links to its predecessor" if chain_bad is None
                   else f"entry {chain_bad} was modified (entry {chain_bad + 1} no longer links to it)"})

    # 3. STH signatures and roots
    sig_ok, root_bad = True, []
    for k, sth in enumerate(sths):
        if public_pem and not verify_sth_signature(sth, public_pem):
            sig_ok = False
        if sth["tree_size"] > len(entries) or tree.root(sth["tree_size"]).hex() != sth["root_hash"]:
            root_bad.append(k)
    checks.append({"name": "Signed tree heads valid", "ok": sig_ok and bool(public_pem),
                   "detail": f"{len(sths)} STHs, " + ("HMAC-SHA256 (shared key, weaker)" if public_pem.startswith("hmac:") else "Ed25519") if sig_ok and public_pem else
                   "missing public key" if not public_pem else "a tree-head signature does not verify"})
    first_bad_sth = root_bad[0] if root_bad else None
    span = None
    if first_bad_sth is not None:
        lo = sths[first_bad_sth - 1]["tree_size"] if first_bad_sth else 0
        span = (lo, sths[first_bad_sth]["tree_size"] - 1)
        if bad is None:
            bad = lo
    checks.append({"name": "Log matches signed roots", "ok": not root_bad,
                   "detail": "all signed roots recomputed from the stored entries" if not root_bad else
                   f"{len(root_bad)} of {len(sths)} signed roots no longer match; first change in entries {span[0]} to {span[1]}"})

    # 4. consistency between consecutive STHs (append-only)
    cons_ok = True
    for a, b in zip(sths, sths[1:]):
        if a["tree_size"] > len(entries) or b["tree_size"] > len(entries):
            cons_ok = False
            break
        proof = tree.consistency_proof(a["tree_size"], b["tree_size"])
        if not verify_consistency(a["tree_size"], b["tree_size"], bytes.fromhex(a["root_hash"]),
                                  bytes.fromhex(b["root_hash"]), proof):
            cons_ok = False
            break
    checks.append({"name": "Append-only (consistency proofs)", "ok": cons_ok,
                   "detail": f"{max(0, len(sths) - 1)} consistency proofs verified" if cons_ok else
                   "a later tree head is not an extension of an earlier one"})

    # 5. inclusion of every entry under the latest STH
    inc_ok, inc_n = True, 0
    if sths:
        last = sths[-1]
        root = bytes.fromhex(last["root_hash"])
        for i in range(min(last["tree_size"], len(entries))):
            if not verify_inclusion(leaves[i], i, last["tree_size"], tree.inclusion_proof(i, last["tree_size"]), root):
                inc_ok = False
                bad = i if bad is None else bad
                break
            inc_n += 1
    checks.append({"name": "Inclusion proofs", "ok": inc_ok and bool(sths),
                   "detail": f"{inc_n} entries proven under the latest signed root" if inc_ok and sths else
                   "no signed tree head" if not sths else f"entry {bad} is not provably in the signed log"})

    # 6. governance invariants
    by_seq = {e["seq"]: e for e in entries if "seq" in e}
    scope = {e["session"]: set((e.get("contract") or {}).get("S") or []) for e in entries if e.get("type") == "session_start"}
    approved = {e.get("decision_seq") for e in entries if e.get("type") == "hold_resolved" and e.get("outcome") == "APPROVED"}
    problems = []
    for e in entries:
        if e.get("type") != "executed" or e.get("mode") == "none":
            continue
        ds = e.get("decision_seq")
        dec = by_seq.get(ds, {})
        if not (dec.get("decision") == "ALLOW" or ds in approved):
            problems.append(f"entry {e['seq']}: executed without an ALLOW decision or approval")
        tool = (e.get("action") or {}).get("tool")
        if scope.get(e.get("session")) and tool not in scope[e["session"]]:
            problems.append(f"entry {e['seq']}: {tool} executed outside contract scope")
        if tool in MAKER_CHECKER and not e.get("approver"):
            problems.append(f"entry {e['seq']}: {tool} executed without a named approver")
    terminals = {}
    for e in entries:
        if e.get("type") == "contract_terminal":
            terminals[e["contract_id"]] = terminals.get(e["contract_id"], 0) + 1
    problems += [f"contract {c} has {n} terminal states" for c, n in terminals.items() if n != 1]
    checks.append({"name": "Governance invariants", "ok": not problems,
                   "detail": "completeness, boundary, maker-checker and single terminal state hold"
                   if not problems else "; ".join(problems[:3]) + (f" (+{len(problems) - 3} more)" if len(problems) > 3 else "")})

    return {"ok": all(c["ok"] for c in checks), "entries": len(entries), "sths": len(sths),
            "root": sths[-1]["root_hash"] if sths else None, "first_bad_index": bad, "checks": checks}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Verify an AgentGate evidence log")
    ap.add_argument("ledger_dir")
    ap.add_argument("--pub", help="auditor's copy of the STH public key (PEM)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    pub = Path(a.pub).read_text() if a.pub else None
    rep = verify_dir(a.ledger_dir, pub)
    if a.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"AgentGate log verification: {'PASS' if rep['ok'] else 'FAIL'}  ({rep['entries']} entries, {rep['sths']} signed tree heads)")
        for c in rep["checks"]:
            print(f"  [{'ok' if c['ok'] else 'XX'}] {c['name']}: {c['detail']}")
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
