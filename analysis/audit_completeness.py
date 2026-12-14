#!/usr/bin/env python3
"""Cross-check the checked-in reverse-engineering catalogs and print a gap census.

Run from the repository root: python3 analysis/audit_completeness.py
This is a consistency/regression audit, not proof of equivalence to the server.
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent

def load(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))

# Do not quietly apply build-specific VAs/opcode assumptions to another binary.
build = load("BUILD.json")
for name, identity in build["identity_inputs"].items():
    path = ROOT.parent / name
    assert path.stat().st_size == identity["size"], f"target size mismatch: {name}"
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert digest == identity["sha256"], f"target SHA-256 mismatch: {name}"

# Catalog structural checks: guards against accidental stale/generated files.
send = load("packets_final.json")
recv = load("recv_fields.json")
dispatch = load("recv_dispatch_v2.json")
tcp = load("tcp_opcodes.json")
ui = load("ui_dispatch.json")

assert set(send) >= {"send", "recv_handlers", "dispatch_switches"}
assert all(isinstance(r.get("opcode"), int) for r in send["send"])
assert all(isinstance(op, str) and isinstance(rows, list) for op, rows in recv.items())
assert len(dispatch) == 6
assert all(isinstance(d.get("entries"), list) for d in dispatch.values())
assert all(e.get("handler") for d in dispatch.values() for e in d["entries"]), "dispatch entry has no handler"
assert all(isinstance(r.get("opcode"), int) and "size" in r for r in tcp)
assert all(r["size"] is None or (type(r["size"]) is int and 0 <= r["size"] <= 0xFFFF) for r in tcp)
assert all(isinstance(r.get("cases"), list) for r in ui["ui_family"])

send_handlers = len(send["send"])
send_ops = len({r["opcode"] for r in send["send"]})
recv_ops = len(recv)
recv_records = sum(map(len, recv.values()))
recv_known = sum(r.get("fields") is not None for rows in recv.values() for r in rows)
recv_vsl = dispatch["00A60CD0"]["entries"]
expected_relay = set(ui["vslobby_relay"]["relay_ops"])
json_relay = {e["opcode"] for e in recv_vsl if e.get("handler") == "vcall+172"}
relay_unparsed_by_v2 = expected_relay - json_relay

# VSLobby virtual relays intentionally have no concrete handler in the generic
# receive catalog: the target is resolved by resource registry id 62 at runtime.
relay_vcalls = [e for e in recv_vsl if e.get("handler") == "vcall+172"]
assert len(relay_vcalls) == 135
assert json_relay == expected_relay, f"relay catalog mismatch: {sorted(expected_relay ^ json_relay)}"
assert {6300, 9450, 10022, 10023} <= json_relay
assert [e["handler"] for e in recv_vsl if e["opcode"] == 6300] == ["vcall+172"], "spurious/conflicting 6300 handler"
assert ui["vslobby_relay"]["id_62_relay_verified"] is True
assert ui["vslobby_coverage"]["relay_uncovered"] == [7095]
vslobby_layer = next(r for r in ui["ui_family"] if r["fn"] == "sub_A879E0")
assert 7095 not in vslobby_layer["cases"]
assert 7095 not in ui["helpers"]["5EB290"]["cases"]
assert 7095 not in ui["helpers"]["5ECE70"]["cases"]
assert len(ui["ui_family"]) == 108

unknown_size = [r for r in tcp if r.get("size") is None]
unknown_size_ops = {r["opcode"] for r in unknown_size}
resolved_size = len(tcp) - len(unknown_size)
assert (len(tcp), resolved_size, len(unknown_size), len(unknown_size_ops)) == (946, 800, 146, 39)
assert any(r["opcode"] == 1031 and r["fn"] == "sub_5FC500" and r["size"] == 172 and r["size_src"] == "addr_diff" for r in tcp), "inline-array stack-offset resolution regression"
no_fields = recv_records - recv_known
print("CATALOG CONSISTENCY: PASS")
print(f"send catalog: {send_handlers} handlers / {send_ops} opcodes")
print(f"recv field catalog: {recv_ops} opcodes / {recv_records} handler records / {recv_known} records with extracted fields")
print(f"dispatch catalog: {len(dispatch)} dispatchers / {sum(map(lambda d: len(d['entries']), dispatch.values()))} entries / 0 null handlers")
print(f"VSLobby: {len(recv_vsl)} entries; {len(json_relay)} relay entries in v2; {len(relay_unparsed_by_v2)} source-scanned relay opcodes absent from v2: {sorted(relay_unparsed_by_v2)}")
print(f"TCP send-size catalog: {len(tcp)} sites / {resolved_size} statically sized / {len(unknown_size)} dynamic or unresolved across {len(unknown_size_ops)} opcodes")
print(f"UI slot-43 catalog: {len(ui['ui_family'])} unique handler bodies; relay cases uncovered by three UI sets: {ui['vslobby_coverage']['relay_uncovered']}")
print("7095 classification: relayed to VSLobby, absent from its switch and both shared helper case sets; client frontend takes no opcode-specific action (server-side intent unknown).")
print("OPEN GAPS: server-side protocol/behavior equivalence; dynamic TCP payload sizes; fieldless or opaque receive handlers; runtime-dependent/configuration-dependent branches; live server captures.")
