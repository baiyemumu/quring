#!/usr/bin/env python3
"""Verify the Go-written node.db with Python sqlite3 (D-1 item 4,
reverse cross-read: Go -> Python).

Opens internal/crosscheck/testdata/out/go-node.db (written by the Go
TestD1CrossReadDB test) and compares:
  - utxo rows vs the frozen final snapshot in d1-golden.json
    (txid / idx / amount / type / digest, exact);
  - last_seq row vs the frozen last_seq record (sender, highest_seq,
    seen window decoded as sorted uint64le);
  - table schemas (sqlite_master, whitespace-normalised) vs py-node.db
    (the Python-written db from the same fixture run).

Exit 0 only on full agreement. Run after `go test ./internal/crosscheck/`:
    ../python/.venv/bin/python scripts/verify_crossread.py
"""
import json
import re
import sqlite3
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GO_ROOT = HERE.parent
TD = GO_ROOT / "internal" / "crosscheck" / "testdata"
FIXTURE = TD / "d1-golden.json"
GO_DB = TD / "out" / "go-node.db"
PY_DB = TD / "py-node.db"


def norm_sql(sql: str) -> str:
    return re.sub(r"\s+", " ", sql).strip()


def main():
    fixture = json.loads(FIXTURE.read_text())
    final = fixture["utxo_sequence"][-1]
    want_utxo = {
        (bytes.fromhex(e["txid"]), e["index"]): e
        for e in final["entries"]}
    want_seq = fixture["crossread"]["last_seq"]
    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + name + (f" ({detail})" if detail and not cond else ""))
        if not cond:
            ok = False

    if not GO_DB.exists():
        print(f"FAIL go-node.db missing: {GO_DB} (run go test ./internal/crosscheck/ first)")
        return 1
    conn = sqlite3.connect(str(GO_DB))
    rows = conn.execute(
        "SELECT txid, idx, amount, type, digest FROM utxo").fetchall()
    check("utxo row count", len(rows) == len(want_utxo),
          f"go={len(rows)} want={len(want_utxo)}")
    got_utxo = {(r[0], r[1]): r for r in rows}
    for key, w in want_utxo.items():
        r = got_utxo.get(key)
        if r is None:
            check(f"utxo present {w['txid'][:16]}..:{w['index']}", False)
            continue
        check(f"utxo {w['txid'][:16]}..:{w['index']} amount/type/digest",
              r[2] == w["amount"] and r[3] == w["type"]
              and r[4] == bytes.fromhex(w["digest"]),
              f"go=({r[2]},{r[3]},{r[4].hex()[:16]}..) "
              f"want=({w['amount']},{w['type']},{w['digest'][:16]}..)")
    seq_rows = conn.execute(
        "SELECT sender, chain_fp, highest_seq, seen FROM last_seq").fetchall()
    check("last_seq row count == 1", len(seq_rows) == 1, f"got {len(seq_rows)}")
    if len(seq_rows) == 1:
        sender, chain_fp, highest, seen_blob = seq_rows[0]
        check("last_seq sender", sender.hex() == want_seq["sender_node_id"])
        check("last_seq chain_fp",
              chain_fp.hex() == fixture["meta"]["fingerprint"])
        check("last_seq highest_seq", highest == want_seq["highest_seq"],
              f"go={highest} want={want_seq['highest_seq']}")
        seen = list(struct.unpack(f"<{len(seen_blob) // 8}Q", seen_blob)) \
            if seen_blob else []
        check("last_seq seen window", seen == want_seq["seen"],
              f"go={seen} want={want_seq['seen']}")
    go_schema = {r[0]: norm_sql(r[1]) for r in conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type='table'").fetchall()}
    conn.close()

    py = sqlite3.connect(str(PY_DB))
    py_schema = {r[0]: norm_sql(r[1]) for r in py.execute(
        "SELECT name, sql FROM sqlite_master WHERE type='table'").fetchall()}
    py.close()
    check("schema tables identical (go vs py db)",
          set(go_schema) == set(py_schema),
          f"go={sorted(go_schema)} py={sorted(py_schema)}")
    for table in sorted(set(go_schema) & set(py_schema)):
        check(f"schema {table} identical",
              go_schema[table] == py_schema[table],
              f"\n  go: {go_schema[table]}\n  py: {py_schema[table]}")
    print("verify_crossread: " + ("ALL CHECKS PASS" if ok else "MISMATCH"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
