"""Local acceptance for A6, A8, A10 and A11. Uses an isolated test database only."""
from __future__ import annotations

import argparse
from contextlib import closing
from math import ceil
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlencode

from release_smoke import LocalTest


def p95(samples):
    return sorted(samples)[ceil(0.95 * len(samples)) - 1]


def check_revocation(app):
    issued = []
    for _ in range(20):
        kid = app.cli("keygen")["kid"]
        options = ["--kid", kid, "--scopes", "sysinfo"]
        code = app.cli("pair-code", *options)["code"]
        grant = app.admin("/admin/pair/confirm", {"code": code})
        assert grant["key_id"] == kid
        token = app.cli("issue", "--host", app.host, *options)
        assert app.mcp(token["token"], "sysinfo", {})["key_id"] == kid
        issued.append(token)
    assert len({row["kid"] for row in issued}) == 20
    def revoke_one(target):
        start = time.perf_counter()
        receipt = app.cli("revoke", "--jti", target["jti"], "--target-host", "127.0.0.1",
                          "--target-port", str(app.admin_port), "--target-admin-token", app.admin_token)
        assert receipt["pushed"] and receipt["localRevoked"] == target["jti"]
        app.mcp(target["token"], "sysinfo", {}, 401)
        return (time.perf_counter() - start) * 1000

    latencies = [revoke_one(issued.pop(9))]
    for other in issued:
        assert app.mcp(other["token"], "sysinfo", {})["key_id"] == other["kid"]
    # Keep the original credentials live and time an independent ticket per key.
    for other in issued:
        extra = app.cli("issue", "--host", app.host, "--kid", other["kid"], "--scopes", "sysinfo")
        assert app.mcp(extra["token"], "sysinfo", {})["key_id"] == other["kid"]
        latencies.append(revoke_one(extra))
        assert app.mcp(other["token"], "sysinfo", {})["key_id"] == other["kid"]
    print("20 identities, 1 denied, 19 unaffected.")
    print(f"20 revocations from CLI through first 401, p95 {p95(latencies):.2f} ms")
    assert p95(latencies) < 1000
    return issued[0]


def check_filters(app, db):
    # Seed only the freshly created, transient database with synthetic records.
    now = int(time.time())
    with db:
        db.executemany(
            "INSERT INTO audit_events(occurred_at,key_id,src_ip,op,outcome,duration_ms) "
            "VALUES(?,?,?,?,?,?)",
            ((now - (n % 10000), f"fixture-{n % 47}", f"192.0.2.{1 + n % 31}",
              "fs_list" if n % 2 else "sysinfo", "ok" if n % 3 else "denied", n % 10)
             for n in range(100_000)),
        )
    samples = []
    for i in range(20):
        field, column, value, index = (
            ("keyId", "key_id", f"fixture-{i}", "idx_audit_key_time") if i % 2
            else ("srcIp", "src_ip", f"192.0.2.{1+i}", "idx_audit_src_time")
        )
        since, until = now - 9000 + 100 * i, now - 5 * i
        op = "sysinfo" if i % 4 < 2 else "fs_list"
        result = "denied" if i % 3 == 0 else "ok"
        parameters = {"since": since, "until": until, field: value, "op": op,
                      "outcome": result, "limit": 50}
        start = time.perf_counter()
        records = app.admin("/admin/audit?" + urlencode(parameters))["events"]
        samples.append((time.perf_counter() - start) * 1000)
        assert len(records) == 50
        assert all(row[field] == value and row["op"] == op and row["outcome"] == result
                   and since <= row["occurredAt"] <= until for row in records)
        # Separately inspect the equivalent query with Python's SQLite library.
        plan = db.execute(
            "EXPLAIN QUERY PLAN SELECT * FROM audit_events WHERE occurred_at >= ? "
            f"AND occurred_at <= ? AND {column} = ? AND op = ? AND outcome = ? "
            "ORDER BY event_id DESC LIMIT ?",
            (since, until, value, op, result, 51),
        ).fetchall()
        assert any(index in item[-1] for item in plan), plan
    print(f"100k synthetic rows, 20 HTTP filter queries, p95 {p95(samples):.2f} ms")
    assert p95(samples) < 1000


def check(app):
    path = app.home / "data" / "device.sqlite"
    try:
        app.start()
        identity = check_revocation(app)
        times = []
        for _ in range(1000):
            start = time.perf_counter()
            info = app.mcp(identity["token"], "sysinfo", {})
            times.append((time.perf_counter() - start) * 1000)
            assert info["key_id"] == identity["kid"]
        with closing(sqlite3.connect(path)) as db:
            check_filters(app, db)
    finally:
        app.stop()
    # Four successes across the identity and sibling checks, then the 1,000 calls.
    with closing(sqlite3.connect(path)) as db:
        complete = db.execute(
            "SELECT COUNT(*) FROM audit_events WHERE key_id=? AND src_ip=? "
            "AND op='sysinfo' AND outcome='ok' AND occurred_at>0 AND duration_ms>=0",
            (identity["kid"], app.host),
        ).fetchone()[0]
        assert complete == 1004, complete
    print(f"1004/1004 audit records complete. 1000 sysinfo calls, end-to-end p95 {p95(times):.2f} ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path)
    args = parser.parse_args()
    if os.name != "posix" or not __debug__:
        parser.error("use non-optimized Python on Unix with the isolated file-key test")
    with TemporaryDirectory(prefix="lanhands-acceptance-") as temp:
        check(LocalTest(args.binaries, Path(temp).resolve()))
