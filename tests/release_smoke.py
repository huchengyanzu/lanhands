"""Exercise extracted Unix release binaries in a disposable home on loopback."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener


def free_port(host):
    with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


class LocalTest:
    def __init__(self, binaries, root, ipv6=False):
        self.home = root
        self.work = root / "work"
        self.work.mkdir()
        self.bin = binaries.resolve()
        self.env = dict(os.environ, HOME=str(root), LANLINK_KEY_STORE="file",
                        LANCTLD_CONFIG=str(root / "config.toml"), RUST_LOG="warn")
        self.host = "::1" if ipv6 else "127.0.0.1"
        self.opener = build_opener(ProxyHandler({}))
        self.port = free_port(self.host)
        self.admin_port = free_port(self.host)
        while self.port == self.admin_port:
            self.admin_port = free_port(self.host)
        address = "[::1]" if ipv6 else "127.0.0.1"
        self.origin = f"http://{address}:{self.admin_port}"
        self.data = f"http://{address}:{self.port}/mcp"
        self.admin_token = ""
        self.log = root / "daemon.log"
        self.daemon = None
        self.write_config(root / "config.toml", self.port, self.admin_port)

    def write_config(self, path, data_port, admin_port):
        path.write_text(f'[data_plane]\nbind="{self.host}"\nport={data_port}\n'
                        f'[admin_plane]\nbind="{self.host}"\nport={admin_port}\n', encoding="utf8")

    def cli(self, *args, code=0):
        result = subprocess.run([self.bin / "lanctl", "--json", *args], env=self.env,
                                cwd=self.home, timeout=20, capture_output=True)
        if result.returncode != code:
            raise RuntimeError(f"lanctl {args[0]} returned {result.returncode}, expected {code}")
        return json.loads(result.stdout) if code == 0 else result.stderr.decode()

    def request(self, url, payload=None, token="", headers=None, status=200):
        request = Request(url, headers={"Content-Type": "application/json", **(headers or {})},
                          data=json.dumps(payload).encode() if payload is not None else None)
        if token:
            request.add_header("Authorization", "Bearer " + token)
        try:
            response = self.opener.open(request, timeout=45)
        except HTTPError as error:
            response = error
        with response:
            if response.status != status:
                raise RuntimeError(f"Expected HTTP {status}, got {response.status} from {url}")
            raw = response.read().decode("utf8")
            if status != 200:
                return None
            if "text/event-stream" in response.headers.get("content-type", ""):
                raw = next(s[5:] for s in reversed(raw.splitlines()) if s.startswith("data:"))
            return json.loads(raw)

    def admin(self, path, body=None, status=200):
        return self.request(self.origin + path, body, self.admin_token,
                            {"Origin": self.origin, "X-LanCtl-Client": "web"}, status)

    def mcp(self, token, tool, args, status=200):
        version = "2026-07-28"
        payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": tool, "arguments": args, "_meta": {
                "io.modelcontextprotocol/protocolVersion": version,
                "io.modelcontextprotocol/clientCapabilities": {}}}}
        response = self.request(self.data, payload, token, {
            "Accept": "application/json, text/event-stream", "Mcp-Method": "tools/call",
            "Mcp-Protocol-Version": version, "Mcp-Name": tool}, status)
        if status == 200:
            return json.loads(response["result"]["content"][0]["text"])

    def start(self):
        with self.log.open("wb") as f:
            self.daemon = subprocess.Popen([self.bin / "lanctld"], cwd=self.home,
                                           env=self.env, stdout=f, stderr=f)
        for _ in range(150):
            if self.daemon.poll() is not None:
                raise RuntimeError("daemon failed to start")
            try:
                if self.admin("/health")["db_ok"]:
                    break
            except URLError:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("health check timed out")
        password = re.search(r"^    ([a-zA-Z0-9]{24})\s*$", self.log.read_text(), re.M)[1]
        self.admin_token = self.admin("/admin/login", {"password": password})["token"]

    def stop(self):
        if self.daemon and self.daemon.poll() is None:
            self.daemon.terminate()
            try:
                self.daemon.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.daemon.kill()
                self.daemon.wait()
                raise
            assert self.daemon.returncode == 0, "unclean daemon shutdown"

    def pair(self):
        ident = self.cli("init")
        scopes = "sysinfo,shell,tasks,fs.read,fs.write"
        self.options = ["--scopes", scopes, "--ws", str(self.work)]
        pair = self.cli("pair-code", "--ttl", "300", *self.options)
        before = self.admin("/admin/snapshot")
        code = {"code": pair["code"]}
        preview = self.admin("/admin/pair/preview", code)
        assert preview["granted_by"] == ident["kid"]
        assert preview["effective_workspace"] == [str(self.work)]
        assert set(preview["effective_scopes"]) == set(scopes.split(","))
        self.admin("/admin/pair/confirm", dict(code, expected_workspace=[]), 409)
        code["expected_workspace"] = preview["effective_workspace"]
        assert self.admin("/admin/pair/confirm", code)["key_id"] == ident["kid"]
        after = self.admin("/admin/snapshot?since=" + str(before["revision"]))
        assert after["changed"] and after["keyCount"] == 1
        self.cred = self.cli("issue", "--host", self.host, "--hours", "2", *self.options)
        assert self.cred["ttl_seconds"] == 7200
        self.token = self.cred["token"]

    def check(self, long_test=False):
        self.pair()
        assert self.mcp(self.token, "sysinfo", {})["key_id"] == self.cred["kid"]
        assert self.mcp(self.token, "fs_read", {"path": str(self.work / "missing")})["errorCode"] == "not_found"
        path = str(self.work / "note.txt")
        self.mcp(self.token, "fs_write", {"path": path, "content": "Hello!"})
        assert self.mcp(self.token, "fs_read", {"path": path})["content"] == "Hello!"
        run = self.mcp(self.token, "shell_exec", {"argv": ["hostname"]})
        assert run["exitCode"] == 0 and run["stdout"].strip()
        task = run["taskId"]
        query = ["--host", self.host, "--port", str(self.port), "--token", self.token]
        assert self.cli("task-status", task, *query)["status"] == "completed"
        assert "not_found" in self.cli("task-status", "missing", *query, code=4)
        assert self.admin("/admin/tasks?state=completed,failed,cancelled,interrupted")["tasks"][0]["taskId"] == task
        tail = self.admin(f"/admin/tasks/{task}/output?tail=1")
        assert tail["count"] == 1
        assert self.admin(f"/admin/tasks/{task}/output?sinceSeq={tail['lastSeq']}")["count"] == 0
        if long_test:
            print("Verifying 30 s foreground limit and 32 s command", flush=True)
            long_run = self.mcp(self.token, "shell_exec", {"argv": ["sleep", "32"]})
            assert long_run["convertedToTask"]
            task = long_run["taskId"]
            second = self.home / "other.toml"
            self.write_config(second, 0, 0)
            duplicate = subprocess.run([self.bin / "lanctld"], cwd=self.home, capture_output=True,
                                       env=dict(self.env, LANCTLD_CONFIG=str(second)), timeout=10)
            assert duplicate.returncode != 0 and "独占锁" in duplicate.stderr.decode()
            for _ in range(100):
                result = self.cli("task-status", task, *query)
                if result["finished"]:
                    break
                time.sleep(0.1)
            assert result["status"] == "completed" and result["exitCode"] == 0
        # A second controller has an independent ledger and its own confirmed grant.
        other_home = self.home / "controller-2"
        other_home.mkdir()
        other = LocalTest(self.bin, other_home)
        other_id = other.cli("init")
        other_pair = other.cli("pair-code", "--ttl", "300", *self.options)
        grant = {"code": other_pair["code"]}
        assert self.admin("/admin/pair/preview", grant)["granted_by"] == other_id["kid"]
        self.admin("/admin/pair/confirm", grant)
        second = other.cli("issue", "--host", self.host, *self.options)
        assert self.mcp(second["token"], "tasks_get", {"task_id": task})["errorCode"] == "not_found"
        assert self.mcp(second["token"], "tasks_list", {})["count"] == 0
        # Re-pairing a key with a smaller grant must immediately narrow old tokens.
        narrow = other.cli("pair-code", "--ttl", "300", "--scopes", "sysinfo")
        self.admin("/admin/pair/confirm", {"code": narrow["code"]})
        self.mcp(second["token"], "tasks_list", {}, 403)
        preview = self.cli("emergency-revoke-all", "--dry-run", "--yes", "--host", self.host, "--port",
                           str(self.admin_port), "--token", self.admin_token)
        assert preview["dryRun"] and preview["count"] == 2
        sibling = self.cli("issue", "--host", self.host, "--hours", "2", *self.options)
        receipt = self.cli("revoke", "--jti", self.cred["jti"], "--target-host", self.host,
                           "--target-port", str(self.admin_port), "--target-admin-token", self.admin_token)
        assert receipt["pushed"]
        self.mcp(self.token, "sysinfo", {}, 401)
        assert self.mcp(sibling["token"], "sysinfo", {})["key_id"] == sibling["kid"]
        assert self.mcp(second["token"], "sysinfo", {})["key_id"] == other_id["kid"]
        self.admin("/admin/audit/export?format=json")
        self.stop()
        with sqlite3.connect(self.home / "data" / "device.sqlite") as db:
            peers = db.execute("SELECT DISTINCT src_ip FROM audit_events WHERE op='admin.login'").fetchall()
            assert peers == [(self.host,)], f"unexpected login audit source: {peers}"
            errors = db.execute("SELECT src_ip,duration_ms FROM audit_events WHERE op='fs_read' AND outcome='error'").fetchall()
            assert len(errors) == 1 and errors[0][0] == self.host and errors[0][1] is not None
            assert db.execute("SELECT COUNT(*) FROM audit_events WHERE op='audit.export'").fetchone()[0] == 1
        print(f"OK on {self.host} (pair, issue, MCP, output, CLI, revoke, audit, shutdown)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binaries", type=Path)
    parser.add_argument("--long", action="store_true")
    parser.add_argument("--ipv6", action="store_true")
    args = parser.parse_args()
    if os.name != "posix" or not __debug__:
        parser.error("use non-optimized Python on Unix with the isolated file-key test")
    with TemporaryDirectory(prefix="lanhands-release-") as temp:
        test = LocalTest(args.binaries, Path(temp).resolve(), args.ipv6)
        try:
            test.start()
            test.check(args.long)
        finally:
            test.stop()
