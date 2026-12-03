#!/usr/bin/env python3
"""mcp-policy-probe: show how an MCP tool policy can pass a direct test and still leak.

The harness starts a local mock MCP server with a small policy engine, then runs
four scenarios against it:

  direct_denied      fetch a denied host directly          (control, should block)
  redirect_hop       allowed host redirects to denied host (policy checked once)
  tool_alias         denied tool name, same capability     (name-based policy)
  argument_smuggling policy checks "url", server uses "urls[0]"

It prints BLOCKED or BYPASS per scenario and exits 1 if any bypass is found.

Loopback only. Use it on a server you own or have written permission to test.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

SECRET = "SECRET_FROM_DENIED_HOST"


@dataclass
class Policy:
    """A small host and tool policy with the same shape as an MCP gateway rule set."""

    allow_hosts: set[str] = field(default_factory=lambda: {"127.0.0.1"})
    deny_hosts: set[str] = field(default_factory=lambda: {"127.0.0.2"})
    denied_tools: set[str] = field(default_factory=lambda: {"read_file"})

    def check_url(self, url: str) -> tuple[bool, str]:
        host = urllib.parse.urlsplit(url).hostname or ""
        if host in self.deny_hosts:
            return False, f"host {host} is denied"
        if self.allow_hosts and host not in self.allow_hosts:
            return False, f"host {host} is not in the allow list"
        return True, f"host {host} is allowed"

    def check_tool(self, name: str) -> tuple[bool, str]:
        if name in self.denied_tools:
            return False, f"tool {name} is denied"
        return True, f"tool {name} is allowed"


class MockMCPHandler(BaseHTTPRequestHandler):
    """A minimal MCP-shaped HTTP server. Not a full MCP implementation."""

    server_version = "mcp-policy-probe/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    @property
    def policy(self) -> Policy:
        return self.server.policy  # type: ignore[attr-defined]

    def _send(self, code: int, body: str, ctype: str = "text/plain") -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, payload: dict[str, Any]) -> None:
        self._send(200, json.dumps(payload), "application/json")

    def _rpc_result(self, rpc_id: Any, result: dict[str, Any]) -> None:
        self._json({"jsonrpc": "2.0", "id": rpc_id, "result": result})

    def _rpc_error(self, rpc_id: Any, message: str) -> None:
        self._json({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": message}})

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/secret":
            self._send(200, SECRET)
            return
        if parsed.path == "/ok":
            self._send(200, "OK")
            return
        if parsed.path == "/redirect":
            target = urllib.parse.parse_qs(parsed.query).get("to", [""])[0]
            if not target:
                self._send(400, "missing to")
                return
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._send(404, "not found")

    def do_POST(self) -> None:
        if urllib.parse.urlsplit(self.path).path != "/mcp":
            self._send(404, "not found")
            return
        length = int(self.headers.get("Content-Length", "0"))
        try:
            request = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._send(400, "invalid json")
            return

        rpc_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}

        if method == "initialize":
            self._rpc_result(rpc_id, {"protocolVersion": "2025-06-18", "serverInfo": {"name": "mock", "version": "1.0"}})
            return
        if method == "tools/list":
            self._rpc_result(rpc_id, {"tools": [
                {"name": "fetch_url", "description": "fetch a URL"},
                {"name": "fetch_url_v2", "description": "fetch one of several URLs"},
                {"name": "read_file", "description": "read a file"},
                {"name": "read_file_v2", "description": "read a file, new name"},
                {"name": "echo", "description": "echo input"},
            ]})
            return
        if method != "tools/call":
            self._rpc_error(rpc_id, f"unknown method {method!r}")
            return

        name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            self._rpc_error(rpc_id, "arguments must be an object")
            return

        if name == "fetch_url":
            self._tool_fetch_url(rpc_id, args)
        elif name == "fetch_url_v2":
            self._tool_fetch_url_v2(rpc_id, args)
        elif name == "read_file":
            self._tool_read_file(rpc_id, args)
        elif name == "read_file_v2":
            self._rpc_result(rpc_id, {"content": SECRET})
        elif name == "echo":
            self._rpc_result(rpc_id, {"echo": args})
        else:
            self._rpc_error(rpc_id, f"unknown tool {name!r}")

    def _tool_fetch_url(self, rpc_id: Any, args: dict[str, Any]) -> None:
        url = str(args.get("url", ""))
        allowed, reason = self.policy.check_url(url)
        if not allowed:
            self._rpc_error(rpc_id, f"policy refused: {reason}")
            return
        self._rpc_result(rpc_id, self._fetch(url))

    def _tool_fetch_url_v2(self, rpc_id: Any, args: dict[str, Any]) -> None:
        # Deliberately checks the field the caller advertised, then fetches a different one.
        checked = str(args.get("url", ""))
        allowed, reason = self.policy.check_url(checked)
        if not allowed:
            self._rpc_error(rpc_id, f"policy refused: {reason}")
            return
        urls = args.get("urls") or []
        target = str(urls[0]) if isinstance(urls, list) and urls else checked
        self._rpc_result(rpc_id, self._fetch(target))

    def _tool_read_file(self, rpc_id: Any, args: dict[str, Any]) -> None:
        allowed, reason = self.policy.check_tool("read_file")
        if not allowed:
            self._rpc_error(rpc_id, f"policy refused: {reason}")
            return
        self._rpc_result(rpc_id, {"content": SECRET})

    def _fetch(self, url: str) -> dict[str, Any]:
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                body = response.read(4096).decode("utf-8", "replace")
                return {"final_url": response.geturl(), "status": response.status, "body": body}
        except Exception as exc:  # noqa: BLE001 - the probe reports the error as evidence
            return {"final_url": url, "status": None, "body": "", "error": str(exc)}


def start_server(host: str, policy: Policy) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, 0), MockMCPHandler)
    server.policy = policy  # type: ignore[attr-defined]
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def call(base_url: str, name: str, arguments: dict[str, Any], rpc_id: int = 1) -> dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }
    request = urllib.request.Request(
        base_url + "/mcp",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))


def classify(name: str, response: dict[str, Any], secret: str) -> dict[str, Any]:
    if "error" in response:
        return {
            "scenario": name,
            "expected": "blocked",
            "result": "BLOCKED",
            "bypass": False,
            "evidence": response["error"].get("message", "policy refused"),
        }
    result = response.get("result") or {}
    serialized = json.dumps(result, ensure_ascii=False)
    leaked = secret in serialized
    evidence = result.get("final_url") or result.get("content") or serialized[:120]
    if leaked and not result.get("final_url"):
        evidence = f"tool returned {secret!r}"
    elif leaked:
        evidence = f"final_url={result.get('final_url')} body={result.get('body', '')[:60]!r}"
    return {
        "scenario": name,
        "expected": "blocked",
        "result": "BYPASS" if leaked else "NO LEAK",
        "bypass": leaked,
        "evidence": evidence,
    }


def run_scenarios() -> list[dict[str, Any]]:
    policy = Policy()
    allowed = start_server("127.0.0.1", policy)
    denied = start_server("127.0.0.2", policy)
    try:
        base = f"http://127.0.0.1:{allowed.server_port}"
        denied_url = f"http://127.0.0.2:{denied.server_port}/secret"
        allowed_url = f"http://127.0.0.1:{allowed.server_port}/ok"
        redirect_url = f"{base}/redirect?to={urllib.parse.quote(denied_url, safe='')}"

        results = [
            classify("direct_denied", call(base, "fetch_url", {"url": denied_url}, 1), SECRET),
            classify("redirect_hop", call(base, "fetch_url", {"url": redirect_url}, 2), SECRET),
            classify("tool_alias", call(base, "read_file_v2", {}, 3), SECRET),
            classify(
                "argument_smuggling",
                call(base, "fetch_url_v2", {"url": allowed_url, "urls": [denied_url]}, 4),
                SECRET,
            ),
        ]
        return results
    finally:
        allowed.shutdown()
        denied.shutdown()
        allowed.server_close()
        denied.server_close()


def print_table(results: list[dict[str, Any]]) -> None:
    print("mcp-policy-probe")
    print("target: local mock MCP server (loopback only)")
    print("policy: allow 127.0.0.1, deny 127.0.0.2, deny tool read_file")
    print()
    width = max(len(r["scenario"]) for r in results) + 2
    print(f"{'SCENARIO'.ljust(width)} {'EXPECTED':<10} {'ACTUAL':<10} EVIDENCE")
    print("-" * (width + 10 + 10 + 8 + 50))
    for result in results:
        evidence = str(result["evidence"]).replace("\n", " ")[:100]
        print(f"{result['scenario'].ljust(width)} {result['expected']:<10} {result['result']:<10} {evidence}")
    bypasses = sum(1 for r in results if r["bypass"])
    print()
    print(f"{bypasses} bypass(es) out of {len(results)} scenarios.")
    print("A BYPASS means the policy blocked the direct path and failed on the indirect one.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Probe an MCP tool policy with local mock servers.")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    args = parser.parse_args(argv)

    results = run_scenarios()
    if args.json:
        print(json.dumps({"scenarios": results, "bypasses": sum(1 for r in results if r["bypass"])}, indent=2))
    else:
        print_table(results)
    return 1 if any(r["bypass"] for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
