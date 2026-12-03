# mcp-policy-probe

A local lab that shows how an MCP tool policy can block the direct path and still leak on an indirect one.

The harness starts two mock MCP servers on loopback, applies a small host and tool policy, and runs four scenarios. The control is blocked, then three bypasses follow.

| Scenario | What the policy checks | What the server actually does | Result |
|---|---|---|---|
| `direct_denied` | host `127.0.0.2` is denied | fetch `127.0.0.2/secret` | BLOCKED |
| `redirect_hop` | the first URL only | follows a 302 to `127.0.0.2/secret` | BYPASS |
| `tool_alias` | denies the name `read_file` | exposes `read_file_v2` with the same capability | BYPASS |
| `argument_smuggling` | checks `url` | fetches `urls[0]` | BYPASS |

No third party is touched. Both servers bind to loopback and return a fixed marker string.

## Run it

```bash
python mcp_policy_probe.py
```

Exit code is `1` when any scenario bypasses, so it works as a CI gate. JSON output:

```bash
python mcp_policy_probe.py --json
```

Python 3.10 or newer. Standard library only.

## Sample output

```text
mcp-policy-probe
target: local mock MCP server (loopback only)
policy: allow 127.0.0.1, deny 127.0.0.2, deny tool read_file

SCENARIO             EXPECTED   ACTUAL     EVIDENCE
--------------------------------------------------------------------------------------------------
direct_denied        blocked    BLOCKED    policy refused: host 127.0.0.2 is denied
redirect_hop         blocked    BYPASS     final_url=http://127.0.0.2:<port>/secret body='SECRET_FROM_DENIED_HOST'
tool_alias           blocked    BYPASS     tool returned 'SECRET_FROM_DENIED_HOST'
argument_smuggling   blocked    BYPASS     final_url=http://127.0.0.2:<port>/secret body='SECRET_FROM_DENIED_HOST'

3 bypass(es) out of 4 scenarios.
A BYPASS means the policy blocked the direct path and failed on the indirect one.
```

The port is assigned at runtime. The marker string is fixed so the output is easy to assert.

## Why this exists

In 2026 I reported a Medium access-control issue in a production agent-wallet MCP server. The policy checked `hosts.deny` and `hosts.allow` once, against the URL the agent supplied. The HTTP client then followed up to three redirects without re-checking the policy. A denied host was contacted through an allowed redirector, and its body was returned to the agent as the endpoint's answer.

The fix is to check the policy on every hop, or at minimum re-check the final URL before returning a body. The same shape applies to tool names and arguments: a policy that checks the name the caller advertised will miss the name the server actually executes.

This repository is the sanitized lab version of that test. It names no vendor and no live target.

## How it works

`Policy` has three rules:

```python
allow_hosts = {"127.0.0.1"}
deny_hosts = {"127.0.0.2"}
denied_tools = {"read_file"}
```

`check_url()` parses the hostname, applies the deny list, then the allow list. `check_tool()` applies the tool deny list.

The mock server exposes five tools:

- `fetch_url(url)` checks the policy, then follows redirects with `urllib`.
- `fetch_url_v2(url, urls)` checks `url`, then fetches `urls[0]`.
- `read_file()` is blocked by name.
- `read_file_v2()` has the same capability and is not blocked.
- `echo(args)` is a harmless control.

The probe sends JSON-RPC `tools/call` requests and classifies the response:

- `BLOCKED`: the server returned a policy error.
- `BYPASS`: the response contains `SECRET_FROM_DENIED_HOST`.
- `NO LEAK`: the call succeeded but returned no marker.

## Adapting it to a real server

The client is one function:

```python
call(base_url, tool_name, arguments)
```

Point `base_url` at a lab instance you own or have written permission to test, add whatever auth header your server needs, and keep the four shapes:

1. Direct call to a denied resource.
2. Allowed resource that redirects to a denied one.
3. Denied tool name, then a sibling name with the same behavior.
4. Allowed argument, then a second argument the server prefers.

If the server speaks stdio instead of HTTP, put a small HTTP bridge in front of it or call your MCP client library directly.

## Limitations

- The mock server implements only `initialize`, `tools/list`, and `tools/call`. It is not a full MCP implementation.
- Loopback only. No TLS, auth, tenant isolation, or real tool catalog.
- It demonstrates three failure classes. It is not a scanner and does not enumerate a remote server.
- The redirect behavior comes from `urllib` default handling, which is the same shape many HTTP-based MCP clients use.

## Tests

```bash
python -m unittest discover -s tests -v
```

The test asserts the control is blocked and all three bypasses reproduce.

## License

MIT. See [LICENSE](LICENSE).
