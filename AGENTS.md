# AGENTS.md

## Architecture Summary
agent-airlock is a zero-dependency Python 3.10+ local agent firewall, stdio MCP proxy, and hidden-Git shadow time-machine (src/airlock/).

## Build & Verification Commands
- Install editable: python3 -m pip install --no-deps -e .
- Run full test suite: python3 -m unittest discover -s tests -v
- Verify CLI: airlock rules && airlock doctor
- Verify read-only MCP server: airlock mcp --root . (send a tools/list JSON-RPC line on stdin)

## Engineering Rules
- Keep dependencies = [] in pyproject.toml (Python 3.10+ stdlib only).
- Never call print() in src/airlock/mcp_proxy.py or src/airlock/mcp_server.py; stdout is strictly reserved for JSON-RPC 2.0 frames.
- Never mutate real Git HEAD or .git/index in snapshot.py; always isolate staging via GIT_INDEX_FILE and refs/airlock/snapshots/*.
- Every new rule (AL0xx) must add both a blocking test and a safe-command non-regression test in tests/test_policy.py.
