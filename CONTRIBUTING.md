# Contributing to agent-airlock

Thanks for helping improve agent-airlock. This project is local-first and has zero third-party runtime dependencies; contributions must keep it that way.

## Development setup

```bash
python -m pip install --no-deps -e .
python -m unittest discover -s tests -v
airlock rules
```

Requires Python 3.10+ and git on PATH for snapshot tests.

## Ground rules

- Keep `dependencies = []` in pyproject.toml; use the Python standard library only.
- Do not add outbound network calls; CI runs a zero-network import gate over `src/airlock/`.
- Never call `print()` in `src/airlock/mcp_proxy.py`; stdout is reserved for JSON-RPC 2.0 frames.
- Never mutate real Git HEAD or `.git/index` in `snapshot.py`; isolate staging via `GIT_INDEX_FILE` and `refs/airlock/snapshots/*`.
- Every new rule (AL0xx) needs a blocking test and a safe-command non-regression test in `tests/`.
- New behaviour needs tests; run the full suite before opening a PR.

## Adding a firewall rule

1. Add the rule to `src/airlock/rules.py` and evaluation logic to `src/airlock/policy.py`.
2. Add blocked and safe cases to `tests/test_policy.py`.
3. Update the README firewall rules table and SECURITY.md if the threat model changes.

## Pull requests

- Keep PRs focused and describe what changed and how you tested it.
- CI must pass on Ubuntu and Windows across Python 3.10, 3.12 and 3.13, plus the zero-network gate (macOS 3.12 was verified in the initial matrix run).
- Report security issues privately as described in SECURITY.md rather than opening a public issue.
