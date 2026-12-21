# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `airlock doctor --json` emits a single UTF-8 JSON health report covering config, git, snapshots, and audit chain status, paths, counts, and an overall `healthy` boolean, exiting `0` when healthy and `1` when broken with no extra stdout noise or sensitive details.

### Changed

- README: added the PyPI badge and a live `pipx`/`uvx` install line now that the package is published on PyPI.


### Fixed

- Hardened the aggregate `ci-ok` job: it now always runs (`if: always()`) and fails unless every required job succeeded, so skipped or failed jobs can no longer satisfy branch protection or Dependabot auto-merge.

## [0.1.2] - 2026-12-19

### Added

- Rule `AL015` flags broad staging with `git add .` or `-A`, common secret filenames and configured protected paths.

## [0.1.1] - 2026-12-18

### Added

- `airlock wrap --dry-run [--json]` previews MCP firewall decisions (ALLOW/BLOCK, action and matched rule IDs per line) for newline-delimited JSON-RPC frames on stdin using the configured policy, without launching the server command, taking snapshots, writing audit events, or echoing frame contents. Exits `2` if any frame would be blocked.

### Changed

- Restored the PEP 517 build-system floor to setuptools>=68.0 so offline `--no-deps` installs keep working; Dependabot now ignores setuptools and wheel bumps.
- Dependabot auto-merge now matches the real fetch-metadata update-type values and only auto-merges patch and minor updates (never major).
- `airlock init` now resolves the installed `airlock` executable path (shlex-quoted, with `python -m airlock` fallback) when `--command-prefix` is not given, so hooks work inside virtualenvs and GUI terminals.
- Distribution name set to `agent-airlock-cli` because `agent-airlock` on PyPI is owned by an unrelated project; added a PyPI OIDC trusted publishing workflow and README rewrite.

## [0.1.0] - 2026-12-18

### Added

- Initial release: deterministic agent firewall (AL001-AL014), hidden Git shadow snapshots and time-machine (snap, snapshots, diff, undo, prune), stdio MCP proxy with secret redaction, and SHA-256 hash-chained audit ledger with verification.
- CLI commands: init, uninstall, hook, check, snap, snapshots, undo, diff, prune, wrap, log, verify-log, rules and doctor.
- Cross-platform CI matrix (Ubuntu and Windows on Python 3.10, 3.12 and 3.13) and zero-network import gate; macOS 3.12 also passed in the initial matrix run.
- 23 unit and integration tests.
