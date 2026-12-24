# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `airlock doctor --json` emits a single UTF-8 JSON health report covering config, git, snapshots, and audit chain status, paths, counts, and an overall `healthy` boolean, exiting `0` when healthy and `1` when broken with no extra stdout noise or sensitive details.
- Gemini CLI (`.gemini/settings.json`) and Cursor (`.cursor/hooks.json`) hook support in `airlock init --agent gemini|cursor`, `airlock uninstall`, and `AL006` tamper protection.
- Root `SKILL.md` Agent Skill manifest for `npx skills add joe-shenouda/agent-airlock`.
- Configurable `firewall.safe_external_paths` in `.airlock.toml` (defaults to `/dev/null`, `/dev/stdout`, `/dev/stderr`, `/tmp`, `/tmp/*`).

### Fixed

- `allowed_command_prefixes` is now evaluated per shell segment and never bypasses chained commands (`&&`, `;`, `|`) or command substitutions (`$(...)`, backticks).
- Shell policy evaluation now recursively unwraps `sh`/`bash`/`zsh`/`pwsh` `-c` wrappers, `$(...)` / backtick command substitutions, and inline interpreter scripts (`python -c`, `node -e`, `perl -e`).
- Shell commands referencing external paths outside `workspace_root` (e.g., `cat /etc/passwd`, `cp ../other-repo/file .`) are now checked against `AL008` when workspace boundary enforcement is enabled.

## [0.1.3] - 2026-12-21

### Added

- Read-only stdio MCP server mode `airlock mcp [--root .]` exposing six annotated policy-inspection tools: `airlock_check_command`, `airlock_check_path`, `airlock_inspect_mcp_call`, `airlock_list_rules`, `airlock_list_snapshots`, and `airlock_verify_audit`. Every tool declares `title`, `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false`. The server never executes commands, creates snapshots, or writes audit events.
- Black-box tests for tool discovery, annotations, policy decisions, snapshot listing, audit verification, protocol errors, and the CLI stdio entrypoint.
- `PRIVACY.md` documenting the local-only data model, local files written, MCP modes, and deletion steps.
- Trust and privacy posture documentation in README and SECURITY, covering the no-listener deployment model, subprocess use sites, and unkeyed audit chain limits.

### Changed

- README: added the PyPI badge and a live `pipx`/`uvx` install line now that the package is published on PyPI.
- README: documented the read-only MCP server mode, added the M8ven Verified Publisher badge, and linked the privacy policy.
- Project Homepage now points to the project page at https://www.shenouda.nl/agent-airlock/ instead of https://www.shenouda.nl/coding/.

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
