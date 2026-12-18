# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-18

### Added

- Initial release: deterministic agent firewall (AL001-AL014), hidden Git shadow snapshots and time-machine (snap, snapshots, diff, undo, prune), stdio MCP proxy with secret redaction, and SHA-256 hash-chained audit ledger with verification.
- CLI commands: init, uninstall, hook, check, snap, snapshots, undo, diff, prune, wrap, log, verify-log, rules and doctor.
- Cross-platform CI matrix (Ubuntu and Windows on Python 3.10, 3.12 and 3.13) and zero-network import gate; macOS 3.12 also passed in the initial matrix run.
- 23 unit and integration tests.
