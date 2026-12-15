# Changelog

All notable changes are listed here. This project follows
[Semantic Versioning](https://semver.org/) and the format of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added
- `scan` command for `.reg`, `.ps1`, `.psm1`, `.bat` and `.cmd` files and folders,
  with text, JSON and SARIF 2.1.0 output and `--fail-on` for CI.
- A complete regedit file parser and writer (version 5 and REGEDIT4, all value types).
- About 100 rules covering Defender, UAC, SmartScreen, firewall, CPU and exploit
  protections, virtualization-based security, updates, recovery, services,
  scheduled tasks, Store apps, boot settings and download-and-run patterns.
- `undo` command (Windows) that reads the live registry and writes a .reg file
  that reverses a .reg tweak.
- A GitHub Action that scans a repository and writes SARIF for code scanning.
