# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please report security problems privately through GitHub:
**Security → Report a vulnerability** on this repository
(private vulnerability reporting). Do not open a public issue.

You should get a first reply within 7 days. Once a fix is released, the report
is credited in the changelog unless you ask otherwise.

## What counts as a security bug

TweakAudit reads untrusted files and people rely on it before running scripts
as administrator, so these are treated as security bugs:

- a script that hides a critical change from TweakAudit through a trick the
  rules should catch (for example a quoting or encoding trick),
- crashes or hangs caused by a crafted file (files over 20 MB are refused),
- anything that makes `scan` execute, import or download part of a file,
- `undo` writing to the registry, or writing anything other than the undo file.

## Design

- `scan` never runs, imports or fetches anything. It reads files as text.
- `undo` opens the registry read-only and writes one new file. It will not
  overwrite an existing file unless you pass `--force`.
- No network access and no runtime dependencies.
