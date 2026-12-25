# TweakAudit

[![CI](https://github.com/LathanTweaks/tweakaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/LathanTweaks/tweakaudit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**See what a Windows tweak or debloat script changes before you run it.**

"Gaming optimization" packs and debloat scripts often mix harmless tweaks with
changes that switch off Defender, the firewall, Spectre protections or Memory
Integrity, or that delete restore points. Many people run them as administrator
without reading them first.

TweakAudit reads `.reg`, `.ps1`, `.bat` and `.cmd` files as text, never runs
them, and explains each change in plain English with a risk level. For `.reg`
files it can also make an **undo file** from your current registry before you
apply anything.

```text
$ tweakaudit scan gaming-tweaks.bat
gaming-tweaks.bat  (12 changes found in 13 lines)
  CRITICAL  line 4     Turns off User Account Control (UAC)
                       HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System : EnableLUA =
                       0 (REG_DWORD)
                       Programs started by an administrator get full control of the PC without a
                       prompt. Needs a restart.
  CRITICAL  line 8     Turns off Windows Firewall
                       netsh advfirewall set allprofiles state off
                       Programs and services on this PC become reachable from the network you are
                       on.
                       Undo by hand: netsh advfirewall set allprofiles state on
  CRITICAL  line 9     Deletes restore points and shadow copies
                       vssadmin delete shadows /all /quiet
                       You lose the easiest way to roll the PC back. Ransomware does this too.
                       Cannot be undone.
  ...
Checked 1 file: 5 critical, 5 medium, 1 low, 1 info.
Highest risk: CRITICAL
```

## Install

TweakAudit needs Python 3.10 or newer and has no other dependencies.

```bash
pipx install git+https://github.com/LathanTweaks/tweakaudit
```

(or `pip install git+https://github.com/LathanTweaks/tweakaudit`). It is not on
PyPI yet.

## Desktop app (no terminal after setup)

On Windows, download or clone this repository, install Python 3.10+ with the
standard Tcl/Tk component, and double-click **Launch TweakAudit.pyw**. If you
installed TweakAudit already, launch the `tweakaudit-gui` application instead;
Windows provides a graphical entry point without a console. On Linux, the
Tk package may be separate (for example `python3-tk`).

Add files or folders, click **Scan**, review the risk summary and plain-English
findings, and save a text, JSON or SARIF report. Incomplete scans remain visible.
On Windows, **Make registry backup** writes a new registry undo file without
changing your registry. It never runs or applies a tweak. Keep the undo file
in a safe place. A scan or backup can be helpful, but is not proof the script is safe.

## Use it

Scan files or whole folders:

```bash
tweakaudit scan tweaks.reg
tweakaudit scan "Downloads\Ultimate FPS Pack"
tweakaudit scan --all optimize.ps1      # also show info-level changes
tweakaudit scan --json tweaks/ > report.json
```

Make an undo file **before** applying a `.reg` tweak (Windows only):

```bash
tweakaudit undo tweaks.reg              # writes tweaks.undo.reg next to it
```

`undo` only reads the registry. For every value the tweak sets, it records the
current value, or notes that the value does not exist yet. Keys the tweak
creates are removed again, and keys it deletes are copied in full. Importing
`tweaks.undo.reg` later puts all of it back the way it was when you made the
undo file. Scripts (`.ps1`, `.bat`) can do far more than registry edits, so for
them TweakAudit prints an "Undo by hand" note per change instead.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Scan finished |
| 1 | Something was at least as risky as `--fail-on` |
| 2 | One or more inputs could not be scanned, or the command was used wrongly |

Explicit files must have a supported extension: `.reg`, `.ps1`, `.psm1`,
`.bat`, or `.cmd`. Folder scans still look only for supported files.
If a scan has both readable and failed inputs, the report keeps the findings
from the readable files but marks the scan incomplete. JSON exposes
`summary.scan_complete`, `summary.files_checked`, and `summary.files_failed`;
SARIF records the failure under the run invocation. A complete scan with no
findings still does not mean that a script is safe.

## In GitHub Actions

If you maintain a tweak collection, TweakAudit can check every pull request and
show findings in the Security tab through code scanning:

```yaml
name: TweakAudit
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: LathanTweaks/tweakaudit@v0.1.0
        with:
          paths: scripts
          fail-on: critical
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: tweakaudit.sarif
```

You can also write SARIF from the command line with `--sarif results.sarif`.

## What it understands

| Source | What TweakAudit reads |
| --- | --- |
| `.reg` files | Full regedit format, version 5 (UTF-16) and REGEDIT4, every value type, key and value deletes |
| Registry from scripts | `reg add/delete/import`, `Set-ItemProperty`, `New-ItemProperty`, `Remove-ItemProperty`, `Remove-Item` on registry paths |
| Defender | `Set-MpPreference`, `Add-MpPreference` exclusions and switches |
| Services and tasks | `sc config/stop/delete`, `Set-Service`, `Stop-Service`, `net stop`, `schtasks`, `Disable-ScheduledTask` |
| Apps and features | `Remove-AppxPackage`, `Remove-AppxProvisionedPackage`, `winget uninstall`, `DISM`, optional features |
| Boot | `bcdedit /set`, `/deletevalue`, `/delete` |
| Network | `netsh advfirewall`, `netsh int tcp`, firewall cmdlets, hosts file edits |
| Risky patterns | Download-and-run (`irm ... \| iex`), encoded PowerShell, deleting restore points, clearing event logs, deleting or taking ownership of Windows files |

It follows line continuations, ignores comments, expands variables the script
sets to plain text, and looks inside `cmd /c "..."` and
`powershell -Command "..."`. The full list of rules and risk levels is in
[docs/rules.md](docs/rules.md).

## Limits

- TweakAudit only reports commands it recognizes. **A short report does not
  prove a script is safe**, and the summary always says so.
- It cannot see inside downloaded code, compiled programs, or values worked out
  while a script runs. These are reported as "worked out while the script runs"
  or "downloads code" so you know to check them by hand.
- Risk levels describe what a change does to Windows protections. They are not
  a judgement on whether a tweak improves performance. To measure that, use a
  frame-time tool before and after.

## What has been tested

| Area | Status |
| --- | --- |
| Scanner and .reg parser, Python 3.10 to 3.13, Linux and Windows | VERIFIED in CI |
| Writing undo files that parse back to the same values | VERIFIED |
| Undo round trip through the real registry with `reg import` | VERIFIED in CI on GitHub's Windows runner |
| GitHub Action and SARIF output | VERIFIED in CI |
| Real-world tweak packs | UNVERIFIED: please share examples in an issue |

## Contributing

Bug reports with a sample script are the most useful contribution. See
[CONTRIBUTING.md](CONTRIBUTING.md). Please report security problems privately as
described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
