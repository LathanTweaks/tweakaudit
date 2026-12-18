"""Find the system changes in .reg, PowerShell and batch files without running them.

TweakAudit never executes anything it scans. Scripts are read as text, split
into commands, and each command it recognizes is described. Commands it does
not recognize are left out of the report, and the summary says how many lines
were read, so nobody mistakes "no findings" for "checked everything".
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import regfile
from .regfile import RegFileError, ValueData
from .rules import (
    SECURITY_SERVICES,
    UNDO_FILE,
    Finding,
    as_int,
    key_finding,
    service_start_finding,
    value_finding,
)

REG_SUFFIXES = {".reg"}
PS_SUFFIXES = {".ps1", ".psm1"}
CMD_SUFFIXES = {".bat", ".cmd"}
SCANNED_SUFFIXES = REG_SUFFIXES | PS_SUFFIXES | CMD_SUFFIXES

MAX_FILE_BYTES = 20 * 1024 * 1024

MANUAL = "Undo by hand: {how}"
NO_UNDO = "Cannot be undone."
UNRESOLVED = "?"

# Values for common environment variables, used only to recognize protected paths.
ENVIRONMENT = {
    "windir": r"C:\Windows",
    "systemroot": r"C:\Windows",
    "systemdrive": "C:",
    "programfiles": r"C:\Program Files",
    "programfiles(x86)": r"C:\Program Files (x86)",
    "programdata": r"C:\ProgramData",
}


@dataclass
class FileReport:
    """Everything found in one file."""

    path: str
    kind: str
    lines: int = 0
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None


# ---------------------------------------------------------------------------
# Text handling


def read_text(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        raise ValueError(f"{path.name} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
    return regfile.decode_bytes(path.read_bytes())


def _strip_ps_comments(text: str) -> str:
    """Remove <# block #> comments, keeping line breaks so line numbers stay right."""
    return re.sub(r"<#.*?#>", lambda match: "\n" * match.group(0).count("\n"), text, flags=re.DOTALL)


def _cut_comment(line: str, marker: str, quotes: str) -> str:
    quote: str | None = None
    for index, char in enumerate(line):
        if quote:
            if char == quote:
                quote = None
        elif char in quotes:
            quote = char
        elif char == marker and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


def logical_lines(text: str, shell: str) -> Iterator[tuple[int, str]]:
    """Yield (first line number, joined line) with comments removed."""
    if shell == "ps":
        text = _strip_ps_comments(text)
    pending = ""
    start = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not pending:
            start = number
        if shell == "ps":
            line = _cut_comment(line, "#", "'\"").rstrip()
            if line.endswith("`") or line.endswith("|"):
                pending += (line[:-1] if line.endswith("`") else line) + " "
                continue
        else:
            lowered = line.lower().lstrip("@")
            if lowered.startswith(("rem ", "::")) or lowered == "rem":
                line = ""
            if line.endswith("^"):
                pending += line[:-1]
                continue
        joined = (pending + line).strip()
        pending = ""
        if joined:
            yield start, joined
    if pending.strip():
        yield start, pending.strip()


def split_outside_quotes(text: str, separators: tuple[str, ...], quotes: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    quote: str | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            current.append(char)
            if char == quote:
                quote = None
            index += 1
            continue
        if char in quotes:
            quote = char
            current.append(char)
            index += 1
            continue
        for separator in separators:
            if text.startswith(separator, index):
                parts.append("".join(current))
                current = []
                index += len(separator)
                break
        else:
            current.append(char)
            index += 1
    parts.append("".join(current))
    return [part.strip() for part in parts if part.strip()]


def split_args(text: str, shell: str) -> list[str]:
    """Split a command into arguments, removing quotes. Brackets separate arguments."""
    quotes = "'\"" if shell == "ps" else '"'
    tokens: list[str] = []
    current: list[str] = []
    quote: str | None = None
    has_token = False
    escaped = False
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if quote:
            if char == "`" and shell == "ps" and quote == '"':
                escaped = True
            elif char == quote:
                quote = None
            else:
                current.append(char)
            continue
        if char in quotes:
            quote = char
            has_token = True
            continue
        if char.isspace() or (shell == "ps" and char in "{}()"):
            if current or has_token:
                tokens.append("".join(current))
            current, has_token = [], False
            continue
        current.append(char)
    if current or has_token:
        tokens.append("".join(current))
    return tokens


def command_name(token: str) -> str:
    name = token.replace("/", "\\").rsplit("\\", 1)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def _named(args: list[str], *names: str) -> str | None:
    """Value after -Name or -Name:value (PowerShell style), case-insensitive."""
    wanted = {name.lower() for name in names}
    for index, arg in enumerate(args):
        lowered = arg.lower()
        if lowered in wanted and index + 1 < len(args):
            return args[index + 1]
        head, sep, tail = arg.partition(":")
        if sep and head.lower() in wanted:
            return tail
    return None


def _switch(args: list[str], *names: str) -> bool:
    wanted = {name.lower() for name in names}
    return any(arg.lower().split(":")[0] in wanted for arg in args)


def _positional(args: list[str]) -> list[str]:
    """PowerShell arguments that are not -Parameters or their values."""
    out: list[str] = []
    skip = False
    for arg in args:
        if skip:
            skip = False
            continue
        if arg.startswith("-") and len(arg) > 1 and not arg[1:2].isdigit():
            skip = ":" not in arg and arg.lower() not in SWITCHES
            continue
        out.append(arg)
    return out


SWITCHES = {"-force", "-recurse", "-allusers", "-online", "-norestart", "-confirm:$false", "-whatif"}


# ---------------------------------------------------------------------------
# Context: variables a script sets


class Context:
    def __init__(self, shell: str) -> None:
        self.shell = shell
        self.vars: dict[str, str] = dict(ENVIRONMENT)

    def learn(self, statement: str) -> None:
        if self.shell == "ps":
            match = re.fullmatch(r"\$(\w+)\s*=\s*(['\"])(.*)\2", statement.strip())
            if match:
                self.vars[match.group(1).lower()] = self.expand(match.group(3))
        else:
            match = re.fullmatch(r'set\s+"?(\w+)=([^"]*)"?', statement.strip(), re.IGNORECASE)
            if match:
                self.vars[match.group(1).lower()] = self.expand(match.group(2))

    def expand(self, text: str) -> str:
        def ps_var(match: re.Match[str]) -> str:
            name = (match.group(1) or match.group(2) or "").lower()
            return self.vars.get(name, match.group(0))

        def env_var(match: re.Match[str]) -> str:
            return self.vars.get(match.group(1).lower(), match.group(0))

        text = re.sub(r"\$env:([\w()]+)", env_var, text, flags=re.IGNORECASE)
        if self.shell == "ps":
            text = re.sub(r"\$\{(\w+)\}|\$(\w+)", ps_var, text)
        return re.sub(r"%([\w()]+)%", env_var, text)


def _unresolved(text: str) -> bool:
    return bool(re.search(r"\$[\w{]|%\w+%|!\w+!", text))


# ---------------------------------------------------------------------------
# Registry changes made from scripts


PS_TYPES = {
    "dword": regfile.REG_DWORD,
    "qword": regfile.REG_QWORD,
    "string": regfile.REG_SZ,
    "expandstring": regfile.REG_EXPAND_SZ,
    "multistring": regfile.REG_MULTI_SZ,
    "binary": regfile.REG_BINARY,
}
REG_EXE_TYPES = {
    "reg_dword": regfile.REG_DWORD,
    "reg_qword": regfile.REG_QWORD,
    "reg_sz": regfile.REG_SZ,
    "reg_expand_sz": regfile.REG_EXPAND_SZ,
    "reg_multi_sz": regfile.REG_MULTI_SZ,
    "reg_binary": regfile.REG_BINARY,
    "reg_none": regfile.REG_NONE,
}


def _script_value(raw: str | None, value_type: int | None) -> tuple[int | None, ValueData | None]:
    if raw is None:
        return value_type, None
    text = raw.strip()
    lowered = text.lower()
    if lowered in ("$true", "$false"):
        return value_type or regfile.REG_DWORD, int(lowered == "$true")
    number = as_int(text)
    if value_type in (regfile.REG_DWORD, regfile.REG_QWORD) or (value_type is None and number is not None):
        return value_type or regfile.REG_DWORD, number if number is not None else text
    return value_type or regfile.REG_SZ, text


def registry_value(
    key: str, name: str, action: str, value_type: int | None, data: ValueData | None, source: str
) -> Finding:
    if _unresolved(key):
        return Finding(
            "unresolved-registry",
            "info",
            "Changes the registry at a path worked out while the script runs",
            "TweakAudit cannot tell which key this is. Check the script by hand.",
            source,
        )
    try:
        full = regfile.normalize_key(key)
    except RegFileError:
        return Finding(
            "unresolved-registry", "info", "Changes the registry at a path it can't read", "", source
        )
    shown = regfile.describe_data(value_type, data) if action == "set" else ""
    query = f'reg query "{regfile.short_key(full)}" ' + (f'/v "{name}"' if name else "/ve")
    return replace(
        value_finding(full, name, action, data, shown),
        undo=MANUAL.format(how=f"run `{query}` first and note the current value"),
    )


def registry_key(key: str, action: str, source: str) -> Finding | None:
    if action != "delete":
        return None
    if _unresolved(key):
        return Finding(
            "unresolved-registry",
            "info",
            "Deletes a registry key worked out while the script runs",
            "TweakAudit cannot tell which key this is. Check the script by hand.",
            source,
        )
    try:
        full = regfile.normalize_key(key)
    except RegFileError:
        return None
    return replace(key_finding(full, action), undo="")


def _is_registry_path(path: str) -> bool:
    return bool(re.match(r"(registry::)?(hk(lm|cu|cr|u|cc)|hkey_\w+)[:\\]", path.strip().lower()))


# ---------------------------------------------------------------------------
# Individual commands


def _reg_exe(args: list[str], source: str) -> list[Finding]:
    if len(args) < 2:
        return []
    verb, key, rest = args[0].lower(), args[1], args[2:]
    lowered = [arg.lower() for arg in rest]

    def option(flag: str) -> str | None:
        return (
            rest[lowered.index(flag) + 1] if flag in lowered and lowered.index(flag) + 1 < len(rest) else None
        )

    if verb == "add":
        if "/v" not in lowered and "/ve" not in lowered:
            return []
        name = "" if "/ve" in lowered else option("/v") or ""
        value_type = REG_EXE_TYPES.get((option("/t") or "reg_sz").lower(), regfile.REG_SZ)
        raw = option("/d")
        data: ValueData | None
        if raw is None:
            data = 0 if value_type in (regfile.REG_DWORD, regfile.REG_QWORD) else ""
        elif value_type in (regfile.REG_DWORD, regfile.REG_QWORD):
            number = as_int(raw)
            data = number if number is not None else raw
        elif value_type == regfile.REG_MULTI_SZ:
            data = raw.split("\\0")
        else:
            data = raw
        return [registry_value(key, name, "set", value_type, data, source)]
    if verb == "delete":
        if "/va" in lowered:
            return [
                Finding(
                    "values-removed",
                    "medium",
                    "Removes every value in a registry key",
                    "Programs that read these values fall back to their defaults.",
                    source,
                )
            ]
        if "/v" in lowered or "/ve" in lowered:
            name = "" if "/ve" in lowered else option("/v") or ""
            return [registry_value(key, name, "delete", None, None, source)]
        finding = registry_key(key, "delete", source)
        return [finding] if finding else []
    if verb == "import":
        return [
            Finding(
                "reg-import",
                "info",
                f"Imports the registry file {key}",
                "Scan that file with TweakAudit too.",
                source,
            )
        ]
    if verb in ("restore", "load", "copy"):
        return [
            Finding(
                "reg-bulk",
                "medium",
                f"Runs reg {verb}, which changes many registry values at once",
                "TweakAudit cannot see which values. Back up the key first.",
                source,
            )
        ]
    return []


def _ps_registry(name: str, args: list[str], source: str) -> list[Finding]:
    path = _named(args, "-path", "-literalpath")
    positional = _positional(args)
    if path is None and positional:
        path, positional = positional[0], positional[1:]
    if path is None:
        return []
    if _unresolved(path):
        return [
            Finding(
                "unresolved-path",
                "info",
                "Changes something at a path worked out while the script runs",
                "TweakAudit cannot tell what this path is. Check the script by hand.",
                source,
            )
        ]
    if not _is_registry_path(path):
        if name in ("remove-item", "ri", "rm", "del", "erase", "rd", "rmdir"):
            return _file_delete([path], source)
        return []
    if name in ("set-itemproperty", "sp", "new-itemproperty"):
        value_name = _named(args, "-name")
        if value_name is None and positional:
            value_name, positional = positional[0], positional[1:]
        raw = _named(args, "-value")
        if raw is None and positional:
            raw = positional[0]
        type_name = (_named(args, "-type", "-propertytype") or "").lower()
        value_type, data = _script_value(raw, PS_TYPES.get(type_name))
        return [registry_value(path, value_name or "", "set", value_type, data, source)]
    if name in ("remove-itemproperty", "rp"):
        value_name = _named(args, "-name")
        if value_name is None and positional:
            value_name = positional[0]
        return [registry_value(path, value_name or "", "delete", None, None, source)]
    if name in ("remove-item", "ri", "rm", "del", "erase", "rd", "rmdir"):
        finding = registry_key(path, "delete", source)
        return [finding] if finding else []
    return []


PROTECTED_PATHS = (
    r"c:\windows",
    r"c:\program files\windows defender",
    r"c:\programdata\microsoft\windows defender",
    r"c:\program files\windowsapps",
)


def _protected(path: str) -> bool:
    lowered = path.strip().strip("\"'").lower().replace("/", "\\")
    return any(lowered == base or lowered.startswith(base + "\\") for base in PROTECTED_PATHS)


def _file_delete(paths: list[str], source: str) -> list[Finding]:
    if any(_protected(path) for path in paths):
        return [
            Finding(
                "system-files-deleted",
                "critical",
                "Deletes files that belong to Windows",
                "Windows or Microsoft Defender can stop working. Repairing may need a reinstall.",
                source,
                undo=NO_UNDO,
            )
        ]
    return []


def _defender(name: str, args: list[str], source: str) -> list[Finding]:
    findings: list[Finding] = []
    for index, arg in enumerate(args):
        if not arg.startswith("-"):
            continue
        param, _, inline = arg[1:].partition(":")
        value = inline or (args[index + 1] if index + 1 < len(args) else "")
        lowered = param.lower()
        on = value.lower() in ("$true", "1", "true", "enabled")
        off = value.lower() in ("$false", "0", "false", "disabled", "neversend", "2")
        if lowered.startswith("exclusion"):
            findings.append(
                Finding(
                    "defender-exclusion",
                    "high",
                    f"Adds a Defender exclusion ({param}: {value})",
                    "Defender will not scan this. Malware often adds exclusions so it can hide.",
                    source,
                    undo=MANUAL.format(how=f"Remove-MpPreference -{param} {value}"),
                )
            )
        elif lowered == "disablerealtimemonitoring" and on:
            findings.append(
                Finding(
                    "defender-realtime-off",
                    "critical",
                    "Turns off Defender real-time protection",
                    "Files stop being scanned when they are downloaded or opened.",
                    source,
                    undo=MANUAL.format(how="Set-MpPreference -DisableRealtimeMonitoring $false"),
                )
            )
        elif lowered.startswith("disable") and on:
            findings.append(
                Finding(
                    "defender-protection-part-off",
                    "high",
                    f"Turns off part of Defender's protection ({param})",
                    "Defender keeps running but stops checking this kind of activity.",
                    source,
                    undo=MANUAL.format(how=f"Set-MpPreference -{param} $false"),
                )
            )
        elif lowered == "mapsreporting" and off:
            findings.append(
                Finding(
                    "defender-cloud-off",
                    "medium",
                    "Turns off Defender cloud protection",
                    "Defender reacts more slowly to new malware.",
                    source,
                    undo=MANUAL.format(how="Set-MpPreference -MAPSReporting Advanced"),
                )
            )
        elif lowered in ("puaprotection", "enablecontrolledfolderaccess", "enablenetworkprotection") and off:
            findings.append(
                Finding(
                    "defender-feature-off",
                    "medium",
                    f"Turns off a Defender protection feature ({param})",
                    "Defender stops blocking this kind of threat.",
                    source,
                    undo=MANUAL.format(how=f"Set-MpPreference -{param} Enabled"),
                )
            )
    if name == "add-mppreference" and not findings:
        findings.append(Finding("defender-setting", "low", "Changes Defender settings", "", source))
    return findings


SC_START = {"disabled": 4, "demand": 3, "auto": 2, "delayed-auto": 2, "boot": 0, "system": 1}
PS_START = {"disabled": 4, "manual": 3, "automatic": 2, "automaticdelayedstart": 2, "boot": 0, "system": 1}


def _service_undo(service: str) -> str:
    return MANUAL.format(how=f"run `sc qc {service}` first and note the start type")


def _service_finding(service: str, start: int | None, source: str) -> Finding:
    return replace(service_start_finding(service, start, source), undo=_service_undo(service))


def _service_stop(service: str, source: str) -> Finding:
    label = SECURITY_SERVICES.get(service.upper())
    return Finding(
        "service-stopped",
        "medium" if label else "low",
        f"Stops the {service} service" + (f" ({label})" if label else ""),
        "Lasts until the service is started again or the PC restarts.",
        source,
        undo=MANUAL.format(how=f"sc start {service}"),
    )


def _service_delete(service: str, source: str) -> Finding:
    label = SECURITY_SERVICES.get(service.upper())
    return Finding(
        "service-removed",
        "critical" if label else "high",
        f"Deletes the {service} service" + (f" ({label})" if label else ""),
        "The service stops existing for Windows. Repairing Windows may be the only way back.",
        source,
        undo=NO_UNDO,
    )


def _sc(args: list[str], source: str) -> list[Finding]:
    if len(args) < 2:
        return []
    verb, service = args[0].lower(), args[1]
    if verb == "config":
        rest = [arg.lower() for arg in args[2:]]
        for index, arg in enumerate(rest):
            if arg.startswith("start="):
                value = arg[6:] or (rest[index + 1] if index + 1 < len(rest) else "")
                return [_service_finding(service, SC_START.get(value), source)]
        return []
    if verb == "stop":
        return [_service_stop(service, source)]
    if verb == "delete":
        return [_service_delete(service, source)]
    return []


def _ps_service(name: str, args: list[str], previous: list[str], source: str) -> list[Finding]:
    services = [_named(args, "-name")] if _named(args, "-name") else _positional(args)[:1]
    if not services and previous and command_name(previous[0]) == "get-service":
        services = _positional(previous[1:])
    services = [service for service in services if service]
    findings: list[Finding] = []
    for service in services:
        if name == "set-service":
            startup = _named(args, "-startuptype", "-starttype")
            if startup:
                findings.append(_service_finding(service, PS_START.get(startup.lower()), source))
            if (_named(args, "-status") or "").lower() == "stopped":
                findings.append(_service_stop(service, source))
        elif name == "stop-service":
            findings.append(_service_stop(service, source))
        elif name == "remove-service":
            findings.append(_service_delete(service, source))
    return findings


def _security_task(task: str) -> bool:
    lowered = task.lower()
    return any(word in lowered for word in ("windows defender", "windowsupdate", "updateorchestrator"))


def _task_finding(task: str, delete: bool, source: str) -> Finding:
    risky = _security_task(task)
    if delete:
        return Finding(
            "task-removed",
            "medium",
            f"Deletes the scheduled task {task}",
            "Windows features that rely on this task stop running it."
            if not risky
            else "This task is part of Windows security or updates.",
            source,
            undo=NO_UNDO,
        )
    return Finding(
        "task-off",
        "medium" if risky else "low",
        f"Turns off the scheduled task {task}",
        "This task is part of Windows security or updates."
        if risky
        else "The task stops running on its schedule.",
        source,
        undo=MANUAL.format(how=f'schtasks /change /tn "{task}" /enable'),
    )


def _schtasks(args: list[str], source: str) -> list[Finding]:
    lowered = [arg.lower() for arg in args]
    if "/tn" not in lowered or lowered.index("/tn") + 1 >= len(args):
        return []
    task = args[lowered.index("/tn") + 1]
    if "/delete" in lowered:
        return [_task_finding(task, True, source)]
    if "/change" in lowered and "/disable" in lowered:
        return [_task_finding(task, False, source)]
    return []


def _ps_task(name: str, args: list[str], source: str) -> list[Finding]:
    task = _named(args, "-taskname") or next(iter(_positional(args)), None)
    path = _named(args, "-taskpath") or ""
    if not task:
        return []
    full = (path.rstrip("\\") + "\\" + task) if path else task
    return [_task_finding(full, name == "unregister-scheduledtask", source)]


def _appx(name: str, statement_args: list[str], source: str) -> list[Finding]:
    patterns = [
        arg
        for arg in statement_args
        if not arg.startswith("-")
        and not arg.startswith("$")
        and "appx" not in arg.lower()
        and command_name(arg) not in ("where-object", "foreach-object", "where", "foreach", "%", "?")
    ]
    pattern = _named(statement_args, "-name", "-packagename") or (patterns[0] if patterns else "")
    lowered = pattern.lower()
    provisioned = name == "remove-appxprovisionedpackage"
    if lowered.strip("*") == "" and pattern:
        return [
            Finding(
                "apps-all-removed",
                "critical",
                "Removes every Store app it can, including system apps",
                "This can remove the Store, Windows Security and Settings pages.",
                source,
                undo=NO_UNDO,
            )
        ]
    if "sechealthui" in lowered:
        return [
            Finding(
                "security-app-removed",
                "critical",
                "Removes the Windows Security app",
                "You lose the screen that shows and controls Defender and the firewall.",
                source,
                undo=NO_UNDO,
            )
        ]
    if "windowsstore" in lowered:
        return [
            Finding(
                "store-removed",
                "high",
                "Removes the Microsoft Store",
                "Store apps can no longer be installed or updated, and getting the Store back is hard.",
                source,
                undo=NO_UNDO,
            )
        ]
    shown = pattern or "apps"
    if provisioned:
        return [
            Finding(
                "apps-deprovisioned",
                "high",
                f"Removes {shown} from the Windows image",
                "New user accounts will not get these apps. Getting them back is hard.",
                source,
                undo=NO_UNDO,
            )
        ]
    return [
        Finding(
            "apps-removed",
            "medium",
            f"Uninstalls the Store app {shown}",
            "You can usually reinstall it from the Microsoft Store.",
            source,
            undo=MANUAL.format(how="reinstall it from the Microsoft Store"),
        )
    ]


BCD_OPTIONS: dict[tuple[str, str | None], tuple[str, str, str, str]] = {
    ("nx", "alwaysoff"): (
        "dep-off",
        "critical",
        "Turns off Data Execution Prevention (DEP) for every program",
        "DEP blocks a common way of exploiting bugs in programs.",
    ),
    ("testsigning", "on"): (
        "test-signing-on",
        "critical",
        "Lets unsigned test drivers load",
        "Drivers run with full control of the PC, and this switches off the check on who made them.",
    ),
    ("nointegritychecks", "on"): (
        "integrity-checks-off",
        "critical",
        "Turns off driver signature checks",
        "Drivers run with full control of the PC, and this switches off the check on who made them.",
    ),
    ("hypervisorlaunchtype", "off"): (
        "hypervisor-off",
        "high",
        "Stops the Windows hypervisor from starting",
        "This turns off virtualization-based security and Memory Integrity, and breaks Hyper-V, "
        "WSL 2 and Windows Sandbox.",
    ),
    ("vsmlaunchtype", "off"): (
        "vbs-off",
        "high",
        "Turns off virtualization-based security at boot",
        "This turns off Credential Guard and Memory Integrity.",
    ),
    ("debug", "on"): (
        "kernel-debug-on",
        "high",
        "Turns on kernel debugging",
        "A debugger connected to this PC could take full control of it.",
    ),
    ("recoveryenabled", "no"): (
        "boot-recovery-off",
        "medium",
        "Turns off automatic repair at startup",
        "If Windows fails to start, it will not offer recovery options on its own.",
    ),
    ("bootstatuspolicy", "ignoreallfailures"): (
        "boot-recovery-off",
        "medium",
        "Tells Windows to ignore startup failures",
        "If Windows fails to start, it will not offer recovery options on its own.",
    ),
}
BCD_TIMER_OPTIONS = {"disabledynamictick", "useplatformclock", "useplatformtick", "tscsyncpolicy"}


def _bcdedit(args: list[str], source: str) -> list[Finding]:
    lowered = [arg.lower() for arg in args]
    if not lowered:
        return []
    undo = MANUAL.format(how="run `bcdedit /enum` first and note the current value")
    if lowered[0] == "/set":
        rest = lowered[1:]
        if rest and rest[0].startswith("{"):
            rest = rest[1:]
        if not rest:
            return []
        option = rest[0]
        value = rest[1] if len(rest) > 1 else None
        known = BCD_OPTIONS.get((option, value))
        if known:
            rule, risk, title, why = known
            return [Finding(rule, risk, title, why, source, undo=undo)]
        if option in BCD_TIMER_OPTIONS:
            return [
                Finding(
                    "boot-timer",
                    "medium",
                    f"Changes the boot timer setting {option}",
                    "Often sold as a latency tweak. Effects vary by PC and some values cause timing "
                    "problems. Measure before and after.",
                    source,
                    undo=MANUAL.format(how=f"bcdedit /deletevalue {option}"),
                )
            ]
        if (option, value) in (("nx", "optin"), ("nx", "optout"), ("nx", "alwayson")):
            return []
        return [
            Finding(
                "boot-setting",
                "medium",
                f"Changes the boot setting {option}" + (f" to {value}" if value else ""),
                "Boot settings apply before Windows starts. A wrong value can stop it starting.",
                source,
                undo=undo,
            )
        ]
    if lowered[0] == "/deletevalue":
        option = lowered[-1]
        return [
            Finding(
                "boot-setting-reset",
                "low",
                f"Resets the boot setting {option} to its default",
                "Usually undoes an earlier boot tweak.",
                source,
                undo=undo,
            )
        ]
    if lowered[0] == "/delete":
        return [
            Finding(
                "boot-entry-removed",
                "high",
                "Deletes a boot entry",
                "Removing the wrong entry can stop Windows from starting.",
                source,
                undo=NO_UNDO,
            )
        ]
    return []


def _netsh(args: list[str], source: str) -> list[Finding]:
    text = " ".join(arg.lower() for arg in args)
    if re.search(r"advfirewall set \w+ state off", text):
        return [
            Finding(
                "firewall-off",
                "critical",
                "Turns off Windows Firewall",
                "Programs and services on this PC become reachable from the network you are on.",
                source,
                undo=MANUAL.format(how="netsh advfirewall set allprofiles state on"),
            )
        ]
    if "advfirewall firewall add rule" in text:
        return [
            Finding(
                "firewall-rule",
                "medium",
                "Adds a firewall rule",
                "Check which program or port it opens or blocks.",
                source,
                undo=MANUAL.format(how="netsh advfirewall firewall delete rule name=..."),
            )
        ]
    if re.search(r"\bint(?:erface)? (?:tcp|ip|ipv4|ipv6) set\b", text) or "winsock reset" in text:
        return [
            Finding(
                "network-tweak",
                "low",
                "Changes a network stack setting",
                "Often sold as a 'lower ping' tweak. Measure before and after.",
                source,
                undo=MANUAL.format(how="netsh int tcp show global, and note the values first"),
            )
        ]
    return []


def _powercfg(args: list[str], source: str) -> list[Finding]:
    lowered = [arg.lower().replace("/", "-") for arg in args]
    if lowered[:2] in (["-h", "off"], ["-hibernate", "off"]):
        return [
            Finding(
                "hibernate-off",
                "low",
                "Turns off hibernation and Fast Startup",
                "Frees disk space. Startup from a full shutdown may take a little longer.",
                source,
                undo=MANUAL.format(how="powercfg -h on"),
            )
        ]
    return []


def _fsutil(args: list[str], source: str) -> list[Finding]:
    text = " ".join(arg.lower() for arg in args)
    if re.search(r"behavior set disabledeletenotify (?:\w+ )?1", text):
        return [
            Finding(
                "trim-off",
                "medium",
                "Turns off TRIM for SSDs",
                "SSDs can slow down and wear faster without TRIM.",
                source,
                undo=MANUAL.format(how="fsutil behavior set disabledeletenotify 0"),
            )
        ]
    return []


def _dism(args: list[str], source: str) -> list[Finding]:
    text = " ".join(arg.lower() for arg in args)
    if "/resetbase" in text:
        return [
            Finding(
                "updates-permanent",
                "medium",
                "Removes old component versions with /ResetBase",
                "Installed updates can no longer be uninstalled afterwards.",
                source,
                undo=NO_UNDO,
            )
        ]
    if "/remove-package" in text:
        return [
            Finding(
                "package-removed",
                "high",
                "Removes a Windows package",
                "Removing the wrong package can break Windows features or updates.",
                source,
                undo=NO_UNDO,
            )
        ]
    match = re.search(
        r"/(disable-feature|remove-capability)\S*\s*/?(?:featurename|capabilityname)?:?(\S*)", text
    )
    if match:
        return [
            Finding(
                "feature-removed",
                "medium",
                f"Turns off or removes the Windows feature {match.group(2) or ''}".strip(),
                "Anything that needs this feature stops working.",
                source,
                undo=MANUAL.format(how="turn it back on in 'Turn Windows features on or off'"),
            )
        ]
    if re.search(r"/enable-feature\S*\s*/?featurename:smb1", text):
        return [_smb1(source)]
    return []


def _smb1(source: str) -> Finding:
    return Finding(
        "smb1-on",
        "high",
        "Turns on the old SMBv1 file sharing protocol",
        "SMBv1 is outdated and was used by the WannaCry ransomware.",
        source,
        undo=MANUAL.format(how="Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol"),
    )


def _process_mitigation(args: list[str], source: str) -> list[Finding]:
    disabled = _named(args, "-disable")
    if not disabled:
        return []
    system = _switch(args, "-system")
    return [
        Finding(
            "exploit-protection-off",
            "critical" if system else "high",
            f"Turns off exploit protection ({disabled})" + (" for every program" if system else ""),
            "These protections block common ways of exploiting bugs in programs.",
            source,
            undo=MANUAL.format(how=f"Set-ProcessMitigation -Enable {disabled}"),
        )
    ]


REMOTE_FETCH = re.compile(
    r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget|start-bitstransfer|bitsadmin)\b"
    r"|\.download(?:string|file|data)\s*\(",
    re.IGNORECASE,
)
REMOTE_RUN = re.compile(
    r"(?:\|\s*(?:iex|invoke-expression)\b|\b(?:iex|invoke-expression)\s*[\(\$])", re.IGNORECASE
)
ENCODED = re.compile(r"\s-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{16,}", re.IGNORECASE)


def _text_checks(statement: str, source: str) -> list[Finding]:
    """Checks that work on the raw command text, whatever the command is."""
    findings: list[Finding] = []
    url = re.search(r"https?://[^\s'\")]+", statement)
    if REMOTE_FETCH.search(statement) and REMOTE_RUN.search(statement):
        findings.append(
            Finding(
                "remote-code",
                "critical",
                "Downloads code from the internet and runs it straight away",
                "What it runs can change at any time and cannot be checked here. Download it "
                "and scan it first.",
                source + (f"  [{url.group(0)}]" if url else ""),
                undo=NO_UNDO,
            )
        )
    elif REMOTE_FETCH.search(statement):
        findings.append(
            Finding(
                "download",
                "medium",
                "Downloads a file from the internet",
                "Scan whatever it downloads before it runs.",
                source + (f"  [{url.group(0)}]" if url else ""),
            )
        )
    if ENCODED.search(statement) and re.search(r"\b(?:powershell|pwsh)\b", statement, re.IGNORECASE):
        findings.append(
            Finding(
                "hidden-code",
                "high",
                "Runs hidden (encoded) PowerShell code",
                "The command is encoded so it cannot be read. Decode it before trusting it.",
                source,
            )
        )
    if re.search(r"\b(?:vssadmin\S*\s+delete\s+shadows|shadowcopy\s+delete)\b", statement, re.IGNORECASE):
        findings.append(
            Finding(
                "restore-points-deleted",
                "critical",
                "Deletes restore points and shadow copies",
                "You lose the easiest way to roll the PC back. Ransomware does this too.",
                source,
                undo=NO_UNDO,
            )
        )
    if re.search(r"drivers\\etc\\hosts", statement, re.IGNORECASE) and re.search(
        r">>|add-content|set-content|out-file", statement, re.IGNORECASE
    ):
        findings.append(
            Finding(
                "hosts-file",
                "medium",
                "Edits the hosts file",
                "The hosts file can block or redirect websites, including update and security servers.",
                source,
                undo=MANUAL.format(how=r"edit C:\Windows\System32\drivers\etc\hosts"),
            )
        )
    return findings


def _segment_findings(
    name: str, args: list[str], previous: list[str], statement_args: list[str], source: str, shell: str
) -> list[Finding]:
    if name == "reg":
        return _reg_exe(args, source)
    if name in ("set-itemproperty", "sp", "new-itemproperty", "remove-itemproperty", "rp"):
        return _ps_registry(name, args, source)
    if name in ("remove-item", "ri", "rm", "del", "erase", "rd", "rmdir"):
        if shell == "ps":
            return _ps_registry(name, args, source)
        return _file_delete([arg for arg in args if not arg.startswith("/")], source)
    if name in ("set-mppreference", "add-mppreference"):
        return _defender(name, args, source)
    if name == "sc.exe":
        return _sc(args, source)
    if name == "net" and len(args) >= 2 and args[0].lower() == "stop":
        return [_service_stop(args[1], source)]
    if name in ("set-service", "stop-service", "remove-service"):
        return _ps_service(name, args, previous, source)
    if name == "schtasks":
        return _schtasks(args, source)
    if name in ("disable-scheduledtask", "unregister-scheduledtask"):
        return _ps_task(name, args, source)
    if name in ("remove-appxpackage", "remove-appxprovisionedpackage"):
        return _appx(name, statement_args, source)
    if name == "bcdedit":
        return _bcdedit(args, source)
    if name == "netsh":
        return _netsh(args, source)
    if name == "powercfg":
        return _powercfg(args, source)
    if name == "fsutil":
        return _fsutil(args, source)
    if name == "dism":
        return _dism(args, source)
    if name in ("disable-windowsoptionalfeature", "remove-windowscapability"):
        feature = _named(args, "-featurename", "-name") or ""
        return [
            Finding(
                "feature-removed",
                "medium",
                f"Turns off or removes the Windows feature {feature}".strip(),
                "Anything that needs this feature stops working.",
                source,
                undo=MANUAL.format(how="turn it back on in 'Turn Windows features on or off'"),
            )
        ]
    if name == "enable-windowsoptionalfeature" and "smb1" in " ".join(args).lower():
        return [_smb1(source)]
    if (
        name == "set-smbserverconfiguration"
        and (_named(args, "-enablesmb1protocol") or "").lower() == "$true"
    ):
        return [_smb1(source)]
    if name == "set-netfirewallprofile" and (_named(args, "-enabled") or "").lower() in (
        "false",
        "$false",
        "0",
    ):
        return [
            Finding(
                "firewall-off",
                "critical",
                "Turns off Windows Firewall",
                "Programs and services on this PC become reachable from the network you are on.",
                source,
                undo=MANUAL.format(how="Set-NetFirewallProfile -Enabled True"),
            )
        ]
    if name == "new-netfirewallrule":
        return [
            Finding(
                "firewall-rule",
                "medium",
                "Adds a firewall rule",
                "Check which program or port it opens or blocks.",
                source,
                undo=MANUAL.format(how="Remove-NetFirewallRule"),
            )
        ]
    if name == "set-executionpolicy":
        policy = (_named(args, "-executionpolicy") or next(iter(_positional(args)), "")).lower()
        scope = (_named(args, "-scope") or "").lower()
        if policy in ("unrestricted", "bypass") and scope != "process":
            return [
                Finding(
                    "execution-policy",
                    "medium",
                    f"Sets the PowerShell execution policy to {policy}",
                    "Any PowerShell script can then run without a warning.",
                    source,
                    undo=MANUAL.format(how="Set-ExecutionPolicy RemoteSigned"),
                )
            ]
        return []
    if name == "disable-computerrestore":
        return [
            Finding(
                "system-restore-off",
                "high",
                "Turns off System Restore",
                "You lose restore points, the easiest way to roll back a bad tweak or driver.",
                source,
                undo=MANUAL.format(how='Enable-ComputerRestore -Drive "C:\\"'),
            )
        ]
    if name in ("wevtutil",) and args and args[0].lower() in ("cl", "clear-log"):
        return [_clear_log(source)]
    if name == "clear-eventlog":
        return [_clear_log(source)]
    if name == "set-processmitigation":
        return _process_mitigation(args, source)
    if name in ("takeown", "icacls") and any(_protected(arg) for arg in args):
        return [
            Finding(
                "system-files-ownership",
                "high",
                "Takes control of files that belong to Windows",
                "Usually done so the files can be changed or deleted. Windows updates may then fail.",
                source,
                undo=NO_UNDO,
            )
        ]
    if name == "winget" and args and args[0].lower() in ("uninstall", "remove", "rm"):
        return [
            Finding(
                "app-uninstalled",
                "medium",
                "Uninstalls a program with winget",
                "You can usually reinstall it.",
                source,
                undo=MANUAL.format(how="winget install the same package"),
            )
        ]
    return []


def _clear_log(source: str) -> Finding:
    return Finding(
        "event-log-cleared",
        "medium",
        "Clears a Windows event log",
        "The log is gone for good, including any record of problems or attacks.",
        source,
        undo=NO_UNDO,
    )


KNOWN = {
    "reg", "set-itemproperty", "sp", "new-itemproperty", "remove-itemproperty", "rp", "remove-item", "ri",
    "rm", "del", "erase", "rd", "rmdir", "set-mppreference", "add-mppreference", "sc", "sc.exe", "net",
    "set-service", "stop-service", "remove-service", "schtasks", "disable-scheduledtask",
    "unregister-scheduledtask", "remove-appxpackage", "remove-appxprovisionedpackage", "bcdedit", "netsh",
    "powercfg", "fsutil", "dism", "disable-windowsoptionalfeature", "remove-windowscapability",
    "enable-windowsoptionalfeature", "set-smbserverconfiguration", "set-netfirewallprofile",
    "new-netfirewallrule", "set-executionpolicy", "disable-computerrestore", "wevtutil", "clear-eventlog",
    "set-processmitigation", "takeown", "icacls", "winget", "cmd", "powershell", "pwsh",
}  # fmt: skip


# Commands that only print text, so words after them are not commands.
PRINTING = {"echo", "write-host", "write-output", "write-verbose", "write-warning", "write-error",
            "write-information", "title", "set", "rem"}  # fmt: skip


def _shortened(text: str) -> str:
    return text if len(text) <= 160 else text[:157] + "..."


def scan_script(text: str, shell: str) -> tuple[int, list[tuple[int, Finding]]]:
    """Scan PowerShell (``shell="ps"``) or batch (``shell="cmd"``) text."""
    context = Context(shell)
    results: list[tuple[int, Finding]] = []
    total = 0
    for line_number, line in logical_lines(text, shell):
        total += 1
        separators = (";",) if shell == "ps" else ("&&", "||", "&")
        quotes = "'\"" if shell == "ps" else '"'
        for raw_statement in split_outside_quotes(line, separators, quotes):
            context.learn(raw_statement)
            statement = context.expand(raw_statement)
            source = _shortened(raw_statement)
            for finding in _statement(statement, shell, source):
                results.append((line_number, finding))
    return total, results


def _statement(statement: str, shell: str, source: str) -> list[Finding]:
    findings = _text_checks(statement, source)
    quotes = "'\"" if shell == "ps" else '"'
    segments = split_outside_quotes(statement, ("|",), quotes)
    statement_args = split_args(statement, shell)
    previous: list[str] = []
    for segment in segments:
        tokens = split_args(segment, shell)
        if tokens and command_name(tokens[0].lstrip("@")) in PRINTING:
            previous = tokens
            continue
        for index, token in enumerate(tokens):
            name = command_name(token.lstrip("@&."))
            if name == "sc":
                # In PowerShell, plain `sc` is an alias for Set-Content.
                name = "sc.exe" if shell == "cmd" or token.lower().endswith(".exe") else "set-content"
            if name not in KNOWN:
                continue
            args = tokens[index + 1 :]
            if name in ("cmd", "powershell", "pwsh"):
                inner = _wrapped(name, args)
                if inner:
                    inner_shell = "cmd" if name == "cmd" else "ps"
                    findings.extend(
                        finding
                        for finding in _statement(inner, inner_shell, source)
                        if finding not in findings
                    )
                break
            findings.extend(_segment_findings(name, args, previous, statement_args, source, shell))
            break
        previous = tokens
    return findings


def _wrapped(name: str, args: list[str]) -> str | None:
    lowered = [arg.lower() for arg in args]
    flags = ("/c", "/k") if name == "cmd" else ("-command", "-c", "-com")
    for flag in flags:
        if flag in lowered:
            rest = args[lowered.index(flag) + 1 :]
            return " ".join(rest) if rest else None
    return None


def scan_reg_text(text: str) -> tuple[int, list[tuple[int, Finding]]]:
    parsed = regfile.parse(text)
    results: list[tuple[int, Finding]] = []
    for op in parsed.ops:
        if isinstance(op, regfile.KeyOp):
            if op.action == "delete":
                results.append((op.line, key_finding(op.key, op.action)))
            continue
        shown = regfile.describe_data(op.type, op.data) if op.action == "set" else ""
        results.append((op.line, value_finding(op.key, op.name, op.action, op.data, shown)))
    return len(text.splitlines()), results


def scan_file(path: Path, display: str | None = None) -> FileReport:
    shown = display or str(path)
    suffix = path.suffix.lower()
    if suffix not in SCANNED_SUFFIXES:
        error = "unsupported file type; use .reg, .ps1, .psm1, .bat or .cmd"
        return FileReport(shown, "unsupported", error=error)
    kind = "reg" if suffix in REG_SUFFIXES else "ps" if suffix in PS_SUFFIXES else "cmd"
    report = FileReport(shown, kind)
    try:
        text = read_text(path)
        if kind == "reg":
            report.lines, found = scan_reg_text(text)
        else:
            report.lines, found = scan_script(text, kind)
    except (OSError, ValueError) as exc:
        report.error = str(exc) or type(exc).__name__
        return report
    report.findings = [finding.at(shown, line) for line, finding in found]
    return report


def discover(paths: list[Path]) -> list[Path]:
    """Expand folders into the files TweakAudit can read, in a stable order."""
    found: list[Path] = []
    for path in paths:
        if path.is_dir():
            for root, dirs, files in os.walk(path):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "node_modules")
                for name in sorted(files):
                    candidate = Path(root) / name
                    if candidate.suffix.lower() in SCANNED_SUFFIXES:
                        found.append(candidate)
        else:
            found.append(path)
    return found


__all__ = ["UNDO_FILE", "FileReport", "discover", "scan_file", "scan_reg_text", "scan_script"]
