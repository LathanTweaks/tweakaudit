"""What registry changes mean, and how risky they are.

Every rule here was written by hand from Microsoft's documentation of the
setting. A change that no rule knows about still gets reported, with a
neutral description and a risk based on where in the registry it lands.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, replace

from .regfile import ValueData, short_key

RISKS = ("info", "low", "medium", "high", "critical")
RISK_ORDER = {name: index for index, name in enumerate(RISKS)}

UNDO_FILE = "Covered by an undo file (run `tweakaudit undo` before applying)."


@dataclass(frozen=True)
class Finding:
    """One change a script makes, and what it means."""

    rule: str
    risk: str
    title: str
    why: str
    target: str
    file: str = ""
    line: int = 0
    undo: str = ""

    def at(self, file: str, line: int) -> Finding:
        return replace(self, file=file, line=line)


def canonical(key: str) -> str:
    """Key text used for matching: upper case, CurrentControlSet, no WOW6432Node."""
    text = key.upper()
    text = re.sub(r"\\CONTROLSET\d{3}\\", r"\\CURRENTCONTROLSET\\", text)
    return text.replace("\\WOW6432NODE\\", "\\")


def as_int(data: ValueData | None) -> int | None:
    if isinstance(data, int):
        return data
    if isinstance(data, str):
        text = data.strip().lower()
        try:
            return int(text, 16) if text.startswith("0x") else int(text)
        except ValueError:
            return None
    return None


def equals(number: int) -> Callable[[ValueData | None], bool]:
    return lambda data: as_int(data) == number


def text_is(word: str) -> Callable[[ValueData | None], bool]:
    return lambda data: isinstance(data, str) and data.strip().lower() == word.lower()


def always(_: ValueData | None) -> bool:
    return True


@dataclass(frozen=True)
class ValueRule:
    id: str
    key: str  # regular expression, full match against canonical()
    names: tuple[str, ...]  # upper-case value names; empty means any name
    test: Callable[[ValueData | None], bool]
    risk: str
    title: str
    why: str


HKLM = r"HKEY_LOCAL_MACHINE\\"
CCS = HKLM + r"SYSTEM\\CURRENTCONTROLSET\\"
POL = HKLM + r"SOFTWARE\\POLICIES\\MICROSOFT\\"
DEF = POL + r"WINDOWS DEFENDER"
SM = CCS + r"CONTROL\\SESSION MANAGER\\"
ANY_ROOT = r"HKEY_(?:LOCAL_MACHINE|CURRENT_USER)\\"


def _rule(
    rule_id: str,
    key: str,
    names: str | tuple[str, ...],
    test: Callable[[ValueData | None], bool],
    risk: str,
    title: str,
    why: str,
) -> ValueRule:
    if isinstance(names, str):
        names = (names,) if names else ()
    return ValueRule(rule_id, key, tuple(name.upper() for name in names), test, risk, title, why)


# Order matters: the first rule that matches a change describes it.
VALUE_RULES: tuple[ValueRule, ...] = (
    # Microsoft Defender
    _rule(
        "defender-off",
        DEF,
        ("DisableAntiSpyware", "DisableAntiVirus"),
        equals(1),
        "critical",
        "Tries to turn off Microsoft Defender Antivirus",
        "Recent Defender versions ignore this policy, but where it takes effect the PC has no "
        "virus protection unless another antivirus is installed.",
    ),
    _rule(
        "defender-realtime-off",
        DEF + r"\\REAL-TIME PROTECTION",
        "DisableRealtimeMonitoring",
        equals(1),
        "critical",
        "Turns off Defender real-time protection",
        "Files stop being scanned when they are downloaded or opened.",
    ),
    _rule(
        "defender-protection-part-off",
        DEF + r"\\REAL-TIME PROTECTION",
        (
            "DisableBehaviorMonitoring",
            "DisableOnAccessProtection",
            "DisableIOAVProtection",
            "DisableScanOnRealtimeEnable",
            "DisableScriptScanning",
        ),
        equals(1),
        "high",
        "Turns off part of Defender's real-time protection ({name})",
        "Defender keeps running but stops checking this kind of activity.",
    ),
    _rule(
        "defender-cloud-off",
        DEF + r"\\SPYNET",
        "SpynetReporting",
        equals(0),
        "medium",
        "Turns off Defender cloud protection",
        "Defender stops checking new threats against Microsoft's online service, so it reacts "
        "more slowly to new malware.",
    ),
    _rule(
        "defender-samples-off",
        DEF + r"\\SPYNET",
        "SubmitSamplesConsent",
        equals(2),
        "low",
        "Stops Defender sending suspicious files for analysis",
        "This is mainly a privacy choice. Defender still scans files locally.",
    ),
    _rule(
        "defender-exclusion",
        r"HKEY_LOCAL_MACHINE\\SOFTWARE\\(?:POLICIES\\)?MICROSOFT\\WINDOWS DEFENDER\\EXCLUSIONS\\"
        r"(?:PATHS|PROCESSES|EXTENSIONS|IPADDRESSES)",
        (),
        always,
        "high",
        "Adds a Defender exclusion for {name}",
        "Defender will not scan this. Malware often adds exclusions so it can hide.",
    ),
    _rule(
        "defender-tamper",
        HKLM + r"SOFTWARE\\MICROSOFT\\WINDOWS DEFENDER\\FEATURES",
        "TamperProtection",
        always,
        "high",
        "Tries to change Defender Tamper Protection",
        "Tamper Protection stops other programs from switching Defender off. Windows normally "
        "blocks this edit unless it is made from Windows Security itself.",
    ),
    # User Account Control
    _rule(
        "uac-off",
        HKLM + r"SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\POLICIES\\SYSTEM",
        "EnableLUA",
        equals(0),
        "critical",
        "Turns off User Account Control (UAC)",
        "Programs started by an administrator get full control of the PC without a prompt. Needs a restart.",
    ),
    _rule(
        "uac-no-prompt",
        HKLM + r"SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\POLICIES\\SYSTEM",
        "ConsentPromptBehaviorAdmin",
        equals(0),
        "high",
        "Lets programs get administrator rights without a UAC prompt",
        "Anything you run as an administrator can change the system silently.",
    ),
    _rule(
        "uac-no-secure-desktop",
        HKLM + r"SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\POLICIES\\SYSTEM",
        "PromptOnSecureDesktop",
        equals(0),
        "medium",
        "Shows UAC prompts on the normal desktop",
        "On the normal desktop, other programs can interfere with the prompt.",
    ),
    # SmartScreen
    _rule(
        "smartscreen-off",
        POL + r"WINDOWS\\SYSTEM",
        "EnableSmartScreen",
        equals(0),
        "high",
        "Turns off SmartScreen for apps and files",
        "Windows stops warning you before you run unrecognized programs from the internet.",
    ),
    _rule(
        "smartscreen-off",
        HKLM + r"SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\EXPLORER",
        "SmartScreenEnabled",
        text_is("off"),
        "high",
        "Turns off SmartScreen for apps and files",
        "Windows stops warning you before you run unrecognized programs from the internet.",
    ),
    _rule(
        "smartscreen-edge-off",
        POL + r"EDGE",
        "SmartScreenEnabled",
        equals(0),
        "high",
        "Turns off SmartScreen in Microsoft Edge",
        "Edge stops warning about known phishing and malware sites.",
    ),
    # Firewall
    _rule(
        "firewall-off",
        r"HKEY_LOCAL_MACHINE\\(?:SYSTEM\\CURRENTCONTROLSET\\SERVICES\\SHAREDACCESS\\PARAMETERS\\"
        r"FIREWALLPOLICY|SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWSFIREWALL)\\"
        r"(?:DOMAIN|STANDARD|PUBLIC|PRIVATE)PROFILE",
        "EnableFirewall",
        equals(0),
        "critical",
        "Turns off Windows Firewall",
        "Programs and services on this PC become reachable from the network you are on.",
    ),
    # CPU vulnerability protections
    _rule(
        "cpu-mitigations-off",
        SM + r"MEMORY MANAGEMENT",
        "FeatureSettingsOverride",
        equals(3),
        "critical",
        "Turns off Spectre and Meltdown protections",
        "These protections stop programs and websites from reading memory they should not. "
        "Turning them off may speed up some older CPUs slightly. Needs a restart.",
    ),
    _rule(
        "cpu-mitigations-changed",
        SM + r"MEMORY MANAGEMENT",
        ("FeatureSettingsOverride", "FeatureSettingsOverrideMask"),
        always,
        "high",
        "Changes the CPU vulnerability protections ({name})",
        "These values choose which Spectre-style protections Windows uses. Wrong values can "
        "leave the CPU unprotected.",
    ),
    _rule(
        "sehop-off",
        SM + r"KERNEL",
        "DisableExceptionChainValidation",
        equals(1),
        "high",
        "Turns off SEHOP exploit protection",
        "SEHOP blocks a common way of exploiting bugs in programs.",
    ),
    _rule(
        "exploit-protection-changed",
        SM + r"KERNEL",
        "MitigationOptions",
        always,
        "high",
        "Changes system-wide exploit protection settings",
        "These bits turn protections such as DEP and ASLR on or off for every program.",
    ),
    # Virtualization-based security
    _rule(
        "vbs-off",
        r"HKEY_LOCAL_MACHINE\\(?:SYSTEM\\CURRENTCONTROLSET\\CONTROL|SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS)"
        r"\\DEVICEGUARD",
        "EnableVirtualizationBasedSecurity",
        equals(0),
        "high",
        "Turns off virtualization-based security (VBS)",
        "VBS walls off parts of Windows, such as Memory Integrity and Credential Guard, from "
        "malware. Some gamers turn it off for a few percent of performance.",
    ),
    _rule(
        "hvci-off",
        CCS + r"CONTROL\\DEVICEGUARD\\SCENARIOS\\HYPERVISORENFORCEDCODEINTEGRITY",
        "Enabled",
        equals(0),
        "high",
        "Turns off Memory Integrity (HVCI)",
        "Memory Integrity stops unsigned or tampered drivers from loading into Windows.",
    ),
    _rule(
        "hvci-off",
        POL + r"WINDOWS\\DEVICEGUARD",
        "HypervisorEnforcedCodeIntegrity",
        equals(0),
        "high",
        "Turns off Memory Integrity (HVCI)",
        "Memory Integrity stops unsigned or tampered drivers from loading into Windows.",
    ),
    # Credentials
    _rule(
        "lsa-protection-off",
        CCS + r"CONTROL\\LSA",
        "RunAsPPL",
        equals(0),
        "high",
        "Turns off LSA protection",
        "LSA protection stops other programs from reading saved sign-in secrets from memory.",
    ),
    _rule(
        "credential-guard-off",
        CCS + r"CONTROL\\LSA",
        "LsaCfgFlags",
        equals(0),
        "high",
        "Turns off Credential Guard",
        "Credential Guard keeps sign-in secrets out of reach of malware.",
    ),
    _rule(
        "blank-password-network",
        CCS + r"CONTROL\\LSA",
        "LimitBlankPasswordUse",
        equals(0),
        "high",
        "Allows network sign-in to accounts with no password",
        "Anyone on the network could sign in to an account that has a blank password.",
    ),
    _rule(
        "autologon-password",
        HKLM + r"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINLOGON",
        "DefaultPassword",
        always,
        "critical",
        "Stores a Windows password in plain text in the registry",
        "Any program or person who can read the registry can read this password.",
    ),
    _rule(
        "autologon",
        HKLM + r"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINLOGON",
        "AutoAdminLogon",
        equals(1),
        "high",
        "Signs in to Windows automatically at startup",
        "Anyone who turns the PC on gets into the account without a password.",
    ),
    _rule(
        "winlogon-shell",
        HKLM + r"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINLOGON",
        ("Shell", "Userinit"),
        always,
        "high",
        "Changes the program Windows starts at sign-in ({name})",
        "A wrong value here can stop you from reaching the desktop. Malware also uses it.",
    ),
    # Updates and recovery
    _rule(
        "updates-off",
        POL + r"WINDOWS\\WINDOWSUPDATE\\AU",
        "NoAutoUpdate",
        equals(1),
        "high",
        "Turns off automatic Windows updates",
        "Security fixes stop installing unless you install them yourself.",
    ),
    _rule(
        "updates-blocked",
        POL + r"WINDOWS\\WINDOWSUPDATE",
        "DisableWindowsUpdateAccess",
        equals(1),
        "high",
        "Blocks access to Windows Update",
        "You will not be able to install security fixes through Windows Update.",
    ),
    _rule(
        "updates-deferred",
        POL + r"WINDOWS\\WINDOWSUPDATE",
        ("DeferQualityUpdates", "DeferQualityUpdatesPeriodInDays"),
        always,
        "medium",
        "Delays security updates ({name})",
        "Security fixes arrive later than they otherwise would.",
    ),
    _rule(
        "system-restore-off",
        POL + r"WINDOWS NT\\SYSTEMRESTORE",
        "DisableSR",
        equals(1),
        "high",
        "Turns off System Restore",
        "You lose restore points, which are the easiest way to roll back a bad tweak or driver.",
    ),
    # Remote access
    _rule(
        "rdp-on",
        CCS + r"CONTROL\\TERMINAL SERVER",
        "fDenyTSConnections",
        equals(0),
        "medium",
        "Turns on Remote Desktop connections to this PC",
        "Other computers can try to sign in to this PC over the network.",
    ),
    _rule(
        "rdp-nla-off",
        CCS + r"CONTROL\\TERMINAL SERVER\\WINSTATIONS\\RDP-TCP",
        "UserAuthentication",
        equals(0),
        "high",
        "Turns off Network Level Authentication for Remote Desktop",
        "Remote Desktop accepts connections before the user proves who they are.",
    ),
    _rule(
        "smb1-on",
        CCS + r"SERVICES\\LANMANSERVER\\PARAMETERS",
        "SMB1",
        equals(1),
        "high",
        "Turns on the old SMBv1 file sharing protocol",
        "SMBv1 is outdated and was used by the WannaCry ransomware.",
    ),
    # Programs that start by themselves
    _rule(
        "autostart",
        ANY_ROOT + r"SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN(?:ONCE)?",
        (),
        always,
        "medium",
        "Adds a program that starts automatically at sign-in ({name})",
        "Check that you trust the program it starts.",
    ),
    _rule(
        "ifeo-debugger",
        HKLM + r"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\IMAGE FILE EXECUTION OPTIONS\\[^\\]+",
        "Debugger",
        always,
        "high",
        "Makes Windows start a different program whenever {last} runs",
        "This is used to replace or block programs, and is a known malware trick.",
    ),
    _rule(
        "ifeo-mitigations",
        HKLM + r"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\IMAGE FILE EXECUTION OPTIONS\\[^\\]+",
        "MitigationOptions",
        always,
        "high",
        "Changes exploit protections for {last}",
        "These bits can turn off protections such as DEP and ASLR for this program.",
    ),
    _rule(
        "process-priority",
        HKLM + r"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\IMAGE FILE EXECUTION OPTIONS\\[^\\]+"
        r"\\PERFOPTIONS",
        (),
        always,
        "low",
        "Sets the CPU or disk priority Windows gives a program ({name})",
        "Usually harmless. Very high priority can make the rest of the PC sluggish.",
    ),
    # Gaming and performance tweaks
    _rule(
        "gpu-timeout",
        CCS + r"CONTROL\\GRAPHICSDRIVERS",
        ("TdrLevel", "TdrDelay", "TdrDdiDelay"),
        always,
        "medium",
        "Changes how Windows recovers a frozen graphics driver ({name})",
        "With recovery turned off, a GPU hang freezes the whole PC instead of resetting the driver.",
    ),
    _rule(
        "gpu-scheduling",
        CCS + r"CONTROL\\GRAPHICSDRIVERS",
        "HwSchMode",
        always,
        "low",
        "Changes hardware-accelerated GPU scheduling",
        "2 turns it on and 1 turns it off. Needs a restart. You can also change it in Settings.",
    ),
    _rule(
        "multimedia-scheduler",
        HKLM + r"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\MULTIMEDIA\\SYSTEMPROFILE(?:\\.*)?",
        (),
        always,
        "low",
        "Changes the multimedia scheduler ({name})",
        "Often sold as a gaming tweak. Measure before and after, because the effect varies.",
    ),
    _rule(
        "cpu-scheduling",
        CCS + r"CONTROL\\PRIORITYCONTROL",
        "Win32PrioritySeparation",
        always,
        "low",
        "Changes how Windows shares CPU time between the active window and the rest",
        "Often sold as a gaming tweak. The default suits most PCs.",
    ),
    _rule(
        "page-file",
        SM + r"MEMORY MANAGEMENT",
        "PagingFiles",
        always,
        "medium",
        "Changes the page file",
        "With no page file, programs can crash when memory runs out.",
    ),
    _rule(
        "memory-tweak",
        SM + r"MEMORY MANAGEMENT(?:\\.*)?",
        (),
        always,
        "low",
        "Changes a memory management setting ({name})",
        "Usually little effect on modern PCs. Needs a restart.",
    ),
    _rule(
        "tcp-ack",
        CCS + r"SERVICES\\TCPIP\\PARAMETERS\\INTERFACES\\[^\\]+",
        ("TcpAckFrequency", "TCPNoDelay", "TcpDelAckTicks"),
        always,
        "low",
        "Changes TCP acknowledgement timing for one network adapter ({name})",
        "A common 'lower ping' tweak. It only affects TCP traffic, and many games use UDP.",
    ),
    _rule(
        "hibernate-off",
        CCS + r"CONTROL\\POWER",
        "HibernateEnabled",
        equals(0),
        "low",
        "Turns off hibernation and Fast Startup",
        "Frees disk space. Startup from a full shutdown may take a little longer.",
    ),
    _rule(
        "telemetry",
        POL + r"WINDOWS\\DATACOLLECTION",
        "AllowTelemetry",
        always,
        "info",
        "Changes how much diagnostic data Windows sends",
        "A privacy setting. Home editions treat 0 as 1.",
    ),
    _rule(
        "kernel-setting",
        SM + r"KERNEL",
        (),
        always,
        "low",
        "Changes a Windows kernel setting ({name})",
        "Look up what this value does before applying it.",
    ),
)

# Services whose loss weakens security or stops security updates.
SECURITY_SERVICES = {
    "WINDEFEND": "Microsoft Defender Antivirus",
    "WDNISSVC": "Defender network inspection",
    "WDFILTER": "Defender file system filter",
    "WDBOOT": "Defender boot driver",
    "SENSE": "Defender for Endpoint",
    "SECURITYHEALTHSERVICE": "Windows Security",
    "WSCSVC": "Security Center",
    "MPSSVC": "Windows Firewall",
    "BFE": "Base Filtering Engine (needed by the firewall)",
    "WUAUSERV": "Windows Update",
    "USOSVC": "Update Orchestrator (Windows Update)",
    "WAASMEDICSVC": "Windows Update Medic",
    "TRUSTEDINSTALLER": "Windows Modules Installer (installs updates)",
    "CRYPTSVC": "Cryptographic Services (checks signatures and updates)",
    "EVENTLOG": "Windows Event Log",
}

START_TYPES = {0: "boot", 1: "system", 2: "automatic", 3: "manual", 4: "disabled"}


def service_start_finding(service: str, start: int | None, target: str) -> Finding:
    """Describe setting a service's start type (used for the registry and for sc/Set-Service)."""
    upper = service.upper()
    label = SECURITY_SERVICES.get(upper)
    shown = f"{service} ({label})" if label else service
    if start == 4:
        if label:
            return Finding(
                "security-service-off",
                "critical",
                f"Disables the {shown} service",
                "This service is part of Windows security or updates.",
                target,
            )
        return Finding(
            "service-off",
            "medium",
            f"Disables the {service} service",
            "Anything that needs this service stops working until it is turned back on.",
            target,
        )
    kind = START_TYPES.get(start, str(start)) if start is not None else "an unknown value"
    if start == 3 and label:
        return Finding(
            "security-service-manual",
            "medium",
            f"Sets the {shown} service to start only when needed",
            "Security services are normally set to start automatically.",
            target,
        )
    return Finding(
        "service-start",
        "low" if start == 3 else "info",
        f"Sets the {service} service to start: {kind}",
        "Changes when the service starts. Windows may need it for some features.",
        target,
    )


_SERVICE_START = re.compile(r"HKEY_LOCAL_MACHINE\\SYSTEM\\CURRENTCONTROLSET\\SERVICES\\([^\\]+)")


def value_finding(key: str, name: str, action: str, data: ValueData | None, shown_data: str = "") -> Finding:
    """Describe one registry value change."""
    canon = canonical(key)
    display_name = name or "(Default)"
    target = f"{short_key(key)} : {display_name}" + (f" = {shown_data}" if shown_data else "")
    last = key.rsplit("\\", 1)[-1]

    if action == "set":
        service = _SERVICE_START.fullmatch(canon)
        if service and name.upper() == "START":
            original = key.split("\\")[4] if key.count("\\") >= 4 else service.group(1)
            return replace(service_start_finding(original, as_int(data), target), undo=UNDO_FILE)
        for rule in VALUE_RULES:
            if rule.names and name.upper() not in rule.names:
                continue
            if not re.fullmatch(rule.key, canon):
                continue
            if not rule.test(data):
                continue
            title = rule.title.format(name=display_name, last=last)
            return Finding(rule.id, rule.risk, title, rule.why, target, undo=UNDO_FILE)
        return _generic_value(canon, display_name, target, deleting=False)
    return _generic_value(canon, display_name, target, deleting=True)


def _generic_value(canon: str, name: str, target: str, deleting: bool) -> Finding:
    machine = canon.startswith("HKEY_LOCAL_MACHINE")
    policy = "\\POLICIES\\" in canon
    if deleting:
        if policy:
            return Finding(
                "policy-removed",
                "info",
                f"Removes the policy value {name}",
                "Windows goes back to its default behaviour for this setting.",
                target,
                undo=UNDO_FILE,
            )
        return Finding(
            "value-removed",
            "low" if machine else "info",
            f"Removes the value {name}",
            "Programs that read this value fall back to their default.",
            target,
            undo=UNDO_FILE,
        )
    if policy:
        title, why = f"Sets a Windows policy ({name})", "Look up what this policy does before applying it."
    elif machine:
        title, why = (
            f"Changes a system-wide setting ({name})",
            "Affects every user on this PC. Look it up if you do not recognize it.",
        )
    else:
        title, why = f"Changes a setting for your account ({name})", "Affects only the current user."
    return Finding(
        "policy-set" if policy else "value-set",
        "low" if machine else "info",
        title,
        why,
        target,
        undo=UNDO_FILE,
    )


def key_finding(key: str, action: str) -> Finding:
    """Describe deleting a whole key (creating an empty key is not worth reporting)."""
    canon = canonical(key)
    target = short_key(key)
    service = _SERVICE_START.fullmatch(canon)
    if service:
        name = service.group(1)
        label = SECURITY_SERVICES.get(name)
        return Finding(
            "service-removed",
            "critical" if label else "high",
            f"Deletes the registration of the {key.rsplit(chr(92), 1)[-1]} service"
            + (f" ({label})" if label else ""),
            "The service stops existing for Windows. Reinstalling or repairing Windows may be "
            "the only other way back.",
            target,
            undo=UNDO_FILE,
        )
    if "\\POLICIES\\" in canon:
        return Finding(
            "policy-key-removed",
            "info",
            "Removes a group of Windows policies",
            "Windows goes back to its defaults for everything under this key.",
            target,
            undo=UNDO_FILE,
        )
    machine = canon.startswith("HKEY_LOCAL_MACHINE")
    return Finding(
        "key-removed",
        "medium" if machine else "low",
        "Deletes a registry key and everything under it",
        "Check what uses this key. The undo file can restore it only if made before applying.",
        target,
        undo=UNDO_FILE,
    )


def worst(findings: list[Finding]) -> str | None:
    if not findings:
        return None
    return max((finding.risk for finding in findings), key=RISK_ORDER.__getitem__)
