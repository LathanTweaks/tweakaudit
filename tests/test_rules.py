import pytest

from tweakaudit.rules import canonical, key_finding, service_start_finding, value_finding

HKLM = "HKEY_LOCAL_MACHINE\\"


@pytest.mark.parametrize(
    ("key", "name", "data", "rule", "risk"),
    [
        (
            HKLM + "SOFTWARE\\Policies\\Microsoft\\Windows Defender",
            "DisableAntiSpyware",
            1,
            "defender-off",
            "critical",
        ),
        (
            HKLM + "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            "EnableLUA",
            0,
            "uac-off",
            "critical",
        ),
        (
            HKLM + "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            "EnableLUA",
            1,
            "policy-set",
            "low",
        ),
        (
            HKLM + "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer",
            "SmartScreenEnabled",
            "Off",
            "smartscreen-off",
            "high",
        ),
        (
            HKLM + "SYSTEM\\ControlSet001\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile",
            "EnableFirewall",
            0,
            "firewall-off",
            "critical",
        ),
        (
            HKLM + "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
            "FeatureSettingsOverride",
            3,
            "cpu-mitigations-off",
            "critical",
        ),
        (
            HKLM + "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
            "FeatureSettingsOverride",
            0,
            "cpu-mitigations-changed",
            "high",
        ),
        (
            HKLM
            + "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
            "Enabled",
            0,
            "hvci-off",
            "high",
        ),
        (
            HKLM + "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
            "Thing",
            "x.exe",
            "autostart",
            "medium",
        ),
        (
            "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "Thing",
            "x.exe",
            "autostart",
            "medium",
        ),
        (
            HKLM + "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe",
            "Debugger",
            "cmd.exe",
            "ifeo-debugger",
            "high",
        ),
        (
            HKLM + "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            "DefaultPassword",
            "hunter2",
            "autologon-password",
            "critical",
        ),
        (
            HKLM + "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU",
            "NoAutoUpdate",
            1,
            "updates-off",
            "high",
        ),
        (
            HKLM + "SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers",
            "TdrLevel",
            0,
            "gpu-timeout",
            "medium",
        ),
        (
            HKLM + "SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection",
            "AllowTelemetry",
            0,
            "telemetry",
            "info",
        ),
        (HKLM + "SOFTWARE\\Policies\\Microsoft\\Something", "Setting", 1, "policy-set", "low"),
        ("HKEY_CURRENT_USER\\Control Panel\\Mouse", "MouseSpeed", "0", "value-set", "info"),
    ],
)
def test_value_rules(key, name, data, rule, risk):
    finding = value_finding(key, name, "set", data)
    assert (finding.rule, finding.risk) == (rule, risk)


def test_titles_fill_in_names():
    finding = value_finding(
        HKLM + "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe",
        "Debugger",
        "set",
        "cmd.exe",
    )
    assert "sethc.exe" in finding.title
    assert finding.target.startswith("HKLM\\")


def test_service_start_values():
    key = HKLM + "SYSTEM\\CurrentControlSet\\Services\\WinDefend"
    assert value_finding(key, "Start", "set", 4).risk == "critical"
    assert (
        value_finding(HKLM + "SYSTEM\\CurrentControlSet\\Services\\SysMain", "Start", "set", 4).risk
        == "medium"
    )
    assert (
        value_finding(HKLM + "SYSTEM\\CurrentControlSet\\Services\\SysMain", "Start", "set", 3).risk == "low"
    )
    assert service_start_finding("wuauserv", 3, "x").risk == "medium"
    assert service_start_finding("Spooler", 2, "x").risk == "info"


def test_deletes():
    assert (
        value_finding(
            HKLM + "SOFTWARE\\Policies\\Microsoft\\Windows Defender", "DisableAntiSpyware", "delete", None
        ).risk
        == "info"
    )
    assert value_finding("HKEY_CURRENT_USER\\Software\\X", "Y", "delete", None).risk == "info"
    assert value_finding(HKLM + "SOFTWARE\\X", "Y", "delete", None).risk == "low"
    assert key_finding(HKLM + "SYSTEM\\CurrentControlSet\\Services\\WinDefend", "delete").risk == "critical"
    assert key_finding(HKLM + "SYSTEM\\CurrentControlSet\\Services\\Foo", "delete").risk == "high"
    assert key_finding(HKLM + "SOFTWARE\\Policies\\Microsoft\\Edge", "delete").risk == "info"
    assert key_finding("HKEY_CURRENT_USER\\Software\\Foo", "delete").risk == "low"


def test_canonical():
    assert (
        canonical("HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet002\\Services")
        == "HKEY_LOCAL_MACHINE\\SYSTEM\\CURRENTCONTROLSET\\SERVICES"
    )
    assert canonical("HKEY_LOCAL_MACHINE\\Software\\Wow6432Node\\X") == "HKEY_LOCAL_MACHINE\\SOFTWARE\\X"
