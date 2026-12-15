# Rules

Every finding has a rule id. You can use it in SARIF results, issue reports and
pull requests. Where a risk depends on what is changed, both levels are shown.

Risk levels:

| Level | Meaning |
| --- | --- |
| critical | Switches off a core Windows protection, destroys recovery data, or runs code that cannot be checked. |
| high | Weakens security or makes Windows hard to repair. |
| medium | Changes system behaviour in a way worth understanding first. |
| low | Common tweak with a limited, usually reversible effect. |
| info | Account-level or cosmetic change. Hidden unless you pass `--all`. |

## Microsoft Defender

| Rule | Risk | Flags |
| --- | --- | --- |
| `defender-off` | critical | Policy that tries to turn off Defender Antivirus |
| `defender-realtime-off` | critical | Real-time protection turned off (policy or `Set-MpPreference`) |
| `defender-protection-part-off` | high | Behaviour monitoring, script scanning or another part of real-time protection turned off |
| `defender-cloud-off` | medium | Cloud protection (MAPS) turned off |
| `defender-samples-off` | low | Automatic sample submission turned off |
| `defender-feature-off` | medium | Network protection, Controlled folder access or PUA protection turned off |
| `defender-exclusion` | high | Folder, process, extension or address excluded from scanning |
| `defender-tamper` | high | Attempt to change Tamper Protection |
| `defender-setting` | low | Other Defender preference changes |
| `security-app-removed` | critical | Windows Security app uninstalled |

## Account and sign-in protection

| Rule | Risk | Flags |
| --- | --- | --- |
| `uac-off` | critical | User Account Control turned off |
| `uac-no-prompt` | high | Administrator elevation without a prompt |
| `uac-no-secure-desktop` | medium | UAC prompts moved off the secure desktop |
| `lsa-protection-off` | high | LSA protection turned off |
| `credential-guard-off` | high | Credential Guard turned off |
| `blank-password-network` | high | Network sign-in allowed for accounts with no password |
| `autologon` | high | Automatic sign-in at startup |
| `autologon-password` | critical | Windows password stored in plain text |
| `winlogon-shell` | high | Program started at sign-in replaced |

## Exploit and platform protection

| Rule | Risk | Flags |
| --- | --- | --- |
| `cpu-mitigations-off` | critical | Spectre and Meltdown protections turned off |
| `cpu-mitigations-changed` | high | Other changes to the CPU vulnerability settings |
| `vbs-off` | high | Virtualization-based security turned off (registry or boot setting) |
| `hvci-off` | high | Memory Integrity (HVCI) turned off |
| `hypervisor-off` | high | Windows hypervisor stopped from starting |
| `dep-off` | critical | Data Execution Prevention turned off for every program |
| `sehop-off` | high | SEHOP turned off |
| `exploit-protection-changed` | high | System-wide exploit protection bits changed in the registry |
| `exploit-protection-off` | critical / high | `Set-ProcessMitigation -Disable`, system-wide or for one program |
| `ifeo-mitigations` | high | Exploit protection changed for one program |
| `test-signing-on` | critical | Test-signed drivers allowed |
| `integrity-checks-off` | critical | Driver signature checks turned off |
| `kernel-debug-on` | high | Kernel debugging turned on |

## Network exposure

| Rule | Risk | Flags |
| --- | --- | --- |
| `firewall-off` | critical | Windows Firewall turned off |
| `firewall-rule` | medium | Firewall rule added |
| `smartscreen-off` | high | SmartScreen for apps and files turned off |
| `smartscreen-edge-off` | high | SmartScreen in Edge turned off |
| `rdp-on` | medium | Remote Desktop connections allowed |
| `rdp-nla-off` | high | Network Level Authentication for Remote Desktop turned off |
| `smb1-on` | high | SMBv1 turned on |
| `hosts-file` | medium | Hosts file edited |
| `network-tweak` | low | `netsh` TCP/IP stack settings changed |
| `tcp-ack` | low | TCP acknowledgement registry tweaks |

## Updates and recovery

| Rule | Risk | Flags |
| --- | --- | --- |
| `updates-off` | high | Automatic updates turned off |
| `updates-blocked` | high | Access to Windows Update blocked |
| `updates-deferred` | medium | Security updates delayed |
| `updates-permanent` | medium | `DISM /ResetBase`, which makes installed updates permanent |
| `system-restore-off` | high | System Restore turned off |
| `restore-points-deleted` | critical | Restore points and shadow copies deleted |
| `boot-recovery-off` | medium | Automatic repair at startup turned off |
| `event-log-cleared` | medium | Event log cleared |

## Services, tasks, apps and features

| Rule | Risk | Flags |
| --- | --- | --- |
| `security-service-off` | critical | Security or update service disabled |
| `security-service-manual` | medium | Security or update service set to manual |
| `service-off` | medium | Other service disabled |
| `service-start` | low / info | Service start type changed to manual or automatic |
| `service-stopped` | medium / low | Service stopped until the next restart |
| `service-removed` | critical / high | Service deleted (`sc delete` or its registry key deleted) |
| `task-off` | medium / low | Scheduled task turned off (medium for Defender and update tasks) |
| `task-removed` | medium | Scheduled task deleted |
| `apps-removed` | medium | Store app uninstalled for the current account |
| `apps-all-removed` | critical | Every Store app removed by a wildcard |
| `apps-deprovisioned` | high | App removed from the Windows image |
| `store-removed` | high | Microsoft Store removed |
| `app-uninstalled` | medium | Program uninstalled with winget |
| `feature-removed` | medium | Windows feature or capability turned off or removed |
| `package-removed` | high | Windows package removed with DISM |

## Files, code and boot

| Rule | Risk | Flags |
| --- | --- | --- |
| `remote-code` | critical | Code downloaded and run straight away |
| `download` | medium | File downloaded |
| `hidden-code` | high | Encoded PowerShell command |
| `execution-policy` | medium | PowerShell execution policy set to Bypass or Unrestricted |
| `system-files-deleted` | critical | Windows or Defender files deleted |
| `system-files-ownership` | high | Ownership of Windows files taken |
| `boot-timer` | medium | `disabledynamictick`, `useplatformclock`, `useplatformtick` or `tscsyncpolicy` |
| `boot-setting` | medium | Other boot configuration changes |
| `boot-setting-reset` | low | Boot setting reset to its default |
| `boot-entry-removed` | high | Boot entry deleted |
| `trim-off` | medium | TRIM for SSDs turned off |
| `hibernate-off` | low | Hibernation and Fast Startup turned off |

## Performance and other registry settings

| Rule | Risk | Flags |
| --- | --- | --- |
| `gpu-timeout` | medium | GPU driver recovery (TDR) changed |
| `gpu-scheduling` | low | Hardware-accelerated GPU scheduling changed |
| `multimedia-scheduler` | low | Multimedia scheduler (`SystemProfile`) changed |
| `cpu-scheduling` | low | `Win32PrioritySeparation` changed |
| `process-priority` | low | Per-program CPU or disk priority set |
| `page-file` | medium | Page file changed |
| `memory-tweak` | low | Other memory management values |
| `kernel-setting` | low | Other kernel values |
| `telemetry` | info | Diagnostic data level |
| `autostart` | medium | Program added to Run or RunOnce |
| `ifeo-debugger` | high | Program replaced through Image File Execution Options |
| `policy-set` | low | Other Windows policy set |
| `policy-removed` | info | Policy value removed |
| `policy-key-removed` | info | Group of policies removed |
| `value-set` | low / info | Other value set (low for machine-wide, info for your account) |
| `value-removed` | low / info | Value removed |
| `values-removed` | medium | Every value in a key removed (`reg delete /va`) |
| `key-removed` | medium / low | Key and everything under it deleted |
| `reg-import` | info | Another .reg file imported (scan it too) |
| `reg-bulk` | medium | `reg restore`, `reg load` or `reg copy` |
| `unresolved-registry` | info | Registry path that is only known when the script runs |
| `unresolved-path` | info | Any path that is only known when the script runs |
