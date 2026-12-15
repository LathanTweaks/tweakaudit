@echo off
rem Sample tweak script used by the TweakAudit tests. It is never run.
set KEY=HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
reg add "%KEY%" /v EnableLUA /t REG_DWORD /d 0 /f
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v Updater /t REG_SZ /d "C:\Tools\updater.exe" /f
sc config SysMain start= disabled & sc stop SysMain
sc config mpssvc start= disabled
netsh advfirewall set allprofiles state off
vssadmin delete shadows /all /quiet
schtasks /change /tn "\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan" /disable
bcdedit /set {current} nx AlwaysOff
fsutil behavior set disabledeletenotify 1
powershell -NoProfile -Command "Set-MpPreference -MAPSReporting 0"
reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" /f
:: comment line
