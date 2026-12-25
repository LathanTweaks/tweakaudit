import pytest

from tweakaudit.cli import main
from tweakaudit.gui import export_report, scan_paths, summary


def test_desktop_scan_and_exports(tmp_path):
    script = tmp_path / "unsafe.cmd"
    script.write_text("netsh advfirewall set allprofiles state off", encoding="utf-8")
    reports = scan_paths([script])
    assert "CRITICAL" in summary(reports)
    target = tmp_path / "report.json"
    export_report(target, reports, "json")
    assert '"highest": "critical"' in target.read_text(encoding="utf-8")
    assert "firewall" in script.read_text(encoding="utf-8")


def test_partial_input_is_not_a_safety_claim(tmp_path):
    good = tmp_path / "ok.ps1"
    good.write_text("powercfg -h off", encoding="utf-8")
    invalid = tmp_path / "bad.reg"
    invalid.write_text("not a registry file", encoding="utf-8")
    reports = scan_paths([good, invalid])
    assert "1 checked" in summary(reports) and "1 failed" in summary(reports)


def test_no_scan_report_overwrites_input(tmp_path, capsys):
    script = tmp_path / "input.cmd"
    original = "netsh advfirewall set allprofiles state off"
    script.write_text(original, encoding="utf-8")
    reports = scan_paths([script])
    with pytest.raises(ValueError, match="cannot replace"):
        export_report(script, reports, "text")
    assert main(["scan", "--sarif", str(script), str(script)]) == 2
    assert "cannot replace" in capsys.readouterr().err
    assert script.read_text(encoding="utf-8") == original


def test_scan_requires_supported_files(tmp_path):
    with pytest.raises(ValueError, match=r"No \.reg"):
        scan_paths([tmp_path])
