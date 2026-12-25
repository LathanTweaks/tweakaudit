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


def test_windows_real_desktop_scan(tmp_path):
    import sys
    import time
    import tkinter as tk

    from tweakaudit.gui import Desktop

    if sys.platform != "win32":
        pytest.skip("Windows graphical smoke test")
    source = tmp_path / "sample.cmd"
    source.write_text("netsh advfirewall set allprofiles state off", encoding="utf-8")
    root = tk.Tk()
    try:
        app = Desktop(root)
        root.update()
        assert root.winfo_ismapped()
        app.add([str(source)])
        app.scan_button.invoke()
        deadline = time.monotonic() + 10
        while app.busy and time.monotonic() < deadline:
            root.update()
            time.sleep(0.03)
        root.update()
        assert not app.busy and app.reports
        assert "CRITICAL" in app.report.get("1.0", "end")
        assert "CRITICAL" in app.status.get()
        assert app.export_buttons[0].cget("state") == "normal"
        assert source.read_text(encoding="utf-8") == "netsh advfirewall set allprofiles state off"
        extra = tmp_path / "other.cmd"
        extra.write_text("echo harmless", encoding="utf-8")
        app.add([str(extra)])
        assert not app.reports and app.report.get("1.0", "end").strip() == ""
        assert app.export_buttons[0].cget("state") == "disabled"
        assert app.undo_button.cget("state") == "disabled"
        app.scan()
        app.clear()  # simulate a changed selection before background completion
        deadline = time.monotonic() + 10
        while app.busy and time.monotonic() < deadline:
            root.update()
            time.sleep(0.03)
        assert not app.busy and not app.reports
        assert app.export_buttons[0].cget("state") == "disabled"
    finally:
        root.destroy()
