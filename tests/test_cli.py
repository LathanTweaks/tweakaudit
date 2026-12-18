import json
import sys
from pathlib import Path

import pytest

from tweakaudit import __version__
from tweakaudit.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


def test_scan_text(capsys):
    assert main(["scan", str(FIXTURES)]) == 0
    out = capsys.readouterr().out
    assert "Turns off Windows Firewall" in out
    assert "Highest risk: CRITICAL" in out
    assert "never runs them" in out
    assert "tweakaudit undo" in out


def test_info_is_hidden_unless_all(capsys):
    main(["scan", str(FIXTURES / "sample-tweaks.reg")])
    assert "MouseSpeed" not in capsys.readouterr().out
    main(["scan", "--all", str(FIXTURES / "sample-tweaks.reg")])
    assert "MouseSpeed" in capsys.readouterr().out


def test_fail_on(capsys):
    assert main(["scan", "--fail-on", "critical", str(FIXTURES)]) == 1
    capsys.readouterr()


def test_fail_on_not_reached(tmp_path, capsys):
    script = tmp_path / "ok.ps1"
    script.write_text("powercfg -h off\n")
    assert main(["scan", "--fail-on", "medium", str(script)]) == 0
    assert "LOW" in capsys.readouterr().out


def test_json_and_sarif(tmp_path, capsys):
    sarif = tmp_path / "out.sarif"
    assert main(["scan", "--json", "--sarif", str(sarif), str(FIXTURES)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["tool"] == "tweakaudit"
    assert data["summary"]["highest"] == "critical"
    assert sum(len(f["findings"]) for f in data["files"]) == sum(data["summary"]["counts"].values())
    log = json.loads(sarif.read_text(encoding="utf-8"))
    assert log["version"] == "2.1.0"
    run = log["runs"][0]
    rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert all(result["ruleId"] in rule_ids for result in run["results"])
    assert {result["level"] for result in run["results"]} <= {"error", "warning", "note"}
    assert all(
        "\\" not in r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run["results"]
    )


def test_errors(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "missing.reg")]) == 2
    (tmp_path / "notes.txt").write_text("x")
    assert main(["scan", str(tmp_path)]) == 2
    bad = tmp_path / "bad.reg"
    bad.write_text("nope")
    assert main(["scan", str(bad)]) == 2
    assert "could not read it" in capsys.readouterr().out


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert __version__ in capsys.readouterr().out


def test_undo_refuses_to_overwrite(tmp_path, capsys):
    tweak = tmp_path / "t.reg"
    tweak.write_text("Windows Registry Editor Version 5.00\n")
    (tmp_path / "t.undo.reg").write_text("keep me")
    assert main(["undo", str(tweak)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert main(["undo", str(tweak), "-o", str(tweak)]) == 2


@pytest.mark.skipif(sys.platform == "win32", reason="checks the message shown on other systems")
def test_undo_outside_windows(tmp_path, capsys):
    tweak = tmp_path / "t.reg"
    tweak.write_text("Windows Registry Editor Version 5.00\n")
    assert main(["undo", str(tweak)]) == 2
    assert "only works on Windows" in capsys.readouterr().err
    assert not (tmp_path / "t.undo.reg").exists()


@pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows registry")
def test_undo_on_windows(tmp_path, capsys):
    tweak = tmp_path / "t.reg"
    tweak.write_text(
        'Windows Registry Editor Version 5.00\n\n[HKEY_CURRENT_USER\\Software\\TweakAuditCliTest\\Missing]\n"A"=dword:1\n'
    )
    assert main(["undo", str(tweak)]) == 0
    text = (tmp_path / "t.undo.reg").read_bytes().decode("utf-16")
    assert "[-HKEY_CURRENT_USER\\Software\\TweakAuditCliTest]" in text


def test_unsupported_file_does_not_get_a_clean_scan(tmp_path, capsys):
    source = tmp_path / "notes.txt"
    source.write_text("This is not a supported input.", encoding="utf-8")
    assert main(["scan", str(source)]) == 2
    out = capsys.readouterr().out
    assert "unsupported file type" in out
    assert "Scan incomplete: 1 of 1 files could not be checked." in out
    assert "nothing found" not in out


def test_partial_scan_preserves_findings_and_marks_both_exports(tmp_path, capsys):
    invalid = tmp_path / "broken.reg"
    invalid.write_text("Not a Registry Editor export", encoding="utf-8")
    sarif = tmp_path / "report.sarif"
    valid = FIXTURES / "sample-tweaks.bat"
    assert main(["scan", "--json", "--sarif", str(sarif), str(valid), str(invalid)]) == 2

    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["scan_complete"] is False
    assert data["summary"]["files_checked"] == data["summary"]["files_failed"] == 1
    assert data["summary"]["highest"] == "critical"
    assert data["files"][0]["findings"]
    assert data["files"][1]["error"]
    assert "does not prove" in data["limits"]

    run = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]
    assert run["results"]
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is False
    (notification,) = invocation["toolExecutionNotifications"]
    assert notification["message"]["text"] == data["files"][1]["error"]
    assert notification["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith("/broken.reg")

    assert main(["scan", "--json", "--fail-on", "critical", str(valid)]) == 1
    successful = json.loads(capsys.readouterr().out)
    assert successful["summary"]["scan_complete"] is True
    assert successful["summary"]["files_failed"] == 0
