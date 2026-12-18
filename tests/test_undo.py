import subprocess
import sys
import uuid

import pytest

from tweakaudit import cli, regfile
from tweakaudit.regfile import KeyOp, ValueOp
from tweakaudit.undo import MemoryRegistry, UndoError, WindowsRegistry, build_undo, undo_comments

BASE = "HKEY_CURRENT_USER\\Software\\TweakAuditTest"
V5 = "Windows Registry Editor Version 5.00\r\n\r\n"


def starting_registry():
    registry = MemoryRegistry()
    registry.set(BASE, "Keep", regfile.REG_DWORD, 7)
    registry.set(BASE, "Changed", regfile.REG_SZ, "before")
    registry.set(BASE, "Removed", regfile.REG_MULTI_SZ, ["a", "b"])
    registry.set(BASE + "\\Doomed", "Inside", regfile.REG_BINARY, b"\x01\x02")
    registry.set(BASE + "\\Doomed\\Deeper", "", regfile.REG_EXPAND_SZ, "%TEMP%")
    registry.set(BASE + "\\Doomed\\Empty", "X", regfile.REG_QWORD, 2**33)
    return registry


TWEAK = (
    V5
    + f"[{BASE}]\r\n"
    + '"Changed"="after"\r\n'
    + '"Removed"=-\r\n'
    + '"Brand New"=dword:00000001\r\n'
    + f"[{BASE}\\New\\Nested]\r\n"
    + '"A"=hex:ff\r\n'
    + f"[-{BASE}\\Doomed]\r\n"
    + f"[{BASE}\\Doomed]\r\n"
    + '"Replaced"="yes"\r\n'
    + f"[-{BASE}\\NeverExisted]\r\n"
)


def test_undo_restores_everything():
    registry = starting_registry()
    before = registry.snapshot()
    tweak = regfile.parse(TWEAK)
    undo = build_undo(tweak.ops, registry)

    registry.apply(tweak)
    assert registry.snapshot() != before
    # Write and read the undo file, as a user would, before applying it.
    registry.apply(regfile.parse_bytes(regfile.dump_bytes(undo, undo_comments("tweak.reg"))))
    assert registry.snapshot() == before


def test_undo_removes_new_keys_from_the_highest_new_level():
    registry = starting_registry()
    undo = build_undo(regfile.parse(TWEAK).ops, registry)
    assert KeyOp(BASE + "\\New", "delete") in undo
    assert ValueOp(BASE, "Brand New", "delete") in undo
    assert ValueOp(BASE, "Changed", "set", regfile.REG_SZ, "before") in undo
    assert not any(op.key.endswith("NeverExisted") for op in undo)


def test_undo_with_a_value_set_twice_uses_the_original():
    registry = starting_registry()
    tweak = regfile.parse(V5 + f"[{BASE}]\r\n" + '"Keep"=dword:1\r\n"Keep"=dword:2\r\n')
    undo = build_undo(tweak.ops, registry)
    assert undo == [ValueOp(BASE, "Keep", "set", regfile.REG_DWORD, 7)]


def test_comments_name_the_file():
    lines = undo_comments("gaming.reg")
    assert "TweakAudit" in lines[0]
    assert lines[1] == "for gaming.reg"


@pytest.mark.skipif(sys.platform == "win32", reason="checks the message shown on other systems")
def test_live_registry_needs_windows():
    with pytest.raises(UndoError, match="only works on Windows"):
        WindowsRegistry()


@pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows registry")
def test_round_trip_through_the_real_registry(tmp_path):
    """Apply a tweak and its undo file with reg.exe, under a throwaway HKCU key."""
    import winreg

    root = f"Software\\TweakAuditTest-{uuid.uuid4().hex[:8]}"
    full = f"HKEY_CURRENT_USER\\{root}"
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, root) as key:
        winreg.SetValueEx(key, "Keep", 0, winreg.REG_DWORD, 7)
        winreg.SetValueEx(key, "Changed", 0, winreg.REG_SZ, "before")
        winreg.SetValueEx(key, "List", 0, winreg.REG_MULTI_SZ, ["a", "b"])
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, root + "\\Doomed") as key:
        winreg.SetValueEx(key, "Bin", 0, winreg.REG_BINARY, b"\x00\x01")
    try:
        reader = WindowsRegistry()

        def state():
            out = {}
            stack = [full]
            while stack:
                current = stack.pop()
                out[current.upper()] = sorted(
                    (name.upper(), kind, repr(data)) for name, kind, data in reader.values(current)
                )
                stack.extend(f"{current}\\{child}" for child in reader.subkeys(current))
            return out

        before = state()
        tweak_text = (
            V5
            + f"[{full}]\r\n"
            + '"Changed"="after"\r\n"List"=-\r\n"New"=dword:00000001\r\n'
            + f"[{full}\\Added\\Deep]\r\n"
            + '"X"=hex(b):01,00,00,00,00,00,00,00\r\n'
            + f"[-{full}\\Doomed]\r\n"
        )
        tweak_file = tmp_path / "tweak.reg"
        tweak_file.write_bytes(b"\xff\xfe" + tweak_text.encode("utf-16-le"))
        undo_file = tmp_path / "tweak.undo.reg"
        ops = build_undo(regfile.parse(tweak_text).ops, reader)
        undo_file.write_bytes(regfile.dump_bytes(ops, undo_comments("tweak.reg")))

        subprocess.run(["reg", "import", str(tweak_file)], check=True, capture_output=True)
        assert state() != before
        subprocess.run(["reg", "import", str(undo_file)], check=True, capture_output=True)
        assert state() == before
    finally:
        subprocess.run(["reg", "delete", full, "/f"], capture_output=True)


@pytest.mark.parametrize("failure_at", ["values", "subkeys"])
def test_undo_cli_does_not_write_partial_registry_backup(tmp_path, monkeypatch, capsys, failure_at):
    class FakeWinreg:
        @staticmethod
        def EnumValue(handle, index):
            if index == 0:
                return "Saved", "example", regfile.REG_SZ
            error = OSError("registry read failed")
            error.winerror = 5 if failure_at == "values" else 259
            raise error

        @staticmethod
        def EnumKey(handle, index):
            error = OSError("registry read failed")
            error.winerror = 5
            raise error

    class Handle:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def Close(self):
            pass

    reader = WindowsRegistry.__new__(WindowsRegistry)
    reader._winreg = FakeWinreg()
    monkeypatch.setattr(reader, "_open", lambda key: Handle())
    monkeypatch.setattr(cli, "WindowsRegistry", lambda: reader)

    tweak = tmp_path / "tweak.reg"
    tweak.write_text(V5 + f"[-{BASE}]\r\n", encoding="utf-8")
    for existing in (False, True):
        output = tmp_path / "undo.reg"
        if existing:
            output.write_bytes(b"keep existing backup")
        assert cli.main(["undo", str(tweak), "-o", str(output), "--force"]) == cli.EXIT_ERROR
        result = capsys.readouterr()
        assert "Could not finish reading" in result.err
        assert BASE in result.err
        assert "Wrote" not in result.out
        if existing:
            assert output.read_bytes() == b"keep existing backup"
        else:
            assert not output.exists()
