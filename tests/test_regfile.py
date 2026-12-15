import pytest

from tweakaudit import regfile
from tweakaudit.regfile import KeyOp, RegFileError, ValueOp

V5 = "Windows Registry Editor Version 5.00\r\n\r\n"


def test_parses_utf16_file_with_bom():
    text = V5 + '[HKEY_CURRENT_USER\\Software\\Demo]\r\n"Name"="value"\r\n'
    parsed = regfile.parse_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
    assert parsed.header == regfile.HEADER_V5
    assert parsed.ops == [
        KeyOp("HKEY_CURRENT_USER\\Software\\Demo", "create", 3),
        ValueOp("HKEY_CURRENT_USER\\Software\\Demo", "Name", "set", regfile.REG_SZ, "value", 4),
    ]


def test_parses_regedit4_ansi():
    raw = 'REGEDIT4\r\n\r\n[HKEY_CURRENT_USER\\Demo]\r\n"Caf\xe9"=dword:0000000a\r\n'.encode("cp1252")
    op = regfile.parse_bytes(raw).ops[1]
    assert isinstance(op, ValueOp)
    assert (op.name, op.type, op.data) == ("Caf\xe9", regfile.REG_DWORD, 10)


def test_value_types_and_continuation_lines():
    text = (
        V5
        + "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Demo]\n"
        + '@="default"\n'
        + '"Path"=hex(2):25,00,53,00,79,00,73,00,00,00\n'
        + '"List"=hex(7):61,00,00,00,62,00,\\\n'
        + "  00,00,00,00\n"
        + '"Big"=hex(b):01,00,00,00,00,00,00,00\n'
        + '"Blob"=hex:de,ad,be,ef\n'
        + '"Quote\\"d"="C:\\\\Temp\\\\"\n'
        + '"Gone"=-\n'
    )
    ops = [op for op in regfile.parse(text).ops if isinstance(op, ValueOp)]
    assert [(op.name, op.type, op.data) for op in ops] == [
        ("", regfile.REG_SZ, "default"),
        ("Path", regfile.REG_EXPAND_SZ, "%Sys"),
        ("List", regfile.REG_MULTI_SZ, ["a", "b"]),
        ("Big", regfile.REG_QWORD, 1),
        ("Blob", regfile.REG_BINARY, b"\xde\xad\xbe\xef"),
        ('Quote"d', regfile.REG_SZ, "C:\\Temp\\"),
        ("Gone", None, None),
    ]
    assert ops[-1].action == "delete"
    assert ops[2].line == 6


def test_key_delete_and_comments():
    text = V5 + "; a comment ending in a backslash \\\n[-HKEY_CURRENT_USER\\Software\\Old]\n"
    assert regfile.parse(text).ops == [KeyOp("HKEY_CURRENT_USER\\Software\\Old", "delete", 4)]


@pytest.mark.parametrize(
    ("text", "message", "line"),
    [
        ("", "empty", None),
        ("hello\n", "regedit header", 1),
        (V5 + "[HKEY_CURRENT_USER\\X\n", "closing ]", 3),
        (V5 + '"A"="b"\n', "before any [key]", 3),
        (V5 + "[HKEY_CURRENT_USER\\X]\n" + '"A"=dword:xyz\n', "bad dword", 4),
        (V5 + "[HKEY_CURRENT_USER\\X]\n" + '"A"="open\n', "closing quote", 4),
        (V5 + "[HKEY_CURRENT_USER\\X]\n" + '"A"=hex:zz\n', "bad hex", 4),
        (V5 + "[HKEY_CURRENT_USER\\X]\n" + '"A"=wat\n', "unknown value format", 4),
        (V5 + "[NOT_A_HIVE\\X]\n", "not a registry key", None),
    ],
)
def test_errors_name_the_line(text, message, line):
    with pytest.raises(RegFileError) as error:
        regfile.parse(text)
    assert message in str(error.value)
    if line:
        assert error.value.line == line


def test_normalize_key():
    assert regfile.normalize_key("HKLM\\Software\\X\\") == "HKEY_LOCAL_MACHINE\\Software\\X"
    assert regfile.normalize_key("hkcu:/Software//X") == "HKEY_CURRENT_USER\\Software\\X"
    assert regfile.normalize_key("Registry::HKEY_USERS\\S-1") == "HKEY_USERS\\S-1"
    assert regfile.short_key("HKEY_LOCAL_MACHINE\\A") == "HKLM\\A"
    with pytest.raises(RegFileError):
        regfile.normalize_key("C:\\Windows")


SAMPLES = [
    ("", regfile.REG_SZ, "plain"),
    ('Esc\\aped"', regfile.REG_SZ, 'back\\slash "quote"'),
    ("Lines", regfile.REG_SZ, "two\nlines"),
    ("D", regfile.REG_DWORD, 0xFFFFFFFF),
    ("Q", regfile.REG_QWORD, 2**40 + 5),
    ("E", regfile.REG_EXPAND_SZ, "%SystemRoot%\\x"),
    ("M", regfile.REG_MULTI_SZ, ["one", "two", "three"]),
    ("Empty list", regfile.REG_MULTI_SZ, []),
    ("B", regfile.REG_BINARY, bytes(range(200))),
    ("N", regfile.REG_NONE, b""),
    ("BE", regfile.REG_DWORD_BIG_ENDIAN, b"\x00\x00\x00\x01"),
]


def test_dump_then_parse_gives_the_same_values():
    key = "HKEY_CURRENT_USER\\Software\\TweakAudit Round Trip"
    ops = [ValueOp(key, name, "set", value_type, data) for name, value_type, data in SAMPLES]
    ops.append(ValueOp(key, "Removed", "delete"))
    ops.append(KeyOp(key + "\\Gone", "delete"))
    raw = regfile.dump_bytes(ops, ["made by a test"])
    assert raw.startswith(b"\xff\xfe")
    back = regfile.parse_bytes(raw).ops
    values = [(op.name, op.type, op.data, op.action) for op in back if isinstance(op, ValueOp)]
    assert values == [(n, t, d, "set") for n, t, d in SAMPLES] + [("Removed", None, None, "delete")]
    assert back[-1] == KeyOp(key + "\\Gone", "delete", back[-1].line)


def test_long_hex_wraps_like_regedit():
    line = regfile.format_value("Blob", regfile.REG_BINARY, bytes(100))
    rows = line.split("\r\n")
    assert len(rows) > 1
    assert all(len(row) <= 80 for row in rows)
    assert all(row.endswith("\\") for row in rows[:-1])


def test_describe_data():
    assert regfile.describe_data(regfile.REG_DWORD, 1) == "1 (REG_DWORD)"
    assert regfile.describe_data(None, None) == "(deleted)"
    assert "..." in regfile.describe_data(regfile.REG_BINARY, bytes(20))
