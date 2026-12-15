"""Read and write Windows registry files (.reg) as exported by regedit.

The parser understands both formats regedit has used:

* ``Windows Registry Editor Version 5.00`` (usually UTF-16LE with a BOM)
* ``REGEDIT4`` (ANSI)

Values are returned with the same Python types that the standard ``winreg``
module uses, so a value read from the live registry and a value read from a
file compare equal:

==========================  ==================
Registry type               Python type
==========================  ==================
REG_SZ, REG_EXPAND_SZ       ``str``
REG_DWORD, REG_QWORD        ``int``
REG_MULTI_SZ                ``list[str]``
everything else             ``bytes``
==========================  ==================
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Literal, TypeAlias

# Registry value types, numbered as in winnt.h (and the winreg module).
REG_NONE = 0
REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_DWORD_BIG_ENDIAN = 5
REG_MULTI_SZ = 7
REG_QWORD = 11

TYPE_NAMES = {
    REG_NONE: "REG_NONE",
    REG_SZ: "REG_SZ",
    REG_EXPAND_SZ: "REG_EXPAND_SZ",
    REG_BINARY: "REG_BINARY",
    REG_DWORD: "REG_DWORD",
    REG_DWORD_BIG_ENDIAN: "REG_DWORD_BIG_ENDIAN",
    REG_MULTI_SZ: "REG_MULTI_SZ",
    REG_QWORD: "REG_QWORD",
}

ValueData: TypeAlias = str | int | list[str] | bytes

ROOTS = {
    "HKEY_LOCAL_MACHINE": "HKEY_LOCAL_MACHINE",
    "HKLM": "HKEY_LOCAL_MACHINE",
    "HKEY_CURRENT_USER": "HKEY_CURRENT_USER",
    "HKCU": "HKEY_CURRENT_USER",
    "HKEY_CLASSES_ROOT": "HKEY_CLASSES_ROOT",
    "HKCR": "HKEY_CLASSES_ROOT",
    "HKEY_USERS": "HKEY_USERS",
    "HKU": "HKEY_USERS",
    "HKEY_CURRENT_CONFIG": "HKEY_CURRENT_CONFIG",
    "HKCC": "HKEY_CURRENT_CONFIG",
}

SHORT_ROOTS = {
    "HKEY_LOCAL_MACHINE": "HKLM",
    "HKEY_CURRENT_USER": "HKCU",
    "HKEY_CLASSES_ROOT": "HKCR",
    "HKEY_USERS": "HKU",
    "HKEY_CURRENT_CONFIG": "HKCC",
}

HEADER_V5 = "Windows Registry Editor Version 5.00"
HEADER_V4 = "REGEDIT4"


class RegFileError(ValueError):
    """A .reg file could not be parsed."""

    def __init__(self, message: str, line: int | None = None) -> None:
        self.line = line
        super().__init__(f"line {line}: {message}" if line else message)


def normalize_key(path: str) -> str:
    """Return ``path`` with a full root name, single backslashes and no trailing slash.

    ``HKLM\\Software\\X`` becomes ``HKEY_LOCAL_MACHINE\\Software\\X``. Case is kept,
    because the undo file should look like what the user wrote. Raises
    :class:`RegFileError` when the root is not a registry hive.
    """
    cleaned = path.strip().strip('"').replace("/", "\\")
    cleaned = re.sub(r"\\+", r"\\", cleaned).strip("\\")
    if cleaned.lower().startswith("registry::"):
        cleaned = cleaned[len("registry::") :]
    root, _, rest = cleaned.partition("\\")
    root = root.rstrip(":").upper()
    if root not in ROOTS:
        raise RegFileError(f"not a registry key: {path!r}")
    full = ROOTS[root]
    return f"{full}\\{rest}" if rest else full


def short_key(path: str) -> str:
    """Abbreviate the root of a normalized key for display (``HKLM\\...``)."""
    root, sep, rest = path.partition("\\")
    return SHORT_ROOTS.get(root, root) + sep + rest


@dataclass(frozen=True)
class KeyOp:
    """``[key]`` (create) or ``[-key]`` (delete the key and everything under it)."""

    key: str
    action: Literal["create", "delete"]
    line: int = 0


@dataclass(frozen=True)
class ValueOp:
    """``"name"=data`` (set) or ``"name"=-`` (delete). ``name`` is ``""`` for the default value."""

    key: str
    name: str
    action: Literal["set", "delete"]
    type: int | None = None
    data: ValueData | None = None
    line: int = 0


Op: TypeAlias = KeyOp | ValueOp


@dataclass
class RegFile:
    """The operations in a .reg file, in file order."""

    header: str
    ops: list[Op] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Reading


def decode_bytes(raw: bytes) -> str:
    """Decode a .reg file. regedit writes UTF-16LE with a BOM; REGEDIT4 files are ANSI."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def _logical_lines(text: str) -> Iterable[tuple[int, str]]:
    """Join lines that end in a backslash (used for long hex values)."""
    buffer = ""
    start = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip()
        if not buffer:
            start = number
            stripped = line.lstrip()
        else:
            stripped = line.strip()
        if stripped.endswith("\\") and not stripped.startswith(("[", ";")):
            buffer += stripped[:-1]
            continue
        yield start, buffer + stripped
        buffer = ""
    if buffer:
        yield start, buffer


def _read_quoted(text: str, line: int) -> tuple[str, str]:
    """Read a "quoted" string with \\\\ and \\" escapes. Returns (value, rest)."""
    if not text.startswith('"'):
        raise RegFileError("expected a quoted string", line)
    out: list[str] = []
    i = 1
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text):
            out.append(text[i + 1])
            i += 2
            continue
        if char == '"':
            return "".join(out), text[i + 1 :]
        out.append(char)
        i += 1
    raise RegFileError("string is missing its closing quote", line)


def _hex_bytes(text: str, line: int) -> bytes:
    cleaned = text.replace(" ", "").replace("\t", "").rstrip(",")
    if not cleaned:
        return b""
    try:
        return bytes(int(part, 16) for part in cleaned.split(","))
    except ValueError as exc:
        raise RegFileError(f"bad hex data: {text[:40]!r}", line) from exc


def _utf16_strings(data: bytes) -> list[str]:
    if len(data) % 2:
        data = data[:-1]
    return data.decode("utf-16-le", errors="replace").split("\x00")


def decode_typed(value_type: int, data: bytes) -> ValueData:
    """Turn raw registry bytes into the Python value winreg would return."""
    if value_type in (REG_SZ, REG_EXPAND_SZ):
        return _utf16_strings(data)[0]
    if value_type == REG_MULTI_SZ:
        parts = _utf16_strings(data)
        while parts and parts[-1] == "":
            parts.pop()
        return parts
    if value_type == REG_DWORD and len(data) == 4:
        return int.from_bytes(data, "little")
    if value_type == REG_QWORD and len(data) == 8:
        return int.from_bytes(data, "little")
    return data


def _parse_data(text: str, line: int) -> tuple[int, ValueData]:
    if text.startswith('"'):
        value, rest = _read_quoted(text, line)
        if rest.strip() and not rest.strip().startswith(";"):
            raise RegFileError(f"unexpected text after string: {rest.strip()[:30]!r}", line)
        return REG_SZ, value
    lowered = text.lower()
    if lowered.startswith("dword:"):
        digits = text[6:].split(";", 1)[0].strip()
        if not re.fullmatch(r"[0-9a-fA-F]{1,8}", digits):
            raise RegFileError(f"bad dword: {digits!r}", line)
        return REG_DWORD, int(digits, 16)
    match = re.match(r"hex(?:\(([0-9a-fA-F]+)\))?:(.*)$", text, re.IGNORECASE)
    if match:
        value_type = int(match.group(1), 16) if match.group(1) else REG_BINARY
        return value_type, decode_typed(value_type, _hex_bytes(match.group(2), line))
    raise RegFileError(f"unknown value format: {text[:40]!r}", line)


def parse(text: str) -> RegFile:
    """Parse the text of a .reg file. Raises :class:`RegFileError` on bad input."""
    lines = iter(_logical_lines(text.lstrip("﻿")))
    header = ""
    for number, line in lines:
        if not line:
            continue
        if line in (HEADER_V5, HEADER_V4):
            header = line
            break
        raise RegFileError("not a .reg file: the first line must be a regedit header", number)
    if not header:
        raise RegFileError("not a .reg file: it is empty")

    result = RegFile(header=header)
    current: str | None = None
    for number, line in lines:
        if not line or line.startswith(";"):
            continue
        if line.startswith("["):
            if not line.endswith("]"):
                raise RegFileError("key line is missing its closing ]", number)
            inner = line[1:-1]
            if inner.startswith("-"):
                result.ops.append(KeyOp(normalize_key(inner[1:]), "delete", number))
                current = None
            else:
                current = normalize_key(inner)
                result.ops.append(KeyOp(current, "create", number))
            continue
        if current is None:
            raise RegFileError("value line before any [key] line", number)
        if line.startswith("@="):
            name, rest = "", line[1:]
        else:
            name, rest = _read_quoted(line, number)
        rest = rest.lstrip()
        if not rest.startswith("="):
            raise RegFileError("expected = after the value name", number)
        rest = rest[1:].strip()
        if rest == "-":
            result.ops.append(ValueOp(current, name, "delete", line=number))
            continue
        value_type, data = _parse_data(rest, number)
        result.ops.append(ValueOp(current, name, "set", value_type, data, number))
    return result


def parse_bytes(raw: bytes) -> RegFile:
    return parse(decode_bytes(raw))


# ---------------------------------------------------------------------------
# Writing


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def encode_typed(value_type: int, data: ValueData) -> bytes:
    """Turn a winreg-style value into the raw bytes regedit stores."""
    if isinstance(data, bytes):
        return data
    if isinstance(data, list):
        return "".join(f"{item}\x00" for item in data).encode("utf-16-le") + b"\x00\x00"
    if isinstance(data, str):
        return (data + "\x00").encode("utf-16-le")
    size = 8 if value_type == REG_QWORD else 4
    order: Literal["big", "little"] = "big" if value_type == REG_DWORD_BIG_ENDIAN else "little"
    return int(data).to_bytes(size, order)


def _hex_lines(prefix: str, data: bytes) -> str:
    """Format hex the way regedit does: about 80 characters a line, then ``\\``."""
    parts = [f"{byte:02x}" for byte in data]
    if not parts:
        return prefix
    lines: list[str] = []
    current = prefix
    for index, part in enumerate(parts):
        piece = part + ("," if index < len(parts) - 1 else "")
        if len(current) + len(piece) > 77:
            lines.append(current + "\\")
            current = "  "
        current += piece
    lines.append(current)
    return "\r\n".join(lines)


def format_value(name: str, value_type: int | None, data: ValueData | None) -> str:
    """One ``"name"=data`` line (possibly wrapped). ``data=None`` writes a delete."""
    left = "@" if name == "" else f'"{_escape(name)}"'
    if data is None or value_type is None:
        return f"{left}=-"
    if value_type == REG_SZ and isinstance(data, str) and not re.search(r"[\r\n\x00]", data):
        return f'{left}="{_escape(data)}"'
    if value_type == REG_DWORD and isinstance(data, int) and 0 <= data <= 0xFFFFFFFF:
        return f"{left}=dword:{data:08x}"
    tag = "hex:" if value_type == REG_BINARY else f"hex({value_type:x}):"
    return _hex_lines(f"{left}={tag}", encode_typed(value_type, data))


def dump(ops: Iterable[Op], comments: Iterable[str] = ()) -> str:
    """Write operations as version 5 .reg text with CRLF line endings."""
    out = [HEADER_V5, ""]
    for comment in comments:
        out.append(f"; {comment}")
    if out[-1] != "":
        out.append("")
    current: str | None = None
    for op in ops:
        if isinstance(op, KeyOp):
            if op.action == "delete":
                out.extend([f"[-{op.key}]", ""])
                current = None
            else:
                out.append(f"[{op.key}]")
                current = op.key
            continue
        if op.key != current:
            if out[-1] != "":
                out.append("")
            out.append(f"[{op.key}]")
            current = op.key
        out.append(format_value(op.name, op.type, op.data if op.action == "set" else None))
    while out and out[-1] == "":
        out.pop()
    return "\r\n".join(out) + "\r\n\r\n"


def dump_bytes(ops: Iterable[Op], comments: Iterable[str] = ()) -> bytes:
    """Version 5 .reg file bytes, UTF-16LE with a BOM, as regedit writes them."""
    return b"\xff\xfe" + dump(ops, comments).encode("utf-16-le")


def describe_data(value_type: int | None, data: ValueData | None) -> str:
    """Short human text for a value, e.g. ``1 (REG_DWORD)``."""
    if data is None or value_type is None:
        return "(deleted)"
    name = TYPE_NAMES.get(value_type, f"type {value_type}")
    if isinstance(data, bytes):
        shown = data[:16].hex(" ") + (" ..." if len(data) > 16 else "")
    elif isinstance(data, list):
        shown = ", ".join(repr(item) for item in data)
    elif isinstance(data, str):
        shown = repr(data)
    else:
        shown = str(data)
    return f"{shown} ({name})"
