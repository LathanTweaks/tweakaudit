"""Build an undo .reg file from the live registry, before a tweak is applied.

The undo file is worked out by reading (never writing) the registry:

* a value the tweak sets is written back with its current type and data,
  or deleted if it does not exist yet;
* a key the tweak creates is deleted again, from the highest level that does
  not exist yet;
* a key the tweak deletes is copied in full, so it can be recreated.

Importing the undo file after the tweak puts every value the tweak touched
back the way it was when the undo file was made.
"""

from __future__ import annotations

import importlib
import sys
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from typing import Any, Protocol

from . import __version__
from .regfile import KeyOp, Op, RegFile, ValueData, ValueOp


class UndoError(RuntimeError):
    """The registry could not be read."""


class RegistryReader(Protocol):
    def key_exists(self, key: str) -> bool: ...

    def get_value(self, key: str, name: str) -> tuple[int, ValueData] | None: ...

    def values(self, key: str) -> list[tuple[str, int, ValueData]]: ...

    def subkeys(self, key: str) -> list[str]: ...


def _under(key: str, parent: str) -> bool:
    key_upper, parent_upper = key.upper(), parent.upper()
    return key_upper == parent_upper or key_upper.startswith(parent_upper + "\\")


def _topmost_missing(reader: RegistryReader, key: str) -> str | None:
    parts = key.split("\\")
    for end in range(2, len(parts) + 1):
        candidate = "\\".join(parts[:end])
        if not reader.key_exists(candidate):
            return candidate
    return None


def _copy_tree(reader: RegistryReader, key: str) -> Iterator[Op]:
    yield KeyOp(key, "create")
    for name, value_type, data in reader.values(key):
        yield ValueOp(key, name, "set", value_type, data)
    for child in reader.subkeys(key):
        yield from _copy_tree(reader, f"{key}\\{child}")


def build_undo(ops: Iterable[Op], reader: RegistryReader) -> list[Op]:
    """Return the operations that put back what ``ops`` would change."""
    removals: list[Op] = []
    restores: list[Op] = []
    covered: list[str] = []  # keys whose whole subtree is already handled
    seen_values: set[tuple[str, str]] = set()

    def is_covered(key: str) -> bool:
        return any(_under(key, parent) for parent in covered)

    def remove_new_key(key: str) -> None:
        missing = _topmost_missing(reader, key)
        if missing and not is_covered(missing):
            removals.append(KeyOp(missing, "delete"))
            covered.append(missing)

    for op in ops:
        if is_covered(op.key):
            continue
        if isinstance(op, KeyOp):
            if op.action == "create":
                remove_new_key(op.key)
            elif reader.key_exists(op.key):
                # The tweak may recreate the key with other values, so clear it first.
                removals.append(KeyOp(op.key, "delete"))
                restores.extend(_copy_tree(reader, op.key))
                covered.append(op.key)
            continue
        marker = (op.key.upper(), op.name.upper())
        if marker in seen_values:
            continue
        seen_values.add(marker)
        current = reader.get_value(op.key, op.name)
        if current is not None:
            restores.append(ValueOp(op.key, op.name, "set", current[0], current[1]))
        elif op.action == "set":
            if reader.key_exists(op.key):
                restores.append(ValueOp(op.key, op.name, "delete"))
            else:
                remove_new_key(op.key)
    return removals + restores


def undo_comments(source_name: str, now: datetime | None = None) -> list[str]:
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")
    return [
        f"Undo file made by TweakAudit {__version__} on {stamp}",
        f"for {source_name}",
        "It puts the registry values that file changes back the way they were when this file was made.",
        "Import it by double-clicking it, or with: reg import <this file>",
    ]


class MemoryRegistry:
    """An in-memory registry, used for tests and for previewing what a .reg file would do."""

    def __init__(self) -> None:
        self._keys: dict[str, str] = {}
        self._values: dict[str, dict[str, tuple[str, int, ValueData]]] = {}

    def _ensure(self, key: str) -> None:
        parts = key.split("\\")
        for end in range(1, len(parts) + 1):
            path = "\\".join(parts[:end])
            self._keys.setdefault(path.upper(), path)
            self._values.setdefault(path.upper(), {})

    def set(self, key: str, name: str, value_type: int, data: ValueData) -> None:
        self._ensure(key)
        self._values[key.upper()][name.upper()] = (name, value_type, data)

    def apply(self, regfile: RegFile | Iterable[Op]) -> None:
        """Do what regedit would do when importing these operations."""
        ops = regfile.ops if isinstance(regfile, RegFile) else regfile
        for op in ops:
            if isinstance(op, KeyOp):
                if op.action == "create":
                    self._ensure(op.key)
                else:
                    for upper in [k for k in self._keys if _under(k, op.key)]:
                        del self._keys[upper]
                        del self._values[upper]
            elif op.action == "set":
                assert op.type is not None and op.data is not None
                self.set(op.key, op.name, op.type, op.data)
            elif op.key.upper() in self._values:
                self._values[op.key.upper()].pop(op.name.upper(), None)

    def snapshot(self) -> dict[str, dict[str, tuple[int, ValueData]]]:
        return {
            upper: {name: (entry[1], entry[2]) for name, entry in values.items()}
            for upper, values in self._values.items()
        }

    def key_exists(self, key: str) -> bool:
        return key.upper() in self._keys or "\\" not in key

    def get_value(self, key: str, name: str) -> tuple[int, ValueData] | None:
        entry = self._values.get(key.upper(), {}).get(name.upper())
        return (entry[1], entry[2]) if entry else None

    def values(self, key: str) -> list[tuple[str, int, ValueData]]:
        return list(self._values.get(key.upper(), {}).values())

    def subkeys(self, key: str) -> list[str]:
        prefix = key.upper() + "\\"
        return sorted(
            original.rsplit("\\", 1)[-1]
            for upper, original in self._keys.items()
            if upper.startswith(prefix) and "\\" not in upper[len(prefix) :]
        )


class WindowsRegistry:
    """Read-only access to the live registry (64-bit view). Windows only."""

    _winreg: Any
    _roots: dict[str, Any]
    _access: int

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise UndoError("Reading the live registry only works on Windows.")
        winreg: Any = importlib.import_module("winreg")

        self._winreg = winreg
        self._roots = {
            "HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE,
            "HKEY_CURRENT_USER": winreg.HKEY_CURRENT_USER,
            "HKEY_CLASSES_ROOT": winreg.HKEY_CLASSES_ROOT,
            "HKEY_USERS": winreg.HKEY_USERS,
            "HKEY_CURRENT_CONFIG": winreg.HKEY_CURRENT_CONFIG,
        }
        self._access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY

    def _open(self, key: str) -> Any:
        root, _, sub = key.partition("\\")
        try:
            return self._winreg.OpenKey(self._roots[root], sub, 0, self._access)
        except FileNotFoundError:
            return None
        except PermissionError as exc:
            raise UndoError(f"Windows did not allow reading {key}. Try an administrator terminal.") from exc

    def key_exists(self, key: str) -> bool:
        handle = self._open(key)
        if handle is None:
            return False
        handle.Close()
        return True

    def get_value(self, key: str, name: str) -> tuple[int, ValueData] | None:
        handle = self._open(key)
        if handle is None:
            return None
        with handle:
            try:
                data, value_type = self._winreg.QueryValueEx(handle, name)
            except FileNotFoundError:
                return None
        return value_type, b"" if data is None else data

    def values(self, key: str) -> list[tuple[str, int, ValueData]]:
        handle = self._open(key)
        if handle is None:
            raise UndoError(f"Registry key disappeared while preparing undo: {key}")
        out: list[tuple[str, int, ValueData]] = []
        with handle:
            index = 0
            while True:
                try:
                    name, data, value_type = self._winreg.EnumValue(handle, index)
                except OSError as exc:
                    if getattr(exc, "winerror", None) == 259:  # ERROR_NO_MORE_ITEMS
                        break
                    raise UndoError(f"Could not finish reading {key}: {exc}") from exc
                out.append((name, value_type, b"" if data is None else data))
                index += 1
        return out

    def subkeys(self, key: str) -> list[str]:
        handle = self._open(key)
        if handle is None:
            raise UndoError(f"Registry key disappeared while preparing undo: {key}")
        names: list[str] = []
        with handle:
            index = 0
            while True:
                try:
                    names.append(self._winreg.EnumKey(handle, index))
                except OSError as exc:
                    if getattr(exc, "winerror", None) == 259:  # ERROR_NO_MORE_ITEMS
                        break
                    raise UndoError(f"Could not finish reading {key}: {exc}") from exc
                index += 1
        return names
