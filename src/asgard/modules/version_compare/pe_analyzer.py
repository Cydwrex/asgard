"""Read-only PE (EXE/DLL) structure analysis with :mod:`pefile`.

Works the same on Windows and Linux: the file is read through the platform
adapter's read-only open and parsed from memory. Nothing is executed.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import pefile

from asgard.core.errors import FileAccessError
from asgard.core.ports import PlatformAdapter
from asgard.core.timeutil import ns_to_iso
from asgard.core.walker import error_code_for

PE_EXTENSIONS = frozenset(
    {".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".drv", ".efi", ".mui", ".com", ".ax"}
)
PE_MIME_HINTS = ("msdownload", "dosexec", "portable-executable", "x-msdos-program")
MAX_PE_BYTES = 512 * 1024 * 1024  # larger files are reported, not parsed

_DIRECTORIES = [
    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
]
_SECURITY = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]


@dataclass(frozen=True, slots=True)
class SectionInfo:
    """One PE section."""

    name: str
    virtual_size: int
    raw_size: int
    sha256: str
    entropy: float
    characteristics: int

    def as_dict(self) -> dict[str, Any]:
        """JSON view."""
        return {
            "name": self.name,
            "virtual_size": self.virtual_size,
            "raw_size": self.raw_size,
            "sha256": self.sha256,
            "entropy": self.entropy,
            "characteristics": self.characteristics,
        }


@dataclass(frozen=True, slots=True)
class PEInfo:
    """Structure of one PE file. ``file_sha256`` is the hash of the bytes parsed."""

    machine: str
    compile_ts: int
    subsystem: str
    is_dll: bool
    sections: tuple[SectionInfo, ...]
    imports: Mapping[str, tuple[str, ...]]
    exports: tuple[str, ...]
    version_info: Mapping[str, str]
    has_signature: bool
    file_sha256: str
    warnings: tuple[str, ...] = field(default=())

    @property
    def compile_time(self) -> str | None:
        """Linker timestamp as ISO 8601 UTC (``None`` when zeroed for reproducible builds)."""
        return ns_to_iso(self.compile_ts * 1_000_000_000) if self.compile_ts else None

    def as_dict(self) -> dict[str, Any]:
        """JSON view (also used in reports)."""
        return {
            "machine": self.machine,
            "compile_ts": self.compile_ts,
            "compile_time": self.compile_time,
            "subsystem": self.subsystem,
            "is_dll": self.is_dll,
            "sections": [s.as_dict() for s in self.sections],
            "imports": {dll: list(names) for dll, names in sorted(self.imports.items())},
            "exports": list(self.exports),
            "version_info": dict(sorted(self.version_info.items())),
            "has_signature": self.has_signature,
            "file_sha256": self.file_sha256,
            "warnings": list(self.warnings),
        }


def looks_like_pe(path: str, mime_type: str | None = None) -> bool:
    """Cheap pre-filter: PE extension or a PE-like MIME type."""
    ext = os.path.splitext(path)[1].lower()
    return ext in PE_EXTENSIONS or any(h in (mime_type or "") for h in PE_MIME_HINTS)


def _text(value: bytes | str | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def parse_pe(data: bytes) -> PEInfo:
    """Parse PE bytes. Raises :class:`ValueError` when the data is not a PE file."""
    if data[:2] != b"MZ":
        raise ValueError("no MZ header")
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=_DIRECTORIES)
    except pefile.PEFormatError as exc:
        raise ValueError(f"not a valid PE file: {exc}") from exc
    except Exception as exc:  # pefile can fail in many ways on damaged files
        raise ValueError(f"damaged PE file: {type(exc).__name__}: {exc}") from exc
    try:
        return _pe_info(pe, data)
    except ValueError:
        raise
    except Exception as exc:  # malformed headers or tables: report, never crash the run
        raise ValueError(f"damaged PE file: {type(exc).__name__}: {exc}") from exc
    finally:
        pe.close()


def _unique(names: list[str]) -> list[str]:
    """Number repeated names (``.text``, ``.text#2``) so none is lost in a dict."""
    seen: dict[str, int] = {}
    out: list[str] = []
    for name in names:
        seen[name] = seen.get(name, 0) + 1
        out.append(name if seen[name] == 1 else f"{name}#{seen[name]}")
    return out


def _pe_info(pe: pefile.PE, data: bytes) -> PEInfo:
    """Collect the fields of :class:`PEInfo` from a parsed file."""
    # Packed or hand-made files can repeat a section name; number the repeats
    # so that every section is compared.
    section_names = _unique([_text(s.Name).rstrip("\x00") for s in pe.sections])
    sections = tuple(
        SectionInfo(
            name,
            int(s.Misc_VirtualSize),
            int(s.SizeOfRawData),
            s.get_hash_sha256(),
            round(float(s.get_entropy()), 3),
            int(s.Characteristics),
        )
        for name, s in zip(section_names, pe.sections, strict=True)
    )
    merged: dict[str, set[str]] = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        # A DLL may appear in more than one import descriptor: merge them.
        merged.setdefault(_text(entry.dll).lower(), set()).update(
            _text(i.name) if i.name else f"ordinal:{i.ordinal}" for i in entry.imports
        )
    imports = {dll: tuple(sorted(names)) for dll, names in merged.items()}
    exports: tuple[str, ...] = ()
    export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if export_dir is not None:
        exports = tuple(
            sorted(_text(s.name) if s.name else f"ordinal:{s.ordinal}" for s in export_dir.symbols)
        )
    version: dict[str, str] = {}
    for info in getattr(pe, "FileInfo", []) or []:
        for entry in info:
            for table in getattr(entry, "StringTable", []):
                for key, value in table.entries.items():
                    version[_text(key)] = _text(value)
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    security = directories[_SECURITY] if len(directories) > _SECURITY else None
    return PEInfo(
        machine=pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))
        .removeprefix("IMAGE_FILE_MACHINE_"),
        compile_ts=int(pe.FILE_HEADER.TimeDateStamp),
        subsystem=str(pefile.SUBSYSTEM_TYPE.get(pe.OPTIONAL_HEADER.Subsystem, "UNKNOWN"))
        .removeprefix("IMAGE_SUBSYSTEM_"),
        is_dll=bool(pe.is_dll()),
        sections=sections,
        imports=imports,
        exports=exports,
        version_info=version,
        has_signature=(
            security is not None and security.VirtualAddress != 0 and security.Size > 0
        ),
        file_sha256=hashlib.sha256(data).hexdigest(),
        warnings=tuple(pe.get_warnings()[:20]),
    )  # fmt: skip


def analyze_pe(adapter: PlatformAdapter, path: str) -> PEInfo:
    """Read ``path`` read-only and parse it.

    Raises :class:`FileAccessError` (code ``NOT_PE``, ``TOO_LARGE`` or an I/O
    code) when the file cannot be analysed.
    """
    try:
        size = os.lstat(path).st_size
        if size > MAX_PE_BYTES:
            raise FileAccessError(path, "TOO_LARGE", f"larger than {MAX_PE_BYTES} bytes")
        with adapter.open_readonly(path) as stream:
            data = stream.read(MAX_PE_BYTES + 1)
    except OSError as exc:
        raise FileAccessError(path, error_code_for(exc), exc.strerror or str(exc)) from exc
    if len(data) > MAX_PE_BYTES:  # it grew after the size check
        raise FileAccessError(path, "TOO_LARGE", f"larger than {MAX_PE_BYTES} bytes")
    try:
        return parse_pe(data)
    except ValueError as exc:
        raise FileAccessError(path, "NOT_PE", str(exc)) from exc


def diff_pe(old: PEInfo, new: PEInfo) -> list[dict[str, Any]]:
    """Structural differences between two PE files as ``{"field", "old", "new"}`` items.

    Section content is compared by hash; imports and exports by name.
    """
    changes: list[dict[str, Any]] = []

    def note(name: str, a: Any, b: Any) -> None:
        if a != b:
            changes.append({"field": name, "old": a, "new": b})

    note("machine", old.machine, new.machine)
    note("subsystem", old.subsystem, new.subsystem)
    note("is_dll", old.is_dll, new.is_dll)
    note("compile_time", old.compile_time, new.compile_time)
    note("has_signature", old.has_signature, new.has_signature)
    for key in sorted(set(old.version_info) | set(new.version_info)):
        note(f"version.{key}", old.version_info.get(key), new.version_info.get(key))

    old_sec = {s.name: s for s in old.sections}
    new_sec = {s.name: s for s in new.sections}
    for name in sorted(set(old_sec) | set(new_sec)):
        a, b = old_sec.get(name), new_sec.get(name)
        if a is None or b is None:
            note(f"section {name}", None if a is None else "present",
                 None if b is None else "present")  # fmt: skip
        elif a.sha256 != b.sha256:
            note(f"section {name}", f"{a.raw_size} bytes {a.sha256[:16]}",
                 f"{b.raw_size} bytes {b.sha256[:16]}")  # fmt: skip

    for dll in sorted(set(old.imports) | set(new.imports)):
        a_names, b_names = set(old.imports.get(dll, ())), set(new.imports.get(dll, ()))
        if dll not in old.imports or dll not in new.imports:
            note(f"import {dll}", "present" if dll in old.imports else None,
                 "present" if dll in new.imports else None)  # fmt: skip
        elif a_names != b_names:
            note(f"import {dll}", sorted(a_names - b_names), sorted(b_names - a_names))

    removed = sorted(set(old.exports) - set(new.exports))
    added = sorted(set(new.exports) - set(old.exports))
    if removed or added:
        changes.append({"field": "exports", "old": removed, "new": added})
    return changes
