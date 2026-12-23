"""Plain-language explanations of analysis results.

Every module's detail panel starts with three parts built here: a one-sentence
summary, a list of what changed with readable values (sizes with units, UTC
dates, permission strings, before -> after with the difference) and what the
result means. The raw technical record follows below it unchanged.

Only presentation lives here: no result is re-computed or re-classified.
"""

from __future__ import annotations

import stat
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from asgard.core.diff_engine import ChangeItem, FieldChange
from asgard.core.enums import ChangeType, EntryType
from asgard.gui.i18n import N_, tr

ARROW = "→"

FIELD_NAMES = {
    "size": N_("Size"),
    "mtime_ns": N_("Modified time"),
    "atime_ns": N_("Access time"),
    "ctime_ns": N_("Inode change time"),
    "birthtime_ns": N_("Creation time"),
    "mode": N_("Permissions"),
    "uid": N_("Owner ID"),
    "gid": N_("Group ID"),
    "owner": N_("Owner name"),
    "group": N_("Group name"),
    "readonly": N_("Read-only flag"),
    "entry_type": N_("Entry type"),
    "symlink_target": N_("Link target"),
}

ENTRY_TYPES = {
    "file": N_("file"),
    "directory": N_("folder"),
    "symlink": N_("symbolic link"),
    "other": N_("special file"),
}

ERROR_CODES = {
    "OS_EACCES": N_("permission denied: the account running Asgard may not read it"),
    "OS_EPERM": N_("operation not permitted by the operating system"),
    "OS_ENOENT": N_("the file disappeared while the scan was running"),
    "OS_EBUSY": N_("the file is locked by another program"),
    "OS_EIO": N_("input/output error: the disk or network share may be failing"),
    "OS_ELOOP": N_("too many levels of symbolic links"),
    "OS_ENAMETOOLONG": N_("the path is too long"),
    "CHANGED_DURING_READ": N_("the file changed while it was being read"),
    "SPECIAL_FILE": N_("special file (device, pipe or socket); not read on purpose"),
    "SYMLINK_SKIPPED": N_("symbolic link skipped by the settings"),
    "NOT_PE": N_("not a Windows program file"),
    "NOT_A_REGULAR_FILE": N_(
        "it is no longer a regular file (replaced by a link or special file); not read"
    ),
}

# --------------------------------------------------------------------- values


def human_size(n: int | None) -> str:
    """``1,536 bytes (1.5 KiB)``; small sizes only in bytes."""
    if n is None:
        return "–"
    exact = tr("{count} bytes", count=f"{n:,}")
    if n < 1024:
        return exact
    size = float(n)
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        size /= 1024
        if size < 1024 or unit == "TiB":
            return f"{exact} ({size:.1f} {unit})"
    return exact  # pragma: no cover


def size_delta(old: int, new: int) -> str:
    """``+300 bytes`` / ``-1,024 bytes``."""
    diff = new - old
    sign = "+" if diff > 0 else "−" if diff < 0 else "±"
    return tr("{sign}{count} bytes", sign=sign, count=f"{abs(diff):,}")


def ns_to_text(value: int | None) -> str:
    """Nanoseconds since the epoch as ``2026-12-12 20:23:43 UTC``."""
    if value is None:
        return "–"
    moment = datetime.fromtimestamp(value / 1_000_000_000, tz=UTC)
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def duration_text(seconds: float) -> str:
    """Rounded length of time: ``3 days 4 h``, ``2 h 5 min``, ``40 s``."""
    total = round(abs(seconds))
    days, rest = divmod(total, 86_400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return tr("{days} days {hours} h", days=days, hours=hours)
    if hours:
        return tr("{hours} h {minutes} min", hours=hours, minutes=minutes)
    if minutes:
        return tr("{minutes} min {seconds} s", minutes=minutes, seconds=secs)
    return tr("{seconds} s", seconds=secs)


def time_shift(old: int, new: int) -> str:
    """``(2 h 5 min later)`` / ``(40 s earlier)``."""
    seconds = (new - old) / 1_000_000_000
    if seconds >= 0:
        return tr("({duration} later)", duration=duration_text(seconds))
    return tr("({duration} earlier)", duration=duration_text(seconds))


def mode_text(mode: int | None) -> str:
    """``rw-r--r-- (644)``."""
    if mode is None:
        return "–"
    return f"{stat.filemode(mode)[1:]} ({stat.S_IMODE(mode):o})"


def yes_no(value: object) -> str:
    """Translated yes/no for booleans."""
    return tr("yes") if value else tr("no")


def error_text(code: str | None, message: str | None = None) -> str:
    """Readable cause for an error code, with the original code in brackets."""
    if not code:
        return message or tr("unknown error")
    known = ERROR_CODES.get(code)
    text = tr(known) if known else (message or code)
    return f"{text} [{code}]"


def field_name(name: str) -> str:
    """Readable name of a compared field."""
    if name.startswith("content_"):
        algorithm = name.removeprefix("content_").upper().replace("SHA", "SHA-")
        return tr("Content ({algorithm})", algorithm=algorithm)
    return tr(FIELD_NAMES[name]) if name in FIELD_NAMES else name


def entry_type_text(value: str) -> str:
    """Translated entry type."""
    return tr(ENTRY_TYPES[value]) if value in ENTRY_TYPES else value


def short_hash(value: Any) -> str:
    """First and last 8 characters of a hash."""
    text = str(value)
    return f"{text[:8]}…{text[-8:]}" if len(text) > 20 else text


def describe_field_change(change: FieldChange) -> str:
    """One readable line: ``Size: 1,200 bytes → 1,500 bytes (+300 bytes)``."""
    name, old, new = change.name, change.old, change.new
    label = field_name(name)
    if name.startswith("content_"):
        return f"{label}: {short_hash(old)} {ARROW} {short_hash(new)}"
    if name == "size" and isinstance(old, int) and isinstance(new, int):
        return f"{label}: {human_size(old)} {ARROW} {human_size(new)} ({size_delta(old, new)})"
    if name.endswith("_ns") and isinstance(old, int) and isinstance(new, int):
        return f"{label}: {ns_to_text(old)} {ARROW} {ns_to_text(new)} {time_shift(old, new)}"
    if name == "mode":
        return f"{label}: {mode_text(old)} {ARROW} {mode_text(new)}"
    if name == "readonly":
        return f"{label}: {yes_no(old)} {ARROW} {yes_no(new)}"
    if name == "entry_type":
        return f"{label}: {entry_type_text(str(old))} {ARROW} {entry_type_text(str(new))}"
    return f"{label}: {old if old is not None else '–'} {ARROW} {new if new is not None else '–'}"


def section(title: str, lines: Iterable[str]) -> list[str]:
    """A titled block for the detail panel (empty when there are no lines)."""
    body = [line for line in lines if line is not None]
    return [f"■ {title}", *body, ""] if body else []


# ---------------------------------------------------- file integrity (A, B)


def _kind(item: ChangeItem) -> str:
    record = item.new or item.old
    if record is not None and record.entry_type is EntryType.DIRECTORY:
        return tr("folder")
    return tr("file")


def _reason_text(item: ChangeItem) -> str:
    reason = item.reason or ""
    record = None
    for candidate in (item.old, item.new):
        if candidate is not None and candidate.error_code:
            record = candidate
    if reason.startswith("unreadable in"):
        if "both" in reason:
            side = tr("in both scans")
        elif "baseline" in reason:
            side = tr("when the baseline was recorded")
        else:
            side = tr("in the current scan")
        cause = error_text(record.error_code, record.error_message) if record else reason
        return tr("It could not be read {side}: {cause}.", side=side, cause=cause)
    if reason.startswith("no common hash algorithm"):
        return tr(
            "The two scans used different hash algorithms, so the contents cannot be "
            "compared. Scan again with the same algorithm as the baseline."
        )
    if reason == "directory could not be listed":
        return tr("The folder's contents could not be listed: {cause}.",
                  cause=error_text(record.error_code, record.error_message)
                  if record else tr("unknown error"))  # fmt: skip
    if reason.startswith("parent directory"):
        prefix = reason.removeprefix("parent directory ").rsplit(" not listable", 1)[0]
        return tr(
            "Its parent folder {folder} could not be listed in one of the scans, so "
            "whether it exists there is unknown.",
            folder=prefix,
        )
    return reason


def change_summary(item: ChangeItem) -> str:
    """One-sentence explanation shown in the table and at the top of the details."""
    kind = _kind(item)
    ctype = item.change_type
    if ctype is ChangeType.ADDED:
        return tr("New {kind}: it was not in the baseline.", kind=kind)
    if ctype is ChangeType.DELETED:
        return tr("Missing {kind}: it was in the baseline but is gone now.", kind=kind)
    if ctype is ChangeType.UNCHANGED:
        return tr("Identical: content and compared details match the baseline.")
    if ctype is ChangeType.ERROR:
        return _reason_text(item)
    names = item.changed_field_names
    if "entry_type" in names:
        change = item.changes[names.index("entry_type")]
        old, new = entry_type_text(str(change.old)), entry_type_text(str(change.new))
        return tr("Type changed: was a {old}, now a {new}.", old=old, new=new)
    if any(n.startswith("content_") for n in names):
        size = next((c for c in item.changes if c.name == "size"), None)
        if size is not None and isinstance(size.old, int) and isinstance(size.new, int):
            return tr("Content changed and the size changed by {delta}.",
                      delta=size_delta(size.old, size.new))  # fmt: skip
        return tr("Content changed (same size, different bytes).")
    if "size" in names:
        return tr("Size changed.")
    if "symlink_target" in names:
        return tr("The link now points to a different target.")
    fields = ", ".join(field_name(n) for n in names)
    return tr("Content identical; only details changed: {fields}.", fields=fields)


CHANGE_MEANING = {
    ChangeType.ADDED: N_(
        "Something created, copied or extracted it after the baseline. Check whether that "
        "was expected (an update, an installer, a user). A renamed file shows up as one "
        "missing and one new file with the same hash."
    ),
    ChangeType.DELETED: N_(
        "It was deleted, moved or renamed after the baseline. If a new file with the same "
        "hash appears in the list, it was most likely renamed or moved."
    ),
    ChangeType.MODIFIED: N_(
        "The bytes are not the same as when the baseline was recorded. Even a one-character "
        "edit gives a completely different hash, so the hash alone does not say how much "
        "changed. Compare the size and the modified time to see when it happened, and check "
        "whether this file was supposed to change."
    ),
    ChangeType.METADATA_CHANGED: N_(
        "The data itself is unchanged (same hash). Only file-system details differ. Typical "
        "causes: the file was opened and saved without edits, copied, extracted from an "
        "archive, or its permissions or owner were changed."
    ),
    ChangeType.UNCHANGED: N_("Nothing to do: this entry is exactly as recorded."),
    ChangeType.ERROR: N_(
        "Asgard could not read it, so it cannot say whether it changed. Such entries are "
        "never counted as unchanged. Fix the cause (permissions, a locked file, an "
        "unavailable drive) and compare again."
    ),
}


def change_meaning(item: ChangeItem) -> str:
    """What the result means and what to check next."""
    return tr(CHANGE_MEANING[item.change_type])


def change_lines(item: ChangeItem) -> list[str]:
    """Readable before -> after lines for every differing field."""
    lines = [describe_field_change(c) for c in item.changes]
    if item.change_type is ChangeType.ADDED and item.new is not None:
        meta = item.new.metadata
        if meta is not None:
            lines.append(tr("Size: {size}", size=human_size(meta.size)))
            lines.append(tr("Modified time: {time}", time=ns_to_text(meta.mtime_ns)))
    if item.change_type is ChangeType.DELETED and item.old is not None:
        meta = item.old.metadata
        if meta is not None:
            lines.append(tr("Size in the baseline: {size}", size=human_size(meta.size)))
            lines.append(tr("Last modified time in the baseline: {time}",
                            time=ns_to_text(meta.mtime_ns)))  # fmt: skip
    return lines


# ------------------------------------------------------------- PE (module B)

PE_FIELDS = {
    "machine": N_("Target processor"),
    "subsystem": N_("Subsystem (window or console program)"),
    "is_dll": N_("Library (DLL)"),
    "compile_time": N_("Build time stamp"),
    "has_signature": N_("Has a digital signature"),
    "exports": N_("Exported functions"),
}


def pe_change_line(change: Mapping[str, Any]) -> str:
    """One readable PE difference."""
    name = str(change["field"])
    old, new = change.get("old"), change.get("new")
    if name.startswith("version."):
        key = name.removeprefix("version.")
        return tr("Version resource {key}: {old} → {new}", key=key,
                  old=old or "–", new=new or "–")  # fmt: skip
    if name.startswith("section "):
        sect = name.removeprefix("section ")
        if old is None:
            return tr("Section {name} was added.", name=sect)
        if new is None:
            return tr("Section {name} was removed.", name=sect)
        return tr("Section {name} has different content: {old} → {new}",
                  name=sect, old=old, new=new)  # fmt: skip
    if name.startswith("import "):
        dll = name.removeprefix("import ")
        if old is None:
            return tr("Now uses the library {dll}.", dll=dll)
        if new is None:
            return tr("No longer uses the library {dll}.", dll=dll)
        parts = []
        if old:
            parts.append(tr("no longer calls {names}", names=", ".join(map(str, old))))
        if new:
            parts.append(tr("now also calls {names}", names=", ".join(map(str, new))))
        return tr("Library {dll}: {changes}.", dll=dll, changes="; ".join(parts))
    if name == "exports":
        parts = []
        if old:
            parts.append(tr("removed {names}", names=", ".join(map(str, old))))
        if new:
            parts.append(tr("added {names}", names=", ".join(map(str, new))))
        return tr("Exported functions: {changes}.", changes="; ".join(parts))
    label = tr(PE_FIELDS[name]) if name in PE_FIELDS else name
    if isinstance(old, bool) or isinstance(new, bool):
        return f"{label}: {yes_no(old)} {ARROW} {yes_no(new)}"
    return f"{label}: {old if old is not None else '–'} {ARROW} {new if new is not None else '–'}"


def pe_meaning(changes: Sequence[Mapping[str, Any]]) -> list[str]:
    """Short hints about what PE differences usually mean."""
    names = {str(c["field"]) for c in changes}
    hints = []
    if "compile_time" in names or any(n.startswith("version.") for n in names):
        hints.append(tr("A new build: the build time stamp or the version resource changed."))
    if any(n.startswith("section ") for n in names):
        hints.append(tr(
            "Changed sections mean the program code or data differ (.text is usually "
            "code, .rdata/.data data, .rsrc icons and version information)."
        ))  # fmt: skip
    if any(n.startswith("import ") for n in names) or "exports" in names:
        hints.append(tr("The program now uses or offers different functions."))
    if "has_signature" in names:
        hints.append(tr(
            "The signature appeared or disappeared between versions. A program that "
            "lost its signature deserves a closer look."
        ))  # fmt: skip
    return hints


# ------------------------------------------------------- signature (module D)

SIGNATURE_MEANING = {
    "valid": N_(
        "The file is signed, unchanged since signing, and the certificate chains to a "
        "trusted Microsoft root. This tells you who published it, not that it is safe."
    ),
    "not_signed": N_(
        "There is no embedded signature. That is normal for many programs and for Windows "
        "system files that are signed through catalogs. The publisher cannot be confirmed."
    ),
    "invalid_digest": N_(
        "The file was changed after it was signed: its content no longer matches the "
        "signature. Do not trust where this file came from."
    ),
    "untrusted": N_(
        "The signature itself is intact, but the certificate does not lead to a trusted "
        "root, or it had expired when the file was signed without a time stamp."
    ),
    "revoked": N_(
        "The signature is intact, but the certificate authority withdrew the certificate, for "
        "example because its key was stolen, and nothing proves that the file was signed before "
        "that. Do not trust this file."
    ),
    "invalid": N_("The signature data is damaged or malformed and could not be checked."),
    "unsupported": N_(
        "The signature uses a feature Asgard does not check yet. The result is unknown, not valid."
    ),
    "not_pe": N_(
        "This is not a Windows program file (EXE/DLL), so it cannot carry an Authenticode "
        "signature."
    ),
    "error": N_("The file could not be read or checked."),
}


def signature_meaning(status: str) -> str:
    """What a signature status means."""
    return tr(SIGNATURE_MEANING[status]) if status in SIGNATURE_MEANING else status


REVOCATION_TEXT = {
    "not_checked": N_("Not checked."),
    "good": N_("The certificate authority has not withdrawn the certificates."),
    "revoked": N_("The certificate authority has withdrawn a certificate."),
    "unknown": N_(
        "No usable answer from the certificate authority (no internet connection?). The "
        "certificates may or may not have been withdrawn."
    ),
}


def revocation_text(status: str) -> str:
    """What the online revocation check found."""
    return tr(REVOCATION_TEXT[status]) if status in REVOCATION_TEXT else status


# ------------------------------------------------------------ YARA (module F)

YARA_MEANING = {
    "matched": N_(
        "At least one rule matched. Read the rule's description and the matched strings "
        "below to judge it: a match is a hint worth checking, not proof of malware."
    ),
    "no_match": N_(
        "None of the selected rules matched. This only means these rules found nothing; "
        "it does not prove the file is harmless."
    ),
    "not_scanned": N_(
        "The file was not scanned (too large, a link or a special file), so nothing is "
        "known about it."
    ),
    "error": N_("The file could not be read or the rules timed out on it."),
}


def yara_meaning(status: str) -> str:
    """What a YARA result means."""
    return tr(YARA_MEANING[status]) if status in YARA_MEANING else status


# --------------------------------------------------------- evidence (module C)

EVIDENCE_MEANING = {
    "verified": N_(
        "The hashes taken before and after handling are identical (and the working copy, "
        "if made, matches too): the evidence was not changed while Asgard read it."
    ),
    "mismatch": N_(
        "A hash taken after handling, or the copy's hash, differs from the hash taken "
        "before. The evidence or the copy is not identical: record this and find out why "
        "before relying on the file."
    ),
    "incomplete": N_(
        "One of the hash readings failed, so integrity could not be confirmed either way. "
        "See the error under the reading that failed."
    ),
}


def evidence_meaning(status: str) -> str:
    """What an evidence verdict means."""
    return tr(EVIDENCE_MEANING[status]) if status in EVIDENCE_MEANING else status


# --------------------------------------------------------- metadata (module E)

TIMESTAMP_MEANING = {
    "modified": N_("modified: last time the content was written"),
    "accessed": N_("accessed: last read (often not updated by the system; unreliable)"),
    "changed": N_("changed: last change of content or details such as permissions (Linux)"),
    "created": N_("created: when the file was created on this file system"),
}

MIME_EXTENSIONS = {
    "application/pdf": (".pdf",),
    "image/jpeg": (".jpg", ".jpeg", ".jpe", ".jfif"),
    "image/png": (".png",),
    "image/gif": (".gif",),
    "application/zip": (".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".odt", ".epub"),
    "application/x-dosexec": (".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".efi"),
    "application/vnd.microsoft.portable-executable": (".exe", ".dll", ".sys", ".scr"),
    "application/x-executable": ("", ".bin", ".so", ".elf", ".out"),
}


def extension_mismatch(extension: str, mime: str | None) -> str | None:
    """Warning when a well-known detected type does not fit the file extension."""
    if not mime or mime not in MIME_EXTENSIONS:
        return None
    if extension.lower() in MIME_EXTENSIONS[mime]:
        return None
    return tr(
        "The content looks like {mime}, which does not fit the extension '{extension}'. "
        "The file may have been renamed to hide what it is.",
        mime=mime,
        extension=extension or tr("(none)"),
    )


def timestamp_lines(timestamps: Mapping[str, str | None]) -> list[str]:
    """Each available time stamp with what it means."""
    lines = []
    for key, value in timestamps.items():
        meaning = tr(TIMESTAMP_MEANING[key]) if key in TIMESTAMP_MEANING else key
        lines.append(f"{value or '–'}  ·  {meaning}")
    return lines


def permission_line(permissions: str | None) -> str | None:
    """``rw-r--r--`` explained as owner / group / others."""
    if not permissions or len(permissions) < 9:
        return None
    perm = permissions[-9:]

    def who(bits: str) -> str:
        words = []
        if "r" in bits:
            words.append(tr("read"))
        if "w" in bits:
            words.append(tr("write"))
        if "x" in bits or "s" in bits or "t" in bits:
            words.append(tr("run"))
        return "/".join(words) or tr("nothing")

    return tr(
        "{perm}: owner may {owner}; group may {group}; everyone else may {other}.",
        perm=perm,
        owner=who(perm[0:3]),
        group=who(perm[3:6]),
        other=who(perm[6:9]),
    )


# ------------------------------------------------------------- risk (module G)

RISK_MEANING = {
    "high": N_(
        "There is a strong warning sign, or several at once. Do not open or run this file "
        "before you have found out why."
    ),
    "medium": N_(
        "Something deserves a look. Check whether you expected this file here and in this form."
    ),
    "low": N_(
        "The checks that ran found nothing remarkable. That is not proof that the file is safe."
    ),
    "unknown": N_(
        "No level can be given: the file could not be read, a check failed, or none of the "
        "selected checks applies to it. Unknown does not mean harmless."
    ),
}

RISK_FACTORS = {
    "read_error": N_("The file could not be read."),
    "signature_valid": N_("Signed, and unchanged since signing."),
    "signature_not_signed": N_("A program without a signature: the publisher is unknown."),
    "signature_invalid_digest": N_("Changed after it was signed."),
    "signature_revoked": N_("Signed with a certificate that was withdrawn."),
    "signature_untrusted": N_("Signed, but the certificate is not trusted."),
    "signature_invalid": N_("The signature is damaged."),
    "signature_unsupported": N_("Asgard does not support this type of signature."),
    "signature_error": N_("The signature could not be checked."),
    "revocation_unknown": N_("It could not be found out whether the certificate was withdrawn."),
    "yara_strong": N_("A YARA rule marked as severe matched."),
    "yara_match": N_("A YARA rule matched."),
    "yara_info": N_("An informational YARA rule matched (no warning)."),
    "yara_no_match": N_("None of the YARA rules matched."),
    "yara_problem": N_("Not scanned with YARA."),
    "change_program_modified": N_("A program that changed since the baseline."),
    "change_modified": N_("Changed since the baseline."),
    "change_added": N_("New: not in the baseline."),
    "change_metadata": N_("Same content; only details such as time or permissions changed."),
    "change_unchanged": N_("Unchanged since the baseline."),
    "change_error": N_("Could not be compared with the baseline."),
}

RISK_WEIGHTS = {
    "strong": N_("strong warning"),
    "warning": N_("warning"),
    "hint": N_("hint"),
    "failed": N_("not checked"),
    "none": N_("no concern"),
}


def risk_meaning(level: str) -> str:
    """What a risk level means."""
    return tr(RISK_MEANING[level]) if level in RISK_MEANING else level


def risk_factor(code: str) -> str:
    """One reason for a risk level."""
    return tr(RISK_FACTORS[code]) if code in RISK_FACTORS else code


def risk_weight(weight: str) -> str:
    """How much a reason counts."""
    return tr(RISK_WEIGHTS[weight]) if weight in RISK_WEIGHTS else weight


# --------------------------------------------------------- folder monitoring


def monitor_counts(counts: Mapping[str, int]) -> str:
    """``2 modified, 1 deleted``; empty without differences."""
    parts = (
        ("modified", N_("{count} modified")),
        ("deleted", N_("{count} deleted")),
        ("added", N_("{count} added")),
        ("error", N_("{count} unreadable")),
    )
    return ", ".join(tr(text, count=counts[key]) for key, text in parts if counts.get(key))


def monitor_message(status: str, counts: Mapping[str, int], folder: str) -> str:
    """The notification text after a check."""
    if status == "changes_found":
        return tr("{folder}: {changes}.", folder=folder, changes=monitor_counts(counts))
    if status == "unavailable":
        return tr(
            "{folder} cannot be read. It may have been deleted, moved or unplugged.",
            folder=folder,
        )
    if status == "failed":
        return tr("{folder} could not be checked. See the Folder Monitoring page.", folder=folder)
    return tr("{folder} is back in its recorded state.", folder=folder)
