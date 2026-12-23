"""Combine the results of the other modules into one level per file.

The level follows from fixed rules, so it can be explained and repeated:

* Every observation is a :class:`Factor` with a :class:`Weight`: ``STRONG`` (for
  example "changed after signing"), ``WARNING`` ("a YARA rule matched"), ``HINT``
  ("not signed") or ``NONE`` ("signature valid").
* **High**: a strong factor, or two warnings.
* **Medium**: one warning, or two hints.
* **Low**: checked, and at most one hint.
* **Unknown**: the file could not be read or no check applied to it. A check that
  failed never lowers the level: without it the file is ``unknown``, not ``low``.

The level is a reading aid, not a verdict: "low" means that these checks found
nothing remarkable, not that the file is safe.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from asgard.core.canonical import canonical_json
from asgard.core.enums import ChangeType, RiskLevel


class Weight(StrEnum):
    """How much a factor counts."""

    STRONG = "strong"
    WARNING = "warning"
    HINT = "hint"
    NONE = "none"
    FAILED = "failed"  # this check could not be completed


@dataclass(frozen=True, slots=True)
class Factor:
    """One observation about a file. ``code`` is stable; texts are derived from it."""

    code: str
    weight: Weight
    detail: str | None = None  # rule names, error text

    def as_json(self) -> dict[str, Any]:
        """Serialisable form stored in ``risk_results.factors_json``."""
        return {"code": self.code, "weight": self.weight.value, "detail": self.detail}


@dataclass(frozen=True, slots=True)
class RiskEvidence:
    """What the other modules found; ``None`` means the check did not apply or run."""

    read_error: str | None = None
    signature: str | None = None  # SignatureStatus value
    revocation: str | None = None  # RevocationStatus value
    yara_matches: Sequence[tuple[str, Mapping[str, Any]]] | None = None  # (rule, meta)
    yara_problem: str | None = None  # why YARA did not scan the file
    change: ChangeType | None = None  # against the chosen baseline
    is_program: bool = False


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    """Level and the factors behind it, most important first."""

    level: RiskLevel
    factors: tuple[Factor, ...] = field(default=())

    def as_row(self) -> dict[str, Any]:
        """Values for ``risk_results``."""
        return {
            "level": self.level.value,
            "factors_json": canonical_json([f.as_json() for f in self.factors]),
        }


_SIGNATURE_WEIGHTS = {
    "valid": Weight.NONE,
    "not_signed": Weight.HINT,
    "invalid_digest": Weight.STRONG,
    "revoked": Weight.STRONG,
    "untrusted": Weight.WARNING,
    "invalid": Weight.WARNING,
    "unsupported": Weight.FAILED,
    "error": Weight.FAILED,
}

_FACTOR_TEXTS = {
    "read_error": "the file could not be read",
    "signature_valid": "signed, unchanged since signing",
    "signature_not_signed": "program without a signature",
    "signature_invalid_digest": "changed after it was signed",
    "signature_revoked": "signed with a certificate that was revoked",
    "signature_untrusted": "signed, but the certificate is not trusted",
    "signature_invalid": "damaged signature",
    "signature_unsupported": "signature type not supported",
    "signature_error": "the signature could not be checked",
    "revocation_unknown": "the revocation check got no answer",
    "yara_strong": "a YARA rule marked as severe matched",
    "yara_match": "a YARA rule matched",
    "yara_info": "an informational YARA rule matched",
    "yara_no_match": "no YARA rule matched",
    "yara_problem": "not scanned with YARA",
    "change_program_modified": "program changed since the baseline",
    "change_modified": "changed since the baseline",
    "change_added": "new since the baseline",
    "change_metadata": "same content, only details such as time or permissions changed",
    "change_unchanged": "unchanged since the baseline",
    "change_error": "could not be compared with the baseline",
}
"""English text per factor code (reports); the GUI has its own translated texts."""

_PROGRAM_EXTENSIONS = frozenset(
    [
        ".exe",
        ".dll",
        ".sys",
        ".scr",
        ".ocx",
        ".cpl",
        ".com",
        ".msi",
        ".bat",
        ".cmd",
        ".ps1",
        ".psm1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".hta",
        ".jar",
        ".so",
        ".sh",
        ".py",
        ".pl",
        ".rb",
        ".php",
        ".elf",
        ".bin",
        ".run",
        ".appimage",
    ]
)
_PROGRAM_MAGIC = (b"MZ", b"\x7fELF", b"#!")  # Windows, Linux, scripts

_ORDER = {
    Weight.STRONG: 0,
    Weight.WARNING: 1,
    Weight.HINT: 2,
    Weight.FAILED: 3,
    Weight.NONE: 4,
}


def is_program(rel_path: str, head: bytes) -> bool:
    """True for files that can run: their unexpected change weighs more.

    ``head`` (the first bytes) also finds programs with a harmless-looking name.
    """
    extension = os.path.splitext(rel_path)[1].lower()
    return extension in _PROGRAM_EXTENSIONS or head.startswith(_PROGRAM_MAGIC)


def factor_text(code: str) -> str:
    """English description of a factor code."""
    return _FACTOR_TEXTS.get(code, code)


def _yara_weight(meta: Mapping[str, Any]) -> Weight:
    """Weight from the rule's own ``severity`` text or 0-100 ``score``; else a warning."""
    severity = str(meta.get("severity", "")).strip().lower()
    if severity in ("critical", "high"):
        return Weight.STRONG
    if severity in ("info", "informational", "none"):
        return Weight.NONE
    if severity == "low":
        return Weight.HINT
    score = meta.get("score")
    if not severity and isinstance(score, int) and not isinstance(score, bool):
        if score >= 75:
            return Weight.STRONG
        if score < 40:
            return Weight.HINT
    return Weight.WARNING


def _yara_factors(matches: Sequence[tuple[str, Mapping[str, Any]]]) -> list[Factor]:
    """At most one factor per weight, so ten rules about one thing do not add up."""
    if not matches:
        return [Factor("yara_no_match", Weight.NONE)]
    rules: dict[Weight, list[str]] = {}
    for rule, meta in matches:
        rules.setdefault(_yara_weight(meta), []).append(rule)
    codes = {Weight.STRONG: "yara_strong", Weight.NONE: "yara_info"}
    return [
        Factor(codes.get(weight, "yara_match"), weight, ", ".join(sorted(set(names))))
        for weight, names in rules.items()
    ]


def _change_factor(change: ChangeType, program: bool) -> Factor:
    match change:
        case ChangeType.MODIFIED if program:
            return Factor("change_program_modified", Weight.WARNING)
        case ChangeType.MODIFIED:
            return Factor("change_modified", Weight.HINT)
        case ChangeType.ADDED:
            return Factor("change_added", Weight.HINT)
        case ChangeType.METADATA_CHANGED:
            return Factor("change_metadata", Weight.NONE)
        case ChangeType.UNCHANGED:
            return Factor("change_unchanged", Weight.NONE)
    return Factor("change_error", Weight.FAILED)


def assess(evidence: RiskEvidence) -> RiskAssessment:
    """Apply the rules in the module description to one file."""
    factors: list[Factor] = []
    if evidence.read_error is not None:
        factors.append(Factor("read_error", Weight.FAILED, evidence.read_error))
    if evidence.signature is not None:
        weight = _SIGNATURE_WEIGHTS.get(evidence.signature, Weight.FAILED)
        factors.append(Factor(f"signature_{evidence.signature}", weight))
        if evidence.revocation == "unknown":
            factors.append(Factor("revocation_unknown", Weight.HINT))
    if evidence.yara_problem is not None:
        factors.append(Factor("yara_problem", Weight.FAILED, evidence.yara_problem))
    elif evidence.yara_matches is not None:
        factors += _yara_factors(evidence.yara_matches)
    if evidence.change is not None:
        factors.append(_change_factor(evidence.change, evidence.is_program))
    factors.sort(key=lambda f: _ORDER[f.weight])
    return RiskAssessment(_level([f.weight for f in factors]), tuple(factors))


def _level(weights: Sequence[Weight]) -> RiskLevel:
    if Weight.STRONG in weights or weights.count(Weight.WARNING) >= 2:
        return RiskLevel.HIGH
    if Weight.WARNING in weights or weights.count(Weight.HINT) >= 2:
        return RiskLevel.MEDIUM
    if not weights or Weight.FAILED in weights:
        return RiskLevel.UNKNOWN
    return RiskLevel.LOW
