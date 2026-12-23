"""Risk rules (module G)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from asgard.core.enums import ChangeType
from asgard.gui.explain import RISK_FACTORS
from asgard.modules.risk import RiskEvidence, assess, is_program
from asgard.modules.risk.scoring import _FACTOR_TEXTS, _SIGNATURE_WEIGHTS
from asgard.modules.signature import SignatureStatus


@pytest.mark.parametrize(
    ("evidence", "level"),
    [
        # strong signs alone are enough
        ({"signature": "invalid_digest"}, "high"),
        ({"signature": "revoked"}, "high"),
        ({"yara_matches": [("R", {"severity": "high"})]}, "high"),
        ({"yara_matches": [("R", {"score": 80})]}, "high"),
        # one warning, two warnings
        ({"signature": "untrusted"}, "medium"),
        ({"yara_matches": [("R", {})]}, "medium"),
        ({"yara_matches": [("R1", {}), ("R2", {})]}, "medium"),  # one source counts once
        ({"signature": "untrusted", "yara_matches": [("R", {})]}, "high"),
        ({"change": ChangeType.MODIFIED, "is_program": True}, "medium"),
        # hints
        ({"signature": "not_signed"}, "low"),
        ({"signature": "not_signed", "change": ChangeType.ADDED}, "medium"),
        ({"change": ChangeType.MODIFIED}, "low"),
        ({"signature": "valid", "revocation": "unknown"}, "low"),
        # nothing remarkable
        ({"signature": "valid", "revocation": "good", "yara_matches": []}, "low"),
        ({"yara_matches": [("Sample_PDF", {"severity": "info"})]}, "low"),
        ({"change": ChangeType.METADATA_CHANGED}, "low"),
        # a failed or missing check never reads as low
        ({}, "unknown"),
        ({"read_error": "OS_EACCES"}, "unknown"),
        ({"signature": "unsupported"}, "unknown"),
        ({"signature": "valid", "yara_problem": "TIMEOUT"}, "unknown"),
        ({"change": ChangeType.ERROR}, "unknown"),
        ({"signature": "invalid_digest", "yara_problem": "TIMEOUT"}, "high"),
    ],
)
def test_levels(evidence: dict[str, Any], level: str) -> None:
    assert assess(RiskEvidence(**evidence)).level.value == level


def test_factors_are_ordered_and_stored() -> None:
    result = assess(
        RiskEvidence(signature="valid", yara_matches=[("Bad", {})], change=ChangeType.ADDED)
    )
    assert [f.code for f in result.factors] == ["yara_match", "change_added", "signature_valid"]
    stored = json.loads(result.as_row()["factors_json"])
    assert stored[0] == {"code": "yara_match", "weight": "warning", "detail": "Bad"}


def test_every_code_has_a_text_in_reports_and_gui() -> None:
    assert set(_FACTOR_TEXTS) == set(RISK_FACTORS)
    checked = {s.value for s in SignatureStatus} - {"not_pe"}
    assert checked == set(_SIGNATURE_WEIGHTS)
    assert {f"signature_{s}" for s in checked} <= set(_FACTOR_TEXTS)


def test_programs_are_recognised_by_name_or_content() -> None:
    assert is_program("tool.EXE", b"")
    assert is_program("photo.jpg", b"MZ\x90\x00")
    assert is_program("run", b"#!/b")
    assert is_program("ls", b"\x7fELF")
    assert not is_program("notes.txt", b"Meet")
