"""Module D on generated fixtures: a self-signed test certificate signs app_v2_signed.exe."""

from __future__ import annotations

from pathlib import Path

import pytest

from asgard.core.errors import UnsupportedOnPlatformError
from asgard.modules.signature import SignatureChecker, SignatureStatus, availability
from asgard.platform import get_platform_adapter
from asgard.services.signature_service import SignatureService, signature_checker
from asgard.storage.database import Database
from asgard.storage.repositories import SignatureRepository
from asgard.storage.verify import verify_database

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "pe"
AVAILABLE, REASON = availability()
needs_signify = pytest.mark.skipif(not AVAILABLE, reason=REASON)


def _checker(trusted: bool = True) -> SignatureChecker:
    roots = [(FIXTURES / "test_root.pem").read_bytes()] if trusted else []
    return SignatureChecker(get_platform_adapter(), roots)


@needs_signify
def test_valid_signature_with_trusted_test_root() -> None:
    result = _checker().check(str(FIXTURES / "app_v2_signed.exe"))
    assert result.status is SignatureStatus.VALID, result.detail
    assert result.signer_subject is not None and "Asgard Test Signer" in result.signer_subject
    assert result.issuer is not None and "Asgard Test Root" in result.issuer
    assert result.not_before and result.not_after and result.serial


@needs_signify
def test_self_signed_root_is_untrusted_by_default() -> None:
    result = _checker(trusted=False).check(str(FIXTURES / "app_v2_signed.exe"))
    assert result.status is SignatureStatus.UNTRUSTED
    assert result.signer_subject is not None  # details are shown even when untrusted


@needs_signify
def test_modified_after_signing_is_detected(tmp_path: Path) -> None:
    data = bytearray((FIXTURES / "app_v2_signed.exe").read_bytes())
    marker = data.find(b"version two")
    assert marker > 0
    data[marker] ^= 0x20
    tampered = tmp_path / "tampered.exe"
    tampered.write_bytes(bytes(data))
    assert _checker().check(str(tampered)).status is SignatureStatus.INVALID_DIGEST


@needs_signify
def test_unsigned_non_pe_and_missing(tmp_path: Path) -> None:
    checker = _checker()
    assert checker.check(str(FIXTURES / "app_v1.exe")).status is SignatureStatus.NOT_SIGNED
    text = tmp_path / "a.exe"
    text.write_text("not a program")
    assert checker.check(str(text)).status is SignatureStatus.NOT_PE
    missing = checker.check(str(tmp_path / "missing.exe"))
    assert missing.status is SignatureStatus.ERROR and "VANISHED" in (missing.detail or "")


@needs_signify
def test_service_stores_results(tmp_path: Path, db: Database) -> None:
    folder = tmp_path / "bin"
    folder.mkdir()
    for name in ("app_v1.exe", "app_v2_signed.exe", "lib.dll"):
        (folder / name).write_bytes((FIXTURES / name).read_bytes())
    (folder / "readme.txt").write_text("x")
    roots = [(FIXTURES / "test_root.pem").read_bytes()]
    outcome = SignatureService(db, trusted_roots=roots).analyze(folder)
    statuses = {i.rel_path: i.result.status.value for i in outcome.items}
    assert statuses == {"app_v1.exe": "not_signed", "app_v2_signed.exe": "valid",
                        "lib.dll": "not_signed"}  # fmt: skip
    rows = SignatureRepository(db).list_for_run(outcome.run.run_id)
    assert {r.rel_path for r in rows} == set(statuses)
    assert outcome.run.summary["statuses"] == {"not_signed": 2, "valid": 1}
    assert verify_database(db).ok
    assert signature_checker() is not None


@pytest.mark.skipif(AVAILABLE, reason="signify works here")
def test_unavailable_checker_is_reported_not_faked(tmp_path: Path, db: Database) -> None:
    assert signature_checker() is None
    with pytest.raises(UnsupportedOnPlatformError):
        SignatureService(db).analyze(tmp_path)
