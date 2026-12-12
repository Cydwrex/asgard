"""Module D: Asgard's own Authenticode verifier on generated fixtures.

The fixtures are signed with self-signed test certificates (see
``tests/fixtures/pe/make_fixtures.sh``): test root -> intermediate CA -> signer, plus a
time-stamping certificate issued by the test root.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from asn1crypto import cms
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from asgard.core.errors import UnsupportedOnPlatformError
from asgard.modules.signature import (
    SignatureChecker,
    SignatureResult,
    SignatureStatus,
    availability,
)
from asgard.modules.signature import authenticode as ac
from asgard.platform import get_platform_adapter
from asgard.services import signature_service
from asgard.services.signature_service import SignatureService, signature_checker
from asgard.storage.database import Database
from asgard.storage.repositories import SignatureRepository
from asgard.storage.verify import verify_database

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "pe"
ROOT_PEM = (FIXTURES / "test_root.pem").read_bytes()
FAR_FUTURE = datetime.now(UTC) + timedelta(days=365 * 30)
TSA_CERT = x509.load_pem_x509_certificate((FIXTURES / "test_tsa.pem").read_bytes())
STAMP_TIME = TSA_CERT.not_valid_before_utc + timedelta(minutes=1)  # inside every cert's validity


def _checker(trusted: bool = True, at: datetime | None = None) -> SignatureChecker:
    roots = [ROOT_PEM] if trusted else []
    clock = None if at is None else (lambda: at)
    return SignatureChecker(get_platform_adapter(), roots, clock)


def _check(
    name_or_path: str | Path, trusted: bool = True, at: datetime | None = None
) -> SignatureResult:
    path = name_or_path if isinstance(name_or_path, Path) else FIXTURES / name_or_path
    return _checker(trusted, at).check(str(path))


def _cert_table(data: bytes) -> tuple[int, int, cms.ContentInfo]:
    layout = ac.pe_layout(data)
    assert layout.cert_table is not None
    start, _size = layout.cert_table
    length = struct.unpack_from("<I", data, start)[0]
    return start, length, cms.ContentInfo.load(data[start + 8 : start + length])


def _replace_signature(data: bytes, info: cms.ContentInfo) -> bytes:
    """Write a new PKCS #7 blob into the certificate table and fix the directory entry."""
    start, _length, _old = _cert_table(data)
    blob = info.dump()
    entry = struct.pack("<IHH", 8 + len(blob), 0x0200, 2) + blob
    entry += b"\0" * (-len(entry) % 8)
    out = bytearray(data[:start] + entry)
    layout = ac.pe_layout(data)
    dir_at = next(s for s, n in layout.omit if n == 8)
    struct.pack_into("<II", out, dir_at, start, len(entry))
    return bytes(out)


def _add_legacy_countersignature(
    data: bytes, signed_at: datetime, *, wrong_digest: bool = False
) -> bytes:
    """Add a PKCS #9 countersignature by the test TSA (the pre-RFC 3161 Authenticode form)."""
    _start, _length, info = _cert_table(data)
    signed_data = info["content"]
    signer_info = signed_data["signer_infos"][0]
    covered = signer_info["signature"].native + (b"x" if wrong_digest else b"")
    tsa = TSA_CERT
    key = serialization.load_pem_private_key((FIXTURES / "test_tsa.key").read_bytes(), None)
    assert isinstance(key, rsa.RSAPrivateKey)
    tsa_asn1 = asn1_x509.Certificate.load(tsa.public_bytes(serialization.Encoding.DER))
    attrs = cms.CMSAttributes(
        [
            # Real Authenticode countersignatures carry contentType "data" (signify needs it).
            {"type": "content_type", "values": ["data"]},
            {"type": "signing_time", "values": [cms.Time({"utc_time": signed_at})]},
            {"type": "message_digest", "values": [hashlib.sha256(covered).digest()]},
        ]
    )
    signature = key.sign(b"\x31" + attrs.dump()[1:], padding.PKCS1v15(), hashes.SHA256())
    counter = cms.SignerInfo(
        {
            "version": "v1",
            "sid": cms.SignerIdentifier(
                {
                    "issuer_and_serial_number": {
                        "issuer": tsa_asn1.issuer,
                        "serial_number": tsa_asn1.serial_number,
                    }
                }
            ),
            "digest_algorithm": {"algorithm": "sha256"},
            "signed_attrs": attrs,
            "signature_algorithm": {"algorithm": "rsassa_pkcs1v15"},
            "signature": signature,
        }
    )
    signer_info["unsigned_attrs"] = cms.CMSAttributes(
        [{"type": "counter_signature", "values": [counter]}]
    )
    certificates = list(signed_data["certificates"])
    certificates.append(cms.CertificateChoices({"certificate": tsa_asn1}))
    signed_data["certificates"] = cms.CertificateSet(certificates)
    return _replace_signature(data, info)


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    target = tmp_path / name
    target.write_bytes(data)
    return target


# --- Statuses -----------------------------------------------------------------------


def test_checker_is_available_everywhere() -> None:
    ok, reason = availability()
    assert ok, reason
    assert "OpenSSL" in reason  # cryptography's bundled OpenSSL, not the system one


def test_valid_signature_through_intermediate_ca() -> None:
    result = _check("app_v2_signed.exe")
    assert result.status is SignatureStatus.VALID, result.detail
    assert result.signer_subject is not None and "Asgard Test Signer" in result.signer_subject
    assert result.issuer is not None and "Asgard Test Intermediate CA" in result.issuer
    assert result.not_before and result.not_after and result.serial
    assert result.method == "asgard-authenticode/1"
    assert result.countersigned_at is None


@pytest.mark.parametrize(
    ("name", "digest"),
    [("lib_signed_sha1.dll", "sha1"), ("app_v2_ecdsa.exe", "sha384")],
)
def test_other_algorithms(name: str, digest: str) -> None:
    result = _check(name)
    assert result.status is SignatureStatus.VALID, result.detail
    assert f"digest {digest}" in (result.detail or "")


def test_self_signed_root_is_untrusted_by_default() -> None:
    result = _check("app_v2_signed.exe", trusted=False)
    assert result.status is SignatureStatus.UNTRUSTED
    assert "no trusted root" in (result.detail or "")
    assert result.signer_subject is not None  # details are shown even when untrusted


def test_modified_after_signing_is_detected(tmp_path: Path) -> None:
    data = bytearray((FIXTURES / "app_v2_signed.exe").read_bytes())
    marker = data.find(b"version two")
    assert marker > 0
    data[marker] ^= 0x20
    result = _check(_write(tmp_path, "tampered.exe", bytes(data)))
    assert result.status is SignatureStatus.INVALID_DIGEST


def test_forged_signature_value_is_invalid(tmp_path: Path) -> None:
    data = bytearray((FIXTURES / "app_v2_signed.exe").read_bytes())
    _start, _length, info = _cert_table(bytes(data))
    signature = info["content"]["signer_infos"][0]["signature"].native
    at = data.find(signature)
    assert at > 0
    data[at + len(signature) - 1] ^= 0x01
    result = _check(_write(tmp_path, "forged.exe", bytes(data)))
    assert result.status is SignatureStatus.INVALID
    assert "signature over the" in (result.detail or "")


def test_garbage_certificate_table_is_invalid_not_valid(tmp_path: Path) -> None:
    data = bytearray((FIXTURES / "app_v2_signed.exe").read_bytes())
    start, length, _info = _cert_table(bytes(data))
    data[start + 8 : start + length] = b"\x30\x03\x02\x01\x00" + b"\0" * (length - 13)
    result = _check(_write(tmp_path, "garbage.exe", bytes(data)))
    assert result.status is SignatureStatus.INVALID


def test_unsupported_digest_is_reported_as_unsupported(tmp_path: Path) -> None:
    data = (FIXTURES / "app_v2_signed.exe").read_bytes()
    _start, _length, info = _cert_table(data)
    signer_info = info["content"]["signer_infos"][0]
    signer_info["digest_algorithm"] = {"algorithm": "md5"}
    result = _check(_write(tmp_path, "md5.exe", _replace_signature(data, info)))
    assert result.status is SignatureStatus.UNSUPPORTED
    assert "md5" in (result.detail or "")


def test_unsigned_non_pe_and_missing(tmp_path: Path) -> None:
    checker = _checker()
    assert checker.check(str(FIXTURES / "app_v1.exe")).status is SignatureStatus.NOT_SIGNED
    text = tmp_path / "a.exe"
    text.write_text("not a program")
    assert checker.check(str(text)).status is SignatureStatus.NOT_PE
    mz_only = _write(tmp_path, "mz.exe", b"MZ" + b"\0" * 100)
    assert checker.check(str(mz_only)).status is SignatureStatus.NOT_PE
    missing = checker.check(str(tmp_path / "missing.exe"))
    assert missing.status is SignatureStatus.ERROR and "VANISHED" in (missing.detail or "")


def test_nested_signature_is_counted_not_claimed() -> None:
    result = _check("app_v2_nested.exe")
    assert result.status is SignatureStatus.VALID, result.detail
    assert "1 nested signature(s) present, not verified" in (result.detail or "")


# --- Time stamps and validity --------------------------------------------------------


def test_rfc3161_time_stamp_is_verified() -> None:
    result = _check("app_v2_timestamped.exe")
    assert result.status is SignatureStatus.VALID, result.detail
    assert result.countersigned_at is not None


def test_expired_certificate_needs_a_verified_time_stamp() -> None:
    plain = _check("app_v2_signed.exe", at=FAR_FUTURE)
    assert plain.status is SignatureStatus.UNTRUSTED
    assert "is not valid at" in (plain.detail or "")
    stamped = _check("app_v2_timestamped.exe", at=FAR_FUTURE)
    assert stamped.status is SignatureStatus.VALID, stamped.detail


def test_untrusted_time_stamp_is_ignored(tmp_path: Path) -> None:
    result = _check("app_v2_timestamped.exe", trusted=False)
    assert result.status is SignatureStatus.UNTRUSTED
    assert result.countersigned_at is None
    assert "time stamp ignored" in (result.detail or "")


def test_legacy_countersignature(tmp_path: Path) -> None:
    signed_at = STAMP_TIME.replace(microsecond=0)
    data = _add_legacy_countersignature((FIXTURES / "app_v2_signed.exe").read_bytes(), signed_at)
    path = _write(tmp_path, "legacy.exe", data)
    result = _check(path)
    assert result.status is SignatureStatus.VALID, result.detail
    assert result.countersigned_at == signed_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert _check(path, at=FAR_FUTURE).status is SignatureStatus.VALID


def test_countersignature_over_other_data_is_ignored(tmp_path: Path) -> None:
    signed_at = STAMP_TIME
    data = _add_legacy_countersignature(
        (FIXTURES / "app_v2_signed.exe").read_bytes(), signed_at, wrong_digest=True
    )
    path = _write(tmp_path, "bad_counter.exe", data)
    result = _check(path)
    assert result.status is SignatureStatus.VALID  # the signature itself is fine
    assert result.countersigned_at is None
    assert "countersignature ignored" in (result.detail or "")
    assert _check(path, at=FAR_FUTURE).status is SignatureStatus.UNTRUSTED


def test_time_stamping_certificate_cannot_sign_code() -> None:
    root = ac.load_pem_certificates(ROOT_PEM)
    verifier = ac.AuthenticodeVerifier(root)
    with pytest.raises(ac.UntrustedError, match="code signing"):
        verifier._check_chain(TSA_CERT, [], datetime.now(UTC), ExtendedKeyUsageOID.CODE_SIGNING)


def test_microsoft_roots_load() -> None:
    roots = ac.default_roots()
    assert len(roots) > 100
    assert any("Microsoft Root" in r.subject.rfc4514_string() for r in roots)


# --- Service -------------------------------------------------------------------------


def test_service_stores_results(tmp_path: Path, db: Database) -> None:
    folder = tmp_path / "bin"
    folder.mkdir()
    for name in ("app_v1.exe", "app_v2_signed.exe", "lib.dll"):
        (folder / name).write_bytes((FIXTURES / name).read_bytes())
    (folder / "readme.txt").write_text("x")
    outcome = SignatureService(db, trusted_roots=[ROOT_PEM]).analyze(folder)
    statuses = {i.rel_path: i.result.status.value for i in outcome.items}
    assert statuses == {"app_v1.exe": "not_signed", "app_v2_signed.exe": "valid",
                        "lib.dll": "not_signed"}  # fmt: skip
    rows = SignatureRepository(db).list_for_run(outcome.run.run_id)
    assert {r.rel_path for r in rows} == set(statuses)
    assert {r.method for r in rows} == {"asgard-authenticode/1"}
    assert outcome.run.summary["statuses"] == {"not_signed": 2, "valid": 1}
    assert verify_database(db).ok
    assert signature_checker() is not None


def test_unavailable_checker_is_reported_not_faked(
    tmp_path: Path, db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(signature_service, "availability", lambda: (False, "broken install"))
    assert signature_checker() is None
    with pytest.raises(UnsupportedOnPlatformError, match="broken install"):
        SignatureService(db).analyze(tmp_path)


# --- Cross-check with signify ---------------------------------------------------------


def _signify_usable() -> tuple[bool, str]:
    try:
        from signify.authenticode.signed_file import SignedPEFile  # noqa: F401
    except Exception as exc:  # not installed, or oscrypto cannot load OpenSSL here
        return False, f"signify unavailable: {type(exc).__name__}: {exc}"
    return True, ""


_SIGNIFY_OK, _SIGNIFY_REASON = _signify_usable()
_SIGNIFY_STATUS = {
    "OK": "valid",
    "NOT_SIGNED": "not_signed",
    "INVALID_DIGEST": "invalid_digest",
    "CERTIFICATE_ERROR": "untrusted",
    "PARSE_ERROR": "invalid",
    "VERIFY_ERROR": "invalid",
    "INCONSISTENT_DIGEST_ALGORITHM": "invalid",
}


def _signify_status(path: Path, trusted: bool) -> tuple[str, str]:
    from signify.authenticode.signed_file import SignedPEFile
    from signify.exceptions import SignedPEParseError
    from signify.x509 import Certificate, CertificateStore

    kwargs: dict[str, object] = {"signature_types": "embedded"}
    if trusted:
        kwargs["trusted_certificate_store"] = CertificateStore(
            [Certificate.from_pem(ROOT_PEM)], trusted=True
        )
    with path.open("rb") as handle:
        try:
            result, error = SignedPEFile(handle).explain_verify(**kwargs)
        except SignedPEParseError:
            return "not_pe", ""
    return _SIGNIFY_STATUS.get(result.name, f"signify:{result.name}"), repr(error)


def _agrees(ours: str, theirs: str) -> bool:
    """Equal verdicts, or the one documented policy difference.

    signify rejects a whole signature whose time stamp does not verify
    (COUNTERSIGNER_ERROR); Asgard ignores such a time stamp and checks the
    certificates at the current time instead. Neither reports ``valid``.
    """
    if theirs == "signify:COUNTERSIGNER_ERROR":
        return ours in {"untrusted", "invalid"}
    return ours == theirs


def _windows_samples() -> list[Path]:
    """Real signed and unsigned Windows binaries available on CI runners."""
    if sys.platform != "win32":
        return []
    base = Path(sys.base_prefix)
    candidates = [Path(sys.executable), base / "python.exe", base / "pythonw.exe"]
    candidates += sorted(base.glob("python3*.dll")) + sorted((base / "DLLs").glob("*.pyd"))[:5]
    system32 = Path("C:/Windows/System32")
    candidates += [system32 / n for n in ("ntoskrnl.exe", "notepad.exe", "kernel32.dll")]
    return [p for p in dict.fromkeys(candidates) if p.is_file()]


@pytest.mark.skipif(not _SIGNIFY_OK, reason=_SIGNIFY_REASON)
def test_cross_check_with_signify(tmp_path: Path) -> None:
    """Our verdicts must equal signify's on every sample we can produce or find."""
    signed = (FIXTURES / "app_v2_signed.exe").read_bytes()
    tampered = bytearray(signed)
    tampered[tampered.find(b"version two")] ^= 0x20
    legacy = _add_legacy_countersignature(signed, STAMP_TIME)
    samples = sorted(FIXTURES.glob("*.exe")) + sorted(FIXTURES.glob("*.dll"))
    samples += [
        _write(tmp_path, "tampered.exe", bytes(tampered)),
        _write(tmp_path, "legacy.exe", legacy),
    ]
    differences = []
    for trusted in (True, False):
        for path in samples:
            ours = _checker(trusted).check(str(path))
            theirs, why = _signify_status(path, trusted)
            if not _agrees(ours.status.value, theirs):
                differences.append(
                    (path.name, trusted, ours.status.value, ours.detail, theirs, why)
                )
    windows = _windows_samples()
    for path in windows:
        ours = _checker(trusted=False).check(str(path))
        theirs, why = _signify_status(path, trusted=False)
        if not _agrees(ours.status.value, theirs):
            differences.append((str(path), False, ours.status.value, ours.detail, theirs, why))
    print(f"cross-checked {2 * len(samples) + len(windows)} verdicts with signify")
    assert not differences, differences
