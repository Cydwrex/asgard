"""Module D: Authenticode signature check of PE files with :mod:`signify`.

signify parses and verifies the embedded signature in pure Python and the same
way on Windows and Linux; trust anchors are the Microsoft root list shipped
with signify (``mscerts``), not the operating system's store.

Limits (also printed in reports):

* Only **embedded** signatures are checked. Windows system files signed
  through security catalogs therefore show as ``not_signed``.
* Certificate revocation (CRL/OCSP) is not checked.
* ``not_signed`` is an observation, never a verdict about the file.
"""

from __future__ import annotations

import io
import os
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from asgard.core.ports import PlatformAdapter
from asgard.core.walker import error_code_for

METHOD = "signify"
MAX_SIGNED_BYTES = 512 * 1024 * 1024


class SignatureStatus(StrEnum):
    """Outcome of a signature check (stored verbatim)."""

    VALID = "valid"
    NOT_SIGNED = "not_signed"
    INVALID_DIGEST = "invalid_digest"  # file changed after it was signed
    UNTRUSTED = "untrusted"  # certificate chain or validity problem
    INVALID = "invalid"  # signature structure could not be verified
    NOT_PE = "not_pe"
    ERROR = "error"  # file could not be read or the checker failed


@dataclass(frozen=True, slots=True)
class SignatureResult:
    """Signature status plus signer details when a signature was found."""

    status: SignatureStatus
    signer_subject: str | None = None
    issuer: str | None = None
    serial: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    countersigned_at: str | None = None
    detail: str | None = None
    method: str = METHOD

    def as_row(self) -> dict[str, Any]:
        """Values for ``signature_results``."""
        return {
            "status": self.status.value,
            "signer_subject": self.signer_subject,
            "issuer": self.issuer,
            "serial": self.serial,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "countersigned_at": self.countersigned_at,
            "method": self.method,
            "detail": self.detail,
        }


def availability() -> tuple[bool, str]:
    """Whether signify can run here, and why not.

    signify needs :mod:`oscrypto`, which loads the system OpenSSL on Linux.
    """
    try:
        import signify.authenticode  # noqa: F401
    except Exception as exc:  # ImportError or oscrypto's LibraryNotFoundError
        hint = ""
        if type(exc).__name__ == "LibraryNotFoundError":
            hint = (
                " (oscrypto 1.3.0, used by signify, cannot read OpenSSL version numbers "
                "with two-digit parts such as 3.0.13)"
            )
        return False, f"Signature checking needs signify: {type(exc).__name__}: {exc}{hint}"
    return True, "signify is available"


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


_STATUS_MAP = {
    "OK": SignatureStatus.VALID,
    "NOT_SIGNED": SignatureStatus.NOT_SIGNED,
    "INVALID_DIGEST": SignatureStatus.INVALID_DIGEST,
    "CERTIFICATE_ERROR": SignatureStatus.UNTRUSTED,
    "PARSE_ERROR": SignatureStatus.INVALID,
    "VERIFY_ERROR": SignatureStatus.INVALID,
    "INCONSISTENT_DIGEST_ALGORITHM": SignatureStatus.INVALID,
    "UNKNOWN_ERROR": SignatureStatus.ERROR,
}


class SignatureChecker:
    """Checks PE files read through the platform adapter's read-only open."""

    def __init__(self, adapter: PlatformAdapter, trusted_roots: Iterable[bytes] = ()) -> None:
        """``trusted_roots`` (PEM bytes) replace the default trust anchors; used by tests."""
        self._adapter = adapter
        self._roots = tuple(trusted_roots)

    def check(self, path: str) -> SignatureResult:
        """Check one file. Never raises for file or signature problems."""
        try:
            if os.lstat(path).st_size > MAX_SIGNED_BYTES:
                return SignatureResult(SignatureStatus.ERROR, detail="file too large to check")
            with self._adapter.open_readonly(path) as stream:
                data = stream.read(MAX_SIGNED_BYTES + 1)
        except OSError as exc:
            return SignatureResult(
                SignatureStatus.ERROR, detail=f"{error_code_for(exc)}: {exc.strerror or exc}"
            )
        if data[:2] != b"MZ":
            return SignatureResult(SignatureStatus.NOT_PE, detail="no MZ header")
        try:
            return self._check_bytes(data)
        except Exception as exc:  # a checker bug must not stop a whole analysis
            return SignatureResult(SignatureStatus.ERROR, detail=f"{type(exc).__name__}: {exc}")

    def _check_bytes(self, data: bytes) -> SignatureResult:
        from signify.authenticode.signed_file import SignedPEFile
        from signify.exceptions import SignedPEParseError
        from signify.x509 import Certificate, CertificateStore

        kwargs: dict[str, Any] = {"signature_types": "embedded"}
        if self._roots:
            store = CertificateStore(
                [Certificate.from_pem(pem) for pem in self._roots], trusted=True
            )
            kwargs["trusted_certificate_store"] = store
        try:
            signed = SignedPEFile(io.BytesIO(data))
            result, error = signed.explain_verify(**kwargs)
        except SignedPEParseError as exc:
            return SignatureResult(SignatureStatus.NOT_PE, detail=str(exc))
        status = _STATUS_MAP.get(result.name, SignatureStatus.ERROR)
        if status is SignatureStatus.NOT_SIGNED:
            return SignatureResult(status, detail="no embedded Authenticode signature")
        d = self._signer_details(signed)
        return SignatureResult(
            status,
            signer_subject=d.get("signer_subject"),
            issuer=d.get("issuer"),
            serial=d.get("serial"),
            not_before=d.get("not_before"),
            not_after=d.get("not_after"),
            countersigned_at=d.get("countersigned_at"),
            detail=None if error is None else f"{type(error).__name__}: {error}",
        )

    @staticmethod
    def _signer_details(signed: Any) -> dict[str, str | None]:
        """Signer certificate fields of the first embedded signature (best effort)."""
        try:
            signature = next(iter(signed.iter_embedded_signatures()))
        except Exception:
            return {}
        info = signature.signer_info
        out: dict[str, str | None] = {
            "issuer": info.issuer.dn,
            "serial": format(info.serial_number, "x"),
        }
        for cert in signature.certificates:
            if cert.serial_number == info.serial_number and cert.issuer == info.issuer:
                out["signer_subject"] = cert.subject.dn
                out["not_before"] = _iso(cert.valid_from)
                out["not_after"] = _iso(cert.valid_to)
                break
        counter = getattr(info, "countersigner", None)
        if counter is not None:
            out["countersigned_at"] = _iso(getattr(counter, "signing_time", None))
        return out
