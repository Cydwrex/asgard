"""Module D: Authenticode signature check of PE files.

Verification is Asgard's own (:mod:`asgard.modules.signature.authenticode`): it
runs the same way on Windows and on any Linux because it only needs
:mod:`cryptography` (which bundles OpenSSL) and :mod:`asn1crypto`. Trust anchors are
Microsoft's root list shipped by :mod:`mscerts`, not the operating system's store.

Limits (also printed in reports):

* Only **embedded** signatures are checked. Windows system files signed
  through security catalogs therefore show as ``not_signed``.
* Certificate revocation (OCSP/CRL) is only checked when a
  :class:`~asgard.modules.signature.revocation.RevocationChecker` is passed in,
  because it contacts the certificate authority over the network.
* Only the first signature is verified; nested signatures are counted.
* ``not_signed`` is an observation, never a verdict about the file.
"""

from __future__ import annotations

import os
import struct
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from asgard.core.ports import PlatformAdapter
from asgard.core.walker import error_code_for

if TYPE_CHECKING:
    from asgard.modules.signature.revocation import RevocationChecker

METHOD = "asgard-authenticode/1"
MAX_SIGNED_BYTES = 512 * 1024 * 1024


class SignatureStatus(StrEnum):
    """Outcome of a signature check (stored verbatim)."""

    VALID = "valid"
    NOT_SIGNED = "not_signed"
    INVALID_DIGEST = "invalid_digest"  # file changed after it was signed
    UNTRUSTED = "untrusted"  # certificate chain or validity problem
    REVOKED = "revoked"  # intact, but the CA withdrew a certificate of the chain
    INVALID = "invalid"  # signature structure could not be verified
    UNSUPPORTED = "unsupported"  # uses a feature the checker does not implement
    NOT_PE = "not_pe"
    ERROR = "error"  # file could not be read or the checker failed


class RevocationStatus(StrEnum):
    """Outcome of the optional online revocation check."""

    NOT_CHECKED = "not_checked"  # not requested, or the signature is not valid anyway
    GOOD = "good"
    REVOKED = "revoked"
    UNKNOWN = "unknown"  # no usable answer from the certificate authority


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
    revocation: RevocationStatus = RevocationStatus.NOT_CHECKED

    def as_row(self) -> dict[str, Any]:
        """Values for ``signature_results`` (a revocation check is part of ``detail``)."""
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
    """Whether signature checking can run here, and why not."""
    try:
        import asn1crypto  # noqa: F401
        import mscerts  # noqa: F401
        from cryptography.hazmat.backends.openssl import backend
    except Exception as exc:  # a broken installation, reported instead of faked
        return False, f"Signature checking needs cryptography, asn1crypto and mscerts: {exc}"
    return True, f"built-in Authenticode verifier ({backend.openssl_version_text()})"


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class SignatureChecker:
    """Checks PE files read through the platform adapter's read-only open."""

    def __init__(
        self,
        adapter: PlatformAdapter,
        trusted_roots: Iterable[bytes] = (),
        clock: Callable[[], datetime] | None = None,
        revocation: RevocationChecker | None = None,
    ) -> None:
        """``trusted_roots`` (PEM bytes) replace the default roots; ``clock`` is for tests.

        With ``revocation`` every valid signature is also checked online.
        """
        self._adapter = adapter
        self._roots = tuple(trusted_roots)
        self._clock = clock
        self._revocation = revocation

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
        if len(data) > MAX_SIGNED_BYTES:  # grew after the size check; never judge a part
            return SignatureResult(SignatureStatus.ERROR, detail="file too large to check")
        if data[:2] != b"MZ":
            return SignatureResult(SignatureStatus.NOT_PE, detail="no MZ header")
        return self.check_bytes(data)

    def check_bytes(self, data: bytes) -> SignatureResult:
        """Check PE image bytes; every failure becomes a non-valid status."""
        from asgard.modules.signature import authenticode as ac

        roots = None
        if self._roots:
            roots = [c for pem in self._roots for c in ac.load_pem_certificates(pem)]
        now = self._clock() if self._clock else None
        found = ac.Verification()
        status = SignatureStatus.VALID
        problem: str | None = None
        try:
            ac.AuthenticodeVerifier(roots, now).verify(data, found)
        except ac.NotPEError as exc:
            return SignatureResult(SignatureStatus.NOT_PE, detail=str(exc))
        except ac.NotSignedError:
            return SignatureResult(
                SignatureStatus.NOT_SIGNED, detail="no embedded Authenticode signature"
            )
        except ac.DigestMismatchError as exc:
            status, problem = SignatureStatus.INVALID_DIGEST, str(exc)
        except ac.UntrustedError as exc:
            status, problem = SignatureStatus.UNTRUSTED, str(exc)
        except ac.UnsupportedError as exc:
            status, problem = SignatureStatus.UNSUPPORTED, str(exc)
        except ac.InvalidSignatureError as exc:
            status, problem = SignatureStatus.INVALID, str(exc)
        except (ValueError, TypeError, KeyError, IndexError, struct.error) as exc:
            # malformed ASN.1 or headers: fail closed
            status, problem = SignatureStatus.INVALID, f"malformed signature: {exc}"
        except Exception as exc:  # a checker bug must not stop a whole analysis
            status, problem = SignatureStatus.ERROR, f"{type(exc).__name__}: {exc}"
        result = _result(status, found, problem)
        if self._revocation is None or status is not SignatureStatus.VALID:
            return result
        return _with_revocation(result, self._revocation, found, now)


def _result(status: SignatureStatus, found: Any, problem: str | None) -> SignatureResult:
    notes = ([problem] if problem else []) + list(found.notes)
    if found.digest_algorithm:
        notes.append(f"digest {found.digest_algorithm}")
    cert = found.signer
    return SignatureResult(
        status,
        signer_subject=cert.subject.rfc4514_string() if cert else None,
        issuer=cert.issuer.rfc4514_string() if cert else None,
        serial=format(cert.serial_number, "x") if cert else None,
        not_before=_iso(cert.not_valid_before_utc) if cert else None,
        not_after=_iso(cert.not_valid_after_utc) if cert else None,
        countersigned_at=_iso(found.signed_at),
        detail="; ".join(notes) or None,
    )


def _with_revocation(
    result: SignatureResult, checker: RevocationChecker, found: Any, now: datetime | None
) -> SignatureResult:
    """``result`` of a valid signature after asking the certificate authorities."""
    try:
        answer = checker.check_chain(found.chain, found.signed_at, now)
        state, text = answer.status, answer.detail
    except Exception as exc:  # hostile or broken server data must not stop an analysis
        state, text = RevocationStatus.UNKNOWN, f"{type(exc).__name__}: {exc}"
    return replace(
        result,
        status=SignatureStatus.REVOKED if state is RevocationStatus.REVOKED else result.status,
        revocation=state,
        detail="; ".join(p for p in (result.detail, f"revocation {state.value}: {text}") if p),
    )
