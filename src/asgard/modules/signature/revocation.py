"""Optional online revocation check of a verified certificate chain (OCSP, then CRL).

A certificate authority can withdraw ("revoke") a certificate before it expires,
for example because its private key was stolen. Only the authority knows, so this
check contacts the servers named in the certificates. It never runs by default.

Rules:

* Only chains that already lead to a trusted root are checked, so the server
  addresses come from certificates a trusted authority signed, never from an
  arbitrary file.
* Every certificate except the root is checked. OCSP is asked first; a CRL is used
  when OCSP gives no usable answer.
* An answer counts only if it is signed by the issuer (or by an OCSP responder the
  issuer delegated), names this certificate and is current. Anything else, including
  an unreachable server, is ``UNKNOWN``, never ``GOOD``.
* A signature with a verified time stamp from *before* the revocation stays valid
  (the Authenticode rule). If the authority states when the key became
  untrustworthy (invalidity date), the earlier of the two dates counts.

Not covered: delta CRLs, indirect CRLs, LDAP addresses, OCSP nonces, and the
certificate of the time-stamping authority.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID

from asgard.modules.signature.analyzer import RevocationStatus

TIMEOUT_S = 10.0
MAX_OCSP_BYTES = 1024 * 1024
MAX_CRL_BYTES = 32 * 1024 * 1024
MAX_URLS = 3  # per certificate and method
CLOCK_SKEW = timedelta(minutes=10)

Fetcher = Callable[[str, bytes | None, int], bytes]
"""``fetch(url, ocsp_request_or_None, max_bytes)``; raises ``OSError`` on failure."""


class _UnusableError(Exception):
    """An answer that must not be relied on, with the reason."""


@dataclass(frozen=True, slots=True)
class RevocationAnswer:
    """Combined result for a chain."""

    status: RevocationStatus
    detail: str


@dataclass(frozen=True, slots=True)
class _CertAnswer:
    status: RevocationStatus
    detail: str
    since: datetime | None = None  # when a revoked certificate stopped being trustworthy


def fetch_http(url: str, body: bytes | None, max_bytes: int) -> bytes:
    """GET ``url`` (or POST an OCSP request) over HTTP(S) with time and size limits."""
    if urlsplit(url).scheme.lower() not in ("http", "https"):
        raise OSError(f"unsupported address {url}")
    opener = urllib.request.OpenerDirector()
    # Built by hand: no file:, ftp: or data: handlers, also not after a redirect.
    for handler in (
        urllib.request.ProxyHandler(),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
        urllib.request.HTTPRedirectHandler(),
        urllib.request.UnknownHandler(),
    ):
        opener.add_handler(handler)
    headers = {"User-Agent": "Asgard"}
    if body is not None:
        headers["Content-Type"] = "application/ocsp-request"
    request = urllib.request.Request(url, data=body, headers=headers)
    deadline = time.monotonic() + 3 * TIMEOUT_S  # a slow drip must not hold the analysis
    chunks: list[bytes] = []
    size = 0
    try:
        with opener.open(request, timeout=TIMEOUT_S) as response:
            while chunk := response.read1(64 * 1024):
                size += len(chunk)
                if size > max_bytes:
                    raise OSError(f"answer larger than {max_bytes} bytes")
                if time.monotonic() > deadline:
                    raise OSError("the server is too slow")
                chunks.append(chunk)
    except OSError:
        raise
    except Exception as exc:  # http.client errors, malformed URLs
        raise OSError(f"{type(exc).__name__}: {exc}") from exc
    return b"".join(chunks)


class RevocationChecker:
    """Checks certificate chains; answers are cached for the life of the object.

    Use one instance per analysis: many files usually share the same certificates,
    and a server that did not answer is not asked again for every file.
    """

    def __init__(self, fetch: Fetcher = fetch_http) -> None:
        self._fetch = fetch
        self._downloads: dict[tuple[str, bytes | None], bytes | OSError] = {}
        self._answers: dict[tuple[bytes, bytes], _CertAnswer] = {}

    def check_chain(
        self,
        chain: Sequence[x509.Certificate],
        signed_at: datetime | None,
        now: datetime | None = None,
    ) -> RevocationAnswer:
        """Check a verified chain (signer first, trusted root last)."""
        at = now or datetime.now(UTC)
        if len(chain) < 2:
            return RevocationAnswer(
                RevocationStatus.UNKNOWN, "the signer is itself a trusted root; nothing to ask"
            )
        unknown = False
        notes: list[str] = []
        for cert, issuer in pairwise(chain):
            answer = self._certificate(cert, issuer, at)
            name = _common_name(cert)
            if answer.status is RevocationStatus.REVOKED:
                since = answer.since
                if signed_at is None or since is None or signed_at >= since:
                    return RevocationAnswer(RevocationStatus.REVOKED, f"{name}: {answer.detail}")
                notes.append(f"{name}: {answer.detail}, but the file was signed before that")
                continue
            unknown = unknown or answer.status is not RevocationStatus.GOOD
            notes.append(f"{name}: {answer.detail}")
        status = RevocationStatus.UNKNOWN if unknown else RevocationStatus.GOOD
        return RevocationAnswer(status, ", ".join(notes))

    # ------------------------------------------------------------ one certificate

    def _certificate(
        self, cert: x509.Certificate, issuer: x509.Certificate, at: datetime
    ) -> _CertAnswer:
        key = (cert.fingerprint(hashes.SHA256()), issuer.fingerprint(hashes.SHA256()))
        if key not in self._answers:
            self._answers[key] = self._ask(cert, issuer, at)
        return self._answers[key]

    def _ask(self, cert: x509.Certificate, issuer: x509.Certificate, at: datetime) -> _CertAnswer:
        problems: list[str] = []
        attempts: list[tuple[str, str, Callable[[str], _CertAnswer]]] = [
            ("OCSP", url, lambda u: self._ocsp(u, cert, issuer, at)) for url in _ocsp_urls(cert)
        ]
        attempts += [
            ("CRL", url, lambda u: self._crl(u, cert, issuer, at)) for url in _crl_urls(cert)
        ]
        for method, url, ask in attempts:
            try:
                return ask(url)
            except _UnusableError as exc:
                problems.append(f"{method}: {exc}")
            except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as exc:
                problems.append(f"{method}: {_reason(exc)}")
        if not attempts:
            problems.append("the certificate names no revocation server")
        return _CertAnswer(
            RevocationStatus.UNKNOWN, "no usable answer (" + "; ".join(problems) + ")"
        )

    def _download(self, url: str, body: bytes | None, limit: int) -> bytes:
        key = (url, body)
        if key not in self._downloads:
            try:
                self._downloads[key] = self._fetch(url, body, limit)
            except OSError as exc:
                self._downloads[key] = exc
        found = self._downloads[key]
        if isinstance(found, OSError):
            raise found
        return found

    # ----------------------------------------------------------------------- OCSP

    def _ocsp(
        self, url: str, cert: x509.Certificate, issuer: x509.Certificate, at: datetime
    ) -> _CertAnswer:
        # SHA-1 only identifies the issuer here (RFC 5019); it protects nothing.
        builder = ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA1())
        request = builder.build().public_bytes(Encoding.DER)
        response = ocsp.load_der_ocsp_response(self._download(url, request, MAX_OCSP_BYTES))
        if response.response_status is not ocsp.OCSPResponseStatus.SUCCESSFUL:
            raise _UnusableError(f"responder answered {response.response_status.name}")
        _verify_responder(response, issuer, at)
        single = _matching_response(response, cert, issuer)
        _require_current(single.this_update_utc, single.next_update_utc, at)
        if single.certificate_status is ocsp.OCSPCertStatus.GOOD:
            return _CertAnswer(
                RevocationStatus.GOOD, "not revoked (OCSP)" + _expired_note(cert, at)
            )
        if single.certificate_status is ocsp.OCSPCertStatus.REVOKED:
            return _revoked("OCSP", single.revocation_time_utc, single.revocation_reason, None)
        raise _UnusableError("the responder does not know this certificate")

    # ------------------------------------------------------------------------ CRL

    def _crl(
        self, url: str, cert: x509.Certificate, issuer: x509.Certificate, at: datetime
    ) -> _CertAnswer:
        data = self._download(url, None, MAX_CRL_BYTES)
        pem = data.lstrip()[:11] == b"-----BEGIN "
        crl = x509.load_pem_x509_crl(data) if pem else x509.load_der_x509_crl(data)
        if crl.issuer != cert.issuer:
            raise _UnusableError("the list was issued by someone else")
        key: Any = issuer.public_key()
        if not crl.is_signature_valid(key):
            raise _UnusableError("the list's signature is wrong")
        _require_current(crl.last_update_utc, crl.next_update_utc, at)
        _require_scope(crl, cert)
        entry = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
        if entry is None:
            return _CertAnswer(
                RevocationStatus.GOOD, "not revoked (CRL)" + _expired_note(cert, at)
            )
        reason = invalid_since = None
        for extension in entry.extensions:
            if isinstance(extension.value, x509.CRLReason):
                reason = extension.value.reason
            elif isinstance(extension.value, x509.InvalidityDate):
                invalid_since = extension.value.invalidity_date_utc
        if reason is x509.ReasonFlags.remove_from_crl:
            return _CertAnswer(RevocationStatus.GOOD, "not revoked (CRL, hold released)")
        return _revoked("CRL", entry.revocation_date_utc, reason, invalid_since)


# --- Checks on answers -------------------------------------------------------------


def _revoked(
    method: str,
    revoked_at: datetime | None,
    reason: x509.ReasonFlags | None,
    invalid_since: datetime | None,
) -> _CertAnswer:
    dates = [d for d in (revoked_at, invalid_since) if d is not None]
    since = min(dates) if dates else None
    text = f"revoked ({method})"
    if since is not None:
        text += f" since {since:%Y-%m-%dT%H:%M:%SZ}"
    if reason is not None:
        text += f", reason {reason.value}"
    return _CertAnswer(RevocationStatus.REVOKED, text, since)


def _require_current(start: datetime, end: datetime | None, at: datetime) -> None:
    if start > at + CLOCK_SKEW:
        raise _UnusableError("the answer is dated in the future (check this computer's clock)")
    if end is None:
        raise _UnusableError("the answer has no expiry date")
    if end < at - CLOCK_SKEW:
        raise _UnusableError(f"the answer is out of date since {end:%Y-%m-%dT%H:%M:%SZ}")


def _expired_note(cert: x509.Certificate, at: datetime) -> str:
    """Authorities may drop entries of expired certificates, so say when that applies."""
    if at <= cert.not_valid_after_utc:
        return ""
    return "; the certificate has expired, the authority may have removed older entries"


def _matching_response(
    response: ocsp.OCSPResponse, cert: x509.Certificate, issuer: x509.Certificate
) -> ocsp.OCSPSingleResponse:
    """The single response about ``cert`` (serial, issuer name and issuer key all match)."""
    name = issuer.subject.public_bytes()
    key = _key_bits(issuer)
    for single in response.responses:
        if single.serial_number != cert.serial_number:
            continue
        if (
            _digest(name, single.hash_algorithm) == single.issuer_name_hash
            and _digest(key, single.hash_algorithm) == single.issuer_key_hash
        ):
            return single
    raise _UnusableError("the answer is about another certificate")


def _verify_responder(response: ocsp.OCSPResponse, issuer: x509.Certificate, at: datetime) -> None:
    """The response must be signed by the issuer or by a responder it delegated."""
    if _signed_by(response, issuer):
        return
    for candidate in response.certificates:
        if not _signed_by(response, candidate):
            continue
        try:
            candidate.verify_directly_issued_by(issuer)
            usages = candidate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except (ValueError, TypeError, InvalidSignature, x509.ExtensionNotFound):
            continue
        if (
            ExtendedKeyUsageOID.OCSP_SIGNING in usages
            and candidate.not_valid_before_utc <= at <= candidate.not_valid_after_utc
        ):
            return
    raise _UnusableError("the answer is not signed by the certificate authority")


def _signed_by(response: ocsp.OCSPResponse, cert: x509.Certificate) -> bool:
    digest = response.signature_hash_algorithm
    if digest is None:
        return False
    key = cert.public_key()
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(response.signature, response.tbs_response_bytes, padding.PKCS1v15(), digest)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(response.signature, response.tbs_response_bytes, ec.ECDSA(digest))
        else:
            return False
    except InvalidSignature:
        return False
    return True


def _require_scope(crl: x509.CertificateRevocationList, cert: x509.Certificate) -> None:
    """Refuse lists that do not (or may not) cover ``cert``: silence would prove nothing."""
    for extension in crl.extensions:
        value = extension.value
        if isinstance(value, x509.IssuingDistributionPoint):
            if (
                value.indirect_crl
                or value.only_some_reasons
                or value.only_contains_attribute_certs
            ):
                raise _UnusableError("the list type is not supported")
            if value.only_contains_user_certs and _is_ca(cert):
                raise _UnusableError("the list does not cover CA certificates")
            if value.only_contains_ca_certs and not _is_ca(cert):
                raise _UnusableError("the list only covers CA certificates")
            if value.relative_name:
                raise _UnusableError("the list type is not supported")
            if value.full_name and not set(value.full_name) & set(_crl_names(cert)):
                raise _UnusableError("the list belongs to another group of certificates")
        elif extension.critical:  # for example a delta CRL
            raise _UnusableError("the list type is not supported")


# --- Certificate details -----------------------------------------------------------


def _ocsp_urls(cert: x509.Certificate) -> list[str]:
    try:
        access = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except (x509.ExtensionNotFound, ValueError):
        return []
    return _http_urls(
        [
            a.access_location
            for a in access
            if a.access_method == AuthorityInformationAccessOID.OCSP
        ]
    )


def _crl_names(cert: x509.Certificate) -> list[x509.GeneralName]:
    try:
        points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except (x509.ExtensionNotFound, ValueError):
        return []
    # Points with their own issuer or limited reasons would need indirect CRL support.
    return [n for p in points if not p.crl_issuer and not p.reasons for n in p.full_name or []]


def _crl_urls(cert: x509.Certificate) -> list[str]:
    return _http_urls(_crl_names(cert))


def _http_urls(names: Sequence[x509.GeneralName]) -> list[str]:
    urls = [n.value for n in names if isinstance(n, x509.UniformResourceIdentifier)]
    usable = [u for u in urls if u.lower().startswith(("http://", "https://"))]
    return list(dict.fromkeys(usable))[:MAX_URLS]


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def _key_bits(cert: x509.Certificate) -> bytes:
    """Contents of the subjectPublicKey BIT STRING (what OCSP hashes)."""
    from asn1crypto import keys

    spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    # The BIT STRING's contents start with one "unused bits" byte.
    return bytes(keys.PublicKeyInfo.load(spki)["public_key"].contents[1:])


def _digest(data: bytes, algorithm: hashes.HashAlgorithm) -> bytes:
    digest = hashes.Hash(algorithm)
    digest.update(data)
    return digest.finalize()


def _common_name(cert: x509.Certificate) -> str:
    names = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return str(names[0].value) if names else cert.subject.rfc4514_string()


def _reason(exc: BaseException) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"server answered HTTP {exc.code}"
    if isinstance(exc, urllib.error.URLError):
        return f"server not reachable: {exc.reason}"
    return str(exc) or type(exc).__name__
