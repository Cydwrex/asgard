"""Asgard's own Authenticode verification of embedded PE signatures.

The checks follow Microsoft's "Windows Authenticode Portable Executable Signature
Format" and RFC 5652 / RFC 3161. ASN.1 is parsed with :mod:`asn1crypto`. Hashes,
signatures and certificates use :mod:`cryptography`, which ships its own OpenSSL,
so the result does not depend on the system's OpenSSL version or distribution.

Steps, in order:

1. Locate the checksum, the certificate-table directory entry and the table itself
   in the PE headers; no table means *not signed*.
2. Parse the first ``WIN_CERT_TYPE_PKCS_SIGNED_DATA`` entry as CMS ``SignedData``
   carrying ``SpcIndirectDataContent`` (exactly one signer).
3. Hash the file the Authenticode way (everything except the checksum, the
   directory entry and the table) and compare with the signed digest.
4. Check the signer's ``messageDigest`` attribute and its RSA/ECDSA signature
   over the authenticated attributes.
5. Verify a time stamp if present (RFC 3161 or legacy PKCS #9 countersignature).
   A time stamp that does not verify is ignored, never trusted.
6. Build the certificate chain to a trusted root: issuer signatures, CA flags on
   intermediates, the code-signing EKU on the signer, and validity at the
   verified signing time (current time without a verified time stamp).

The checker fails closed: anything it cannot parse or does not implement is
reported as ``invalid`` or ``unsupported``, never as ``valid``.

Certificate revocation needs the network and is a separate, optional step
(:mod:`asgard.modules.signature.revocation`) that uses the chain found here.

Not covered: catalog (``.cat``) signatures,
verification of nested signatures beyond the first (they are counted), page
hashes, and per-root purpose restrictions from Microsoft's ``authroot.stl``.
"""

from __future__ import annotations

import hashlib
import struct
import warnings
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any, ClassVar

from asn1crypto import algos, cms, core, tsp
from asn1crypto import x509 as asn1_x509
from asn1crypto.parser import parse
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID

SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
SPC_PE_IMAGE_DATA = "1.3.6.1.4.1.311.2.1.15"
SPC_NESTED_SIGNATURE = "1.3.6.1.4.1.311.2.4.1"
MS_RFC3161_TIMESTAMP = "1.3.6.1.4.1.311.3.3.1"
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002
MAX_CHAIN_DEPTH = 10
_DER = Encoding.DER
_PURPOSES = {
    ExtendedKeyUsageOID.CODE_SIGNING: "code signing",
    ExtendedKeyUsageOID.TIME_STAMPING: "time stamping",
}

_DIGESTS: dict[str, tuple[Any, type[hashes.HashAlgorithm]]] = {
    "sha1": (hashlib.sha1, hashes.SHA1),
    "sha256": (hashlib.sha256, hashes.SHA256),
    "sha384": (hashlib.sha384, hashes.SHA384),
    "sha512": (hashlib.sha512, hashes.SHA512),
}


class NotPEError(Exception):
    """The data is not a PE image whose headers allow Authenticode."""


class NotSignedError(Exception):
    """The PE image has no embedded Authenticode signature."""


class InvalidSignatureError(Exception):
    """The signature structure is malformed or a cryptographic check failed."""


class DigestMismatchError(Exception):
    """The file's Authenticode hash differs from the signed one."""


class UntrustedError(Exception):
    """The signature is intact but the certificate chain is not acceptable."""


class UnsupportedError(Exception):
    """The signature uses a feature this checker does not implement."""


# --- ASN.1 types not defined by asn1crypto -----------------------------------------


class _SpcAttributeTypeAndOptionalValue(core.Sequence):  # type: ignore[misc]  # untyped library
    _fields: ClassVar[list[Any]] = [
        ("type", core.ObjectIdentifier),
        ("value", core.Any, {"optional": True}),
    ]


class _DigestInfo(core.Sequence):  # type: ignore[misc]  # untyped library
    _fields: ClassVar[list[Any]] = [
        ("digest_algorithm", algos.DigestAlgorithm),
        ("digest", core.OctetString),
    ]


class _SpcIndirectDataContent(core.Sequence):  # type: ignore[misc]  # untyped library
    _fields: ClassVar[list[Any]] = [
        ("data", _SpcAttributeTypeAndOptionalValue),
        ("message_digest", _DigestInfo),
    ]


# --- PE layout ---------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PELayout:
    """Byte ranges that Authenticode excludes from the image hash."""

    omit: tuple[tuple[int, int], ...]  # (start, length), sorted
    cert_table: tuple[int, int] | None  # (start, length)


def pe_layout(data: bytes) -> PELayout:
    """Find checksum, certificate-table entry and table. Raises :class:`NotPEError`."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise NotPEError("no MZ header")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe : pe + 4] != b"PE\0\0":
        raise NotPEError("no PE signature")
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    if opt + opt_size > len(data) or opt_size < 68:
        raise NotPEError("optional header too small or truncated")
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x10B:
        rva_count_at, entry_at = opt + 92, opt + 128
    elif magic == 0x20B:
        rva_count_at, entry_at = opt + 108, opt + 144
    else:
        raise NotPEError(f"unknown optional header magic {magic:#x}")
    omit = [(opt + 64, 4)]
    cert_table: tuple[int, int] | None = None
    if opt + opt_size >= entry_at + 8 and struct.unpack_from("<I", data, rva_count_at)[0] >= 5:
        omit.append((entry_at, 8))
        address, size = struct.unpack_from("<II", data, entry_at)
        if size and address >= opt + opt_size and address + size <= len(data):
            cert_table = (address, size)
            omit.append(cert_table)
    return PELayout(tuple(sorted(omit)), cert_table)


def authenticode_hash(data: bytes, layout: PELayout, algorithm: str) -> bytes:
    """Hash of the image with the Authenticode exclusions."""
    hasher = _DIGESTS[algorithm][0]()
    view = memoryview(data)
    position = 0
    for start, length in layout.omit:
        hasher.update(view[position:start])
        position = start + length
    hasher.update(view[position:])
    return bytes(hasher.digest())


def certificate_entries(data: bytes, layout: PELayout) -> list[tuple[int, bytes]]:
    """``(type, blob)`` of each ``WIN_CERTIFICATE`` in the table."""
    if layout.cert_table is None:
        raise NotSignedError("no certificate table")
    start, size = layout.cert_table
    end = start + size
    entries: list[tuple[int, bytes]] = []
    position = start
    while position + 8 <= end:
        length, _revision, cert_type = struct.unpack_from("<IHH", data, position)
        if length <= 8 or position + length > end:
            raise InvalidSignatureError("bad WIN_CERTIFICATE length")
        entries.append((cert_type, data[position + 8 : position + length]))
        position += length + (-length % 8)
    if not entries:
        raise NotSignedError("empty certificate table")
    return entries


# --- Results -----------------------------------------------------------------------


@dataclass(slots=True)
class Verification:
    """What the checker found; the caller maps exceptions to statuses."""

    signer: x509.Certificate | None = None
    digest_algorithm: str | None = None
    signed_at: datetime | None = None  # verified time stamp, if any
    chain: tuple[x509.Certificate, ...] = ()  # signer ... trusted root, once verified
    notes: list[str] = field(default_factory=list)


# --- Verification ------------------------------------------------------------------


@lru_cache(maxsize=1)
def default_roots() -> tuple[x509.Certificate, ...]:
    """Microsoft's trusted root certificates as shipped by :mod:`mscerts`."""
    import mscerts

    with open(mscerts.where(), "rb") as handle:
        return load_pem_certificates(handle.read())


def load_pem_certificates(pem: bytes) -> tuple[x509.Certificate, ...]:
    """Load every PEM certificate that parses; skip the ones that do not."""
    out: list[x509.Certificate] = []
    marker = b"-----END CERTIFICATE-----"
    for chunk in pem.split(marker):
        begin = chunk.find(b"-----BEGIN CERTIFICATE-----")
        if begin < 0:
            continue
        try:
            with warnings.catch_warnings():  # a few old roots have non-positive serials
                warnings.simplefilter("ignore")
                out.append(x509.load_pem_x509_certificate(chunk[begin:] + marker))
        except ValueError:
            continue
    return tuple(out)


class AuthenticodeVerifier:
    """Verifies the embedded signature of PE image bytes against trust anchors."""

    def __init__(
        self, roots: Sequence[x509.Certificate] | None = None, now: datetime | None = None
    ) -> None:
        """``roots`` replace Microsoft's roots; ``now`` fixes the clock (tests)."""
        self._roots = tuple(default_roots() if roots is None else roots)
        self._root_der = {r.public_bytes(_DER) for r in self._roots}
        self._roots_by_subject: dict[bytes, list[x509.Certificate]] = {}
        for root in self._roots:
            self._roots_by_subject.setdefault(_name_der(root, "subject"), []).append(root)
        self._now = now

    def verify(self, data: bytes, result: Verification) -> None:
        """Fill ``result``; raise one of this module's errors unless the signature is valid."""
        layout = pe_layout(data)
        entries = certificate_entries(data, layout)
        signed = [
            blob for cert_type, blob in entries if cert_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA
        ]
        if not signed:
            raise UnsupportedError("certificate table has no PKCS #7 signature")
        if len(entries) > 1:
            result.notes.append(f"{len(entries) - 1} further certificate table entries ignored")
        signed_data = _load_signed_data(signed[0])
        signer_info = _single_signer(signed_data)
        pool = _certificates(signed_data)
        result.signer = _find_signer(signer_info, pool)

        indirect = _indirect_data(signed_data)
        algorithm = _digest_name(signer_info["digest_algorithm"])
        result.digest_algorithm = algorithm
        if _digest_name(indirect["message_digest"]["digest_algorithm"]) != algorithm:
            raise InvalidSignatureError("digest algorithms of content and signer differ")
        if indirect["data"]["type"].dotted != SPC_PE_IMAGE_DATA:
            raise InvalidSignatureError("signed content is not PE image data")
        expected = indirect["message_digest"]["digest"].native
        if authenticode_hash(data, layout, algorithm) != expected:
            raise DigestMismatchError("file content differs from the signed hash")

        _verify_signer_info(signer_info, result.signer, indirect.contents, SPC_INDIRECT_DATA)

        nested = _unsigned_values(signer_info, SPC_NESTED_SIGNATURE)
        if nested:
            result.notes.append(f"{len(nested)} nested signature(s) present, not verified")
        result.signed_at = self._timestamp(signer_info, pool, result.notes)
        at = result.signed_at or self._now or datetime.now(UTC)
        result.chain = self._check_chain(result.signer, pool, at, ExtendedKeyUsageOID.CODE_SIGNING)

    # Time stamps ---------------------------------------------------------------

    def _timestamp(
        self, signer_info: cms.SignerInfo, pool: list[x509.Certificate], notes: list[str]
    ) -> datetime | None:
        """Verified signing time from a time stamp, or ``None`` (with a note)."""
        signature = signer_info["signature"].native
        for value in _unsigned_values(signer_info, MS_RFC3161_TIMESTAMP):
            try:
                return self._rfc3161(value, signature, pool)
            except (InvalidSignatureError, UntrustedError, UnsupportedError, ValueError) as exc:
                notes.append(f"RFC 3161 time stamp ignored: {exc}")
        for value in _unsigned_values(signer_info, "1.2.840.113549.1.9.6"):
            try:
                return self._countersignature(value, signature, pool)
            except (InvalidSignatureError, UntrustedError, UnsupportedError, ValueError) as exc:
                notes.append(f"countersignature ignored: {exc}")
        return None

    def _rfc3161(
        self, value: Any, signature: bytes, outer_pool: list[x509.Certificate]
    ) -> datetime:
        token = cms.ContentInfo.load(value.dump())
        if token["content_type"].native != "signed_data":
            raise InvalidSignatureError("time stamp is not SignedData")
        signed_data = token["content"]
        encap = signed_data["encap_content_info"]
        if encap["content_type"].native != "tst_info":
            raise InvalidSignatureError("time stamp content is not TSTInfo")
        tst_der = bytes(encap["content"])
        tst_info = tsp.TSTInfo.load(tst_der)
        imprint = tst_info["message_imprint"]
        imprint_algorithm = _digest_name(imprint["hash_algorithm"])
        if _DIGESTS[imprint_algorithm][0](signature).digest() != imprint["hashed_message"].native:
            raise InvalidSignatureError("time stamp does not cover this signature")
        signer_info = _single_signer(signed_data)
        pool = _certificates(signed_data) + outer_pool
        tsa = _find_signer(signer_info, pool)
        _verify_signer_info(signer_info, tsa, tst_der, "tst_info")
        signed_at = _aware(tst_info["gen_time"].native)
        self._check_chain(tsa, pool, signed_at, ExtendedKeyUsageOID.TIME_STAMPING)
        return signed_at

    def _countersignature(
        self, value: Any, signature: bytes, pool: list[x509.Certificate]
    ) -> datetime:
        signer_info = cms.SignerInfo.load(value.dump())
        tsa = _find_signer(signer_info, pool)
        _verify_signer_info(signer_info, tsa, signature, None)
        times = _signed_values(signer_info, "signing_time")
        if len(times) != 1:
            raise InvalidSignatureError("countersignature has no signing time")
        signed_at = _aware(times[0].native)
        self._check_chain(tsa, pool, signed_at, ExtendedKeyUsageOID.TIME_STAMPING)
        return signed_at

    # Certificate chain ---------------------------------------------------------

    def _check_chain(
        self,
        leaf: x509.Certificate,
        pool: list[x509.Certificate],
        at: datetime,
        purpose: x509.ObjectIdentifier,
    ) -> tuple[x509.Certificate, ...]:
        """The verified chain from ``leaf`` to a trusted root; raises :class:`UntrustedError`."""
        try:
            usages = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            raise UntrustedError("certificate has no extended key usage") from None
        if purpose not in usages:
            raise UntrustedError(
                f"certificate is not valid for {_PURPOSES.get(purpose, purpose.dotted_string)}"
            )
        current = leaf
        seen: set[bytes] = set()
        chain: list[x509.Certificate] = []
        for _depth in range(MAX_CHAIN_DEPTH):
            der = current.public_bytes(_DER)
            chain.append(current)
            if der in self._root_der:
                return tuple(chain)
            if der in seen:
                break
            seen.add(der)
            if current is not leaf:
                _require_ca(current)
            _require_valid_at(current, at)
            issuer = self._issuer_of(current, pool)
            if issuer is None:
                raise UntrustedError(
                    f"no trusted root for {current.issuer.rfc4514_string() or 'issuer'}"
                )
            current = issuer
        raise UntrustedError("certificate chain too long or circular")

    def _issuer_of(
        self, cert: x509.Certificate, pool: Iterable[x509.Certificate]
    ) -> x509.Certificate | None:
        issuer = _name_der(cert, "issuer")
        candidates = list(self._roots_by_subject.get(issuer, ()))
        candidates += [c for c in pool if _name_der(c, "subject") == issuer and c != cert]
        for candidate in candidates:
            try:
                cert.verify_directly_issued_by(candidate)
            except (ValueError, TypeError, InvalidSignature):
                continue
            return candidate
        return None


# --- Helpers -----------------------------------------------------------------------


def _name_der(cert: x509.Certificate, which: str) -> bytes:
    """DER of the certificate's ``subject`` or ``issuer`` name."""
    with warnings.catch_warnings():  # over-long attributes in a few old roots
        warnings.simplefilter("ignore")
        name: x509.Name = getattr(cert, which)
        return name.public_bytes()


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _load_signed_data(blob: bytes) -> cms.SignedData:
    try:
        info = cms.ContentInfo.load(blob)
        if info["content_type"].native != "signed_data":
            raise InvalidSignatureError("PKCS #7 content is not SignedData")
        signed_data = info["content"]
    except (ValueError, TypeError, KeyError) as exc:
        raise InvalidSignatureError(f"cannot parse PKCS #7: {exc}") from None
    if not isinstance(signed_data, cms.SignedData):
        raise InvalidSignatureError("PKCS #7 content is not SignedData")
    return signed_data


def _indirect_data(signed_data: cms.SignedData) -> _SpcIndirectDataContent:
    encap = signed_data["encap_content_info"]
    if encap["content_type"].dotted != SPC_INDIRECT_DATA:
        raise InvalidSignatureError("signed content is not SpcIndirectDataContent")
    content = encap["content"]
    try:
        # Re-read our own way: other libraries (signify) may register a spec for this OID.
        raw = content.dump()
        class_, _method, tag, _header, inner, _trailer = parse(raw)
        if (class_, tag) == (2, 0):  # [0] EXPLICIT wrapper kept by asn1crypto
            raw = inner
        indirect: _SpcIndirectDataContent = _SpcIndirectDataContent.load(raw)
        indirect["message_digest"].native  # noqa: B018 - parse now, fail here if malformed
    except (ValueError, TypeError) as exc:
        raise InvalidSignatureError(f"cannot parse SpcIndirectDataContent: {exc}") from None
    return indirect


def _single_signer(signed_data: cms.SignedData) -> cms.SignerInfo:
    signers = signed_data["signer_infos"]
    if len(signers) != 1:
        raise InvalidSignatureError(f"expected one signer, found {len(signers)}")
    return signers[0]


def _certificates(signed_data: cms.SignedData) -> list[x509.Certificate]:
    out: list[x509.Certificate] = []
    for choice in signed_data["certificates"] or []:
        if choice.name != "certificate":
            continue
        try:
            out.append(x509.load_der_x509_certificate(choice.chosen.dump()))
        except ValueError:
            continue  # unparseable extras cannot help build a chain
    return out


def _find_signer(
    signer_info: cms.SignerInfo, pool: Iterable[x509.Certificate]
) -> x509.Certificate:
    sid = signer_info["sid"]
    for cert in pool:
        if sid.name == "issuer_and_serial_number":
            ref = sid.chosen
            if cert.serial_number != ref["serial_number"].native:
                continue
            parsed = asn1_x509.Certificate.load(cert.public_bytes(_DER))
            if parsed.issuer == ref["issuer"]:
                return cert
        else:
            try:
                ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
            except x509.ExtensionNotFound:
                continue
            if ski.value.digest == sid.chosen.native:
                return cert
    raise InvalidSignatureError("signer certificate is missing from the signature")


def _digest_name(algorithm: algos.DigestAlgorithm) -> str:
    name = algorithm["algorithm"].native
    if name not in _DIGESTS:
        raise UnsupportedError(f"digest algorithm {name} is not supported")
    return str(name)


def _signed_values(signer_info: cms.SignerInfo, name: str) -> list[Any]:
    attrs = signer_info["signed_attrs"]
    if not attrs:
        return []
    return [
        v
        for a in attrs
        if a["type"].native == name or a["type"].dotted == name
        for v in a["values"]
    ]


def _unsigned_values(signer_info: cms.SignerInfo, oid: str) -> list[Any]:
    attrs = signer_info["unsigned_attrs"]
    if not attrs:
        return []
    return [v for a in attrs if a["type"].dotted == oid for v in a["values"]]


def _verify_signer_info(
    signer_info: cms.SignerInfo,
    cert: x509.Certificate,
    content: bytes,
    content_type: str | None,
) -> None:
    """Check ``messageDigest`` (and ``contentType``) then the signature over the attributes."""
    algorithm = _digest_name(signer_info["digest_algorithm"])
    attrs = signer_info["signed_attrs"]
    if not attrs:
        raise InvalidSignatureError("signer has no authenticated attributes")
    if content_type is not None:
        types = _signed_values(signer_info, "content_type")
        if len(types) != 1 or content_type not in (types[0].native, types[0].dotted):
            raise InvalidSignatureError("contentType attribute does not match")
    digests = _signed_values(signer_info, "message_digest")
    if len(digests) != 1 or digests[0].native != _DIGESTS[algorithm][0](content).digest():
        raise InvalidSignatureError("messageDigest attribute does not match")
    signed_bytes = b"\x31" + attrs.dump()[1:]  # DER SET OF, as signed (RFC 5652 5.4)
    _verify_signature(cert, signer_info, signed_bytes, _DIGESTS[algorithm][1]())


def _verify_signature(
    cert: x509.Certificate,
    signer_info: cms.SignerInfo,
    data: bytes,
    digest: hashes.HashAlgorithm,
) -> None:
    scheme = signer_info["signature_algorithm"].signature_algo
    signature = signer_info["signature"].native
    key = cert.public_key()
    try:
        if scheme == "rsassa_pkcs1v15" and isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, data, padding.PKCS1v15(), digest)
        elif scheme == "ecdsa" and isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, data, ec.ECDSA(digest))
        else:
            raise UnsupportedError(f"signature scheme {scheme} is not supported")
    except InvalidSignature:
        raise InvalidSignatureError(
            "signature over the authenticated attributes is wrong"
        ) from None


def _require_ca(cert: x509.Certificate) -> None:
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        constraints = None
    if constraints is None or not constraints.ca:
        raise UntrustedError(f"{cert.subject.rfc4514_string()} is not a CA certificate")


def _require_valid_at(cert: x509.Certificate, at: datetime) -> None:
    if not cert.not_valid_before_utc <= at <= cert.not_valid_after_utc:
        raise UntrustedError(
            f"{cert.subject.rfc4514_string()} is not valid at {at:%Y-%m-%dT%H:%M:%SZ}"
        )
