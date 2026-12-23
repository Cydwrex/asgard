"""Online revocation check: a test CA, an HTTP server on this machine, real signed files."""

from __future__ import annotations

import struct
import sys
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from asn1crypto import cms
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

from asgard.modules.signature import RevocationStatus, SignatureChecker, SignatureStatus
from asgard.modules.signature import authenticode as ac
from asgard.modules.signature.revocation import RevocationChecker, fetch_http
from asgard.platform import get_platform_adapter
from asgard.services.signature_service import SignatureService
from asgard.storage.database import Database
from asgard.storage.repositories import SignatureRepository

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "pe"
NOW = datetime.now(UTC).replace(microsecond=0)
DAY = timedelta(days=1)
DER = serialization.Encoding.DER
OCSP_URL = "http://ca.test/ocsp"
CRL_URL = "http://ca.test/list.crl"
Key = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey


def _name(text: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def _cert(
    subject: str,
    key: Key,
    issuer: tuple[x509.Certificate, Key] | None = None,
    *,
    ca: bool = False,
    usage: x509.ObjectIdentifier | None = None,
    ocsp_url: str | None = None,
    crl_url: str | None = None,
    until: datetime = NOW + 365 * DAY,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(issuer[0].subject if issuer else _name(subject))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - 400 * DAY)
        .not_valid_after(until)
        .add_extension(x509.BasicConstraints(ca, None), critical=True)
    )
    if usage is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    if ocsp_url:
        location = x509.UniformResourceIdentifier(ocsp_url)
        access = x509.AccessDescription(AuthorityInformationAccessOID.OCSP, location)
        builder = builder.add_extension(x509.AuthorityInformationAccess([access]), critical=False)
    if crl_url:
        point = x509.DistributionPoint([x509.UniformResourceIdentifier(crl_url)], None, None, None)
        builder = builder.add_extension(x509.CRLDistributionPoints([point]), critical=False)
    return builder.sign(issuer[1] if issuer else key, hashes.SHA256())


@dataclass
class Authority:
    """A test CA that answers like a real one. ``answers`` maps URLs to bytes or errors."""

    key: rsa.RSAPrivateKey
    root: x509.Certificate
    signer_key: rsa.RSAPrivateKey
    answers: dict[str, bytes | Callable[[bytes | None], bytes]] = field(default_factory=dict)
    requests: list[str] = field(default_factory=list)

    def signer(
        self, ocsp_url: str | None = OCSP_URL, crl_url: str | None = CRL_URL, **kwargs: datetime
    ) -> x509.Certificate:
        return _cert(
            "Test Publisher", self.signer_key, (self.root, self.key),
            usage=ExtendedKeyUsageOID.CODE_SIGNING, ocsp_url=ocsp_url, crl_url=crl_url, **kwargs,
        )  # fmt: skip

    def fetch(self, url: str, body: bytes | None, _limit: int) -> bytes:
        self.requests.append(url)
        answer = self.answers.get(url)
        if answer is None:
            raise OSError("no route to host")
        return answer(body) if callable(answer) else answer

    def ocsp(
        self,
        cert: x509.Certificate,
        *,
        revoked_at: datetime | None = None,
        responder: tuple[x509.Certificate, Key] | None = None,
        valid_until: datetime = NOW + DAY,
        unknown: bool = False,
    ) -> bytes:
        status = ocsp.OCSPCertStatus.REVOKED if revoked_at else ocsp.OCSPCertStatus.GOOD
        if unknown:
            status = ocsp.OCSPCertStatus.UNKNOWN
        by, key = responder or (self.root, self.key)
        builder = (
            ocsp.OCSPResponseBuilder()
            .add_response(
                cert=cert, issuer=self.root, algorithm=hashes.SHA1(), cert_status=status,
                this_update=NOW - 30 * DAY, next_update=valid_until, revocation_time=revoked_at,
                revocation_reason=x509.ReasonFlags.key_compromise if revoked_at else None,
            )
            .responder_id(ocsp.OCSPResponderEncoding.HASH, by)
        )  # fmt: skip
        if responder:
            builder = builder.certificates([by])
        return builder.sign(key, hashes.SHA256()).public_bytes(DER)

    def crl(
        self,
        revoked: x509.Certificate | None = None,
        revoked_at: datetime = NOW - 10 * DAY,
        *,
        invalid_since: datetime | None = None,
        key: Key | None = None,
        scope: x509.IssuingDistributionPoint | None = None,
        valid_until: datetime = NOW + DAY,
    ) -> bytes:
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self.root.subject)
            .last_update(NOW - 30 * DAY)
            .next_update(valid_until)
        )
        if scope is not None:
            builder = builder.add_extension(scope, critical=True)
        if revoked is not None:
            entry = (
                x509.RevokedCertificateBuilder()
                .serial_number(revoked.serial_number)
                .revocation_date(revoked_at)
            )
            if invalid_since is not None:
                entry = entry.add_extension(x509.InvalidityDate(invalid_since), critical=False)
            builder = builder.add_revoked_certificate(entry.build())
        return builder.sign(key or self.key, hashes.SHA256()).public_bytes(DER)

    def check(
        self, cert: x509.Certificate, signed_at: datetime | None = None
    ) -> tuple[RevocationStatus, str]:
        answer = RevocationChecker(self.fetch).check_chain([cert, self.root], signed_at, NOW)
        return answer.status, answer.detail


@pytest.fixture(scope="module")
def keys() -> tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey]:
    return rsa.generate_private_key(65537, 2048), rsa.generate_private_key(65537, 2048)


@pytest.fixture
def authority(keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey]) -> Authority:
    return Authority(keys[0], _cert("Test Root", keys[0], ca=True), keys[1])


# --- OCSP -----------------------------------------------------------------------------


def test_ocsp_good_and_revoked(authority: Authority) -> None:
    cert = authority.signer()
    authority.answers[OCSP_URL] = authority.ocsp(cert)
    assert authority.check(cert) == (
        RevocationStatus.GOOD,
        "Test Publisher: not revoked (OCSP)",
    )
    authority.answers[OCSP_URL] = authority.ocsp(cert, revoked_at=NOW - DAY)
    status, detail = authority.check(cert)
    assert status is RevocationStatus.REVOKED
    assert "keyCompromise" in detail
    assert CRL_URL not in authority.requests  # OCSP was enough


def test_signature_from_before_the_revocation_stays_valid(authority: Authority) -> None:
    cert = authority.signer()
    authority.answers[OCSP_URL] = authority.ocsp(cert, revoked_at=NOW - 10 * DAY)
    status, detail = authority.check(cert, signed_at=NOW - 20 * DAY)
    assert status is RevocationStatus.GOOD and "signed before that" in detail
    assert authority.check(cert, signed_at=NOW - 5 * DAY)[0] is RevocationStatus.REVOKED
    assert authority.check(cert, signed_at=None)[0] is RevocationStatus.REVOKED


def test_delegated_responder_needs_the_right_certificate(authority: Authority) -> None:
    cert = authority.signer(crl_url=None)
    key = ec.generate_private_key(ec.SECP256R1())
    ca = (authority.root, authority.key)
    good = _cert("Responder", key, ca, usage=ExtendedKeyUsageOID.OCSP_SIGNING)
    authority.answers[OCSP_URL] = authority.ocsp(cert, responder=(good, key))
    assert authority.check(cert)[0] is RevocationStatus.GOOD
    # Issued by the CA, but not for answering OCSP; self-made; and expired.
    wrong_use = _cert("Responder", key, ca, usage=ExtendedKeyUsageOID.CODE_SIGNING)
    self_made = _cert("Responder", key, usage=ExtendedKeyUsageOID.OCSP_SIGNING)
    expired = _cert("Responder", key, ca, usage=ExtendedKeyUsageOID.OCSP_SIGNING, until=NOW - DAY)
    for responder in (wrong_use, self_made, expired):
        authority.answers[OCSP_URL] = authority.ocsp(cert, responder=(responder, key))
        status, detail = authority.check(cert)
        assert status is RevocationStatus.UNKNOWN
        assert "not signed by the certificate authority" in detail


def test_answers_that_prove_nothing_are_unknown(authority: Authority) -> None:
    cert = authority.signer(crl_url=None)
    unusable = {
        "out of date": authority.ocsp(cert, valid_until=NOW - DAY),
        "another certificate": authority.ocsp(authority.signer()),
        "does not know": authority.ocsp(cert, unknown=True),
        "TRY_LATER": ocsp.OCSPResponseBuilder.build_unsuccessful(
            ocsp.OCSPResponseStatus.TRY_LATER
        ).public_bytes(DER),
        "OCSP": b"<html>captive portal</html>",
    }
    for reason, answer in unusable.items():
        authority.answers[OCSP_URL] = answer
        status, detail = authority.check(cert)
        assert status is RevocationStatus.UNKNOWN, reason
        assert reason in detail


# --- CRL ------------------------------------------------------------------------------


def test_crl_is_used_when_ocsp_does_not_answer(authority: Authority) -> None:
    cert = authority.signer()
    authority.answers[CRL_URL] = authority.crl()
    assert authority.check(cert) == (RevocationStatus.GOOD, "Test Publisher: not revoked (CRL)")
    assert authority.requests == [OCSP_URL, CRL_URL]
    authority.answers[CRL_URL] = authority.crl(cert)
    assert authority.check(cert)[0] is RevocationStatus.REVOKED


def test_invalidity_date_moves_the_limit_back(authority: Authority) -> None:
    cert = authority.signer(ocsp_url=None)
    signed_at = NOW - 20 * DAY
    authority.answers[CRL_URL] = authority.crl(cert)
    assert authority.check(cert, signed_at)[0] is RevocationStatus.GOOD
    authority.answers[CRL_URL] = authority.crl(cert, invalid_since=NOW - 30 * DAY)
    assert authority.check(cert, signed_at)[0] is RevocationStatus.REVOKED


def test_unusable_lists_are_unknown(authority: Authority) -> None:
    cert = authority.signer(ocsp_url=None)

    def scope(url: str | None = None, *, ca_only: bool = False) -> x509.IssuingDistributionPoint:
        names = [x509.UniformResourceIdentifier(url)] if url else None
        return x509.IssuingDistributionPoint(names, None, False, ca_only, None, False, False)

    authority.answers[CRL_URL] = authority.crl(scope=scope(CRL_URL))
    assert authority.check(cert)[0] is RevocationStatus.GOOD
    unusable = {
        "signature is wrong": authority.crl(key=rsa.generate_private_key(65537, 2048)),
        "out of date": authority.crl(valid_until=NOW - DAY),
        "another group": authority.crl(scope=scope("http://ca.test/other.crl")),
        "only covers CA": authority.crl(scope=scope(ca_only=True)),
        "CRL": b"not a list",
    }
    for reason, answer in unusable.items():
        authority.answers[CRL_URL] = answer
        status, detail = authority.check(cert)
        assert status is RevocationStatus.UNKNOWN, reason
        assert reason in detail


def test_expired_certificates_are_flagged(authority: Authority) -> None:
    cert = authority.signer(ocsp_url=None, until=NOW - DAY)
    authority.answers[CRL_URL] = authority.crl()
    status, detail = authority.check(cert)
    assert status is RevocationStatus.GOOD and "may have removed older entries" in detail


def test_no_server_named_and_answers_are_cached(authority: Authority) -> None:
    status, detail = authority.check(authority.signer(None, None))
    assert status is RevocationStatus.UNKNOWN and "names no revocation server" in detail
    assert authority.requests == []
    checker = RevocationChecker(authority.fetch)
    first, second = authority.signer(), authority.signer()
    for cert in (first, second, first):
        checker.check_chain([cert, authority.root], None, NOW)
    assert authority.requests.count(CRL_URL) == 1  # one dead server is asked once


# --- Whole files over real HTTP --------------------------------------------------------


def _sign(authority: Authority, cert: x509.Certificate) -> bytes:
    """The signed fixture with its signature remade by ``cert``."""
    data = (FIXTURES / "app_v2_signed.exe").read_bytes()
    layout = ac.pe_layout(data)
    assert layout.cert_table is not None
    start = layout.cert_table[0]
    length = struct.unpack_from("<I", data, start)[0]
    info = cms.ContentInfo.load(data[start + 8 : start + length])
    signed_data = info["content"]
    signer_info = signed_data["signer_infos"][0]
    parsed = asn1_x509.Certificate.load(cert.public_bytes(DER))
    signer_info["sid"] = cms.SignerIdentifier(
        {"issuer_and_serial_number": {"issuer": parsed.issuer,
                                      "serial_number": parsed.serial_number}}
    )  # fmt: skip
    attributes = b"\x31" + signer_info["signed_attrs"].dump()[1:]
    signer_info["signature"] = authority.signer_key.sign(
        attributes, padding.PKCS1v15(), hashes.SHA256()
    )
    signed_data["certificates"] = cms.CertificateSet(
        [cms.CertificateChoices({"certificate": parsed})]
    )
    blob = info.dump()
    entry = struct.pack("<IHH", 8 + len(blob), 0x0200, 2) + blob
    entry += b"\0" * (-len(entry) % 8)
    out = bytearray(data[:start] + entry)
    directory = next(s for s, n in layout.omit if n == 8)
    struct.pack_into("<II", out, directory, start, len(entry))
    return bytes(out)


@pytest.fixture
def server() -> Iterator[tuple[str, dict[str, bytes], list[str]]]:
    pages: dict[str, bytes] = {}
    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def _answer(self) -> None:
            seen.append(f"{self.command} {self.path}")
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if self.path == "/to-file":
                self.send_response(302)
                self.send_header("Location", "file:///etc/hostname")
                self.end_headers()
                return
            body = pages.get(self.path)
            self.send_response(200 if body is not None else 404)
            self.end_headers()
            self.wfile.write(body or b"")

        do_GET = do_POST = _answer  # noqa: N815

        def log_message(self, *_args: object) -> None:
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}", pages, seen
    httpd.shutdown()
    httpd.server_close()


def test_service_reports_a_revoked_file(
    authority: Authority,
    server: tuple[str, dict[str, bytes], list[str]],
    tmp_path: Path,
    db: Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    base, pages, seen = server
    cert = authority.signer(f"{base}/ocsp", f"{base}/crl")
    folder = tmp_path / "bin"
    folder.mkdir()
    (folder / "app.exe").write_bytes(_sign(authority, cert))
    (folder / "plain.exe").write_bytes((FIXTURES / "app_v1.exe").read_bytes())
    root = authority.root.public_bytes(serialization.Encoding.PEM)

    offline = SignatureService(db, trusted_roots=[root]).analyze(folder)
    assert [i.result.status.value for i in offline.items] == ["valid", "not_signed"]
    assert seen == []  # nothing goes online unless asked

    pages["/ocsp"] = authority.ocsp(cert, revoked_at=NOW - DAY)
    service = SignatureService(db, trusted_roots=[root], check_revocation=True)
    outcome = service.analyze(folder)
    assert [i.result.status for i in outcome.items] == [
        SignatureStatus.REVOKED,
        SignatureStatus.NOT_SIGNED,
    ]
    assert outcome.run.summary["revocation"] == {"not_checked": 1, "revoked": 1}
    assert seen == ["POST /ocsp"]
    stored = SignatureRepository(db).list_for_run(outcome.run.run_id)[0]
    assert stored.status == "revoked" and "keyCompromise" in (stored.detail or "")


def test_unreachable_authority_keeps_the_signature_but_says_so(
    authority: Authority, tmp_path: Path
) -> None:
    path = tmp_path / "app.exe"
    path.write_bytes(_sign(authority, authority.signer()))
    root = authority.root.public_bytes(serialization.Encoding.PEM)
    checker = SignatureChecker(
        get_platform_adapter(), [root], revocation=RevocationChecker(authority.fetch)
    )
    result = checker.check(str(path))
    assert result.status is SignatureStatus.VALID
    assert result.revocation is RevocationStatus.UNKNOWN
    assert "revocation unknown" in (result.detail or "")


def test_download_limits(
    server: tuple[str, dict[str, bytes], list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    base, pages, _seen = server
    pages["/big"] = b"x" * 5000
    assert fetch_http(f"{base}/big", None, 5000) == pages["/big"]
    with pytest.raises(OSError, match="larger than"):
        fetch_http(f"{base}/big", None, 4999)
    for url in (f"{base}/missing", f"{base}/to-file", "file:///etc/hostname", "ftp://x/y"):
        with pytest.raises(OSError):
            fetch_http(url, None, 5000)


@pytest.mark.skipif(sys.platform != "win32", reason="needs a commercially signed program")
def test_real_certificate_authority() -> None:
    """The only test that goes online: python.exe on Windows is signed by a public CA."""
    path = Path(sys.base_prefix) / "python.exe"
    checker = SignatureChecker(get_platform_adapter(), revocation=RevocationChecker())
    result = checker.check(str(path))
    if (
        result.status is SignatureStatus.NOT_SIGNED
        or result.revocation is RevocationStatus.UNKNOWN
    ):
        pytest.skip(f"no answer to judge: {result.status}, {result.detail}")
    assert result.status is SignatureStatus.VALID, result.detail
    assert result.revocation is RevocationStatus.GOOD, result.detail
