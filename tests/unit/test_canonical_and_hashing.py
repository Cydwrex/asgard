"""Canonical JSON and chunked hashing."""

from __future__ import annotations

import hashlib
import io
import math

import pytest

from asgard.core.canonical import canonical_json, hash_mapping, sha256_hex
from asgard.core.enums import HashAlgorithm
from asgard.core.errors import OperationCancelledError
from asgard.core.hashing import hash_bytes, hash_stream, normalise_algorithms
from asgard.core.progress import CancellationToken

ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
ABC_SHA512 = (
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
)


def test_canonical_json_is_order_independent_and_compact() -> None:
    assert canonical_json({"b": 1, "a": [1, 2]}) == '{"a":[1,2],"b":1}'
    assert canonical_json({"a": [1, 2], "b": 1}) == canonical_json({"b": 1, "a": [1, 2]})


def test_canonical_json_keeps_unicode_and_rejects_nan() -> None:
    assert canonical_json({"ad": "Çığ"}) == '{"ad":"Çığ"}'
    with pytest.raises(ValueError):
        canonical_json({"x": math.nan})


def test_hash_mapping_matches_manual_sha256() -> None:
    assert hash_mapping({"k": "v"}) == hashlib.sha256(b'{"k":"v"}').hexdigest()
    assert sha256_hex("abc") == ABC_SHA256


def test_known_vectors() -> None:
    digests = hash_bytes(b"abc")
    assert digests[HashAlgorithm.SHA256] == ABC_SHA256
    assert digests[HashAlgorithm.SHA512] == ABC_SHA512


def test_chunked_stream_equals_one_shot_hash() -> None:
    data = bytes(range(256)) * 10_000 + b"tail"  # not a multiple of the chunk size
    seen: list[int] = []
    digests, size = hash_stream(io.BytesIO(data), chunk_size=4096, on_bytes=seen.append)
    assert size == len(data) == sum(seen)
    assert digests[HashAlgorithm.SHA256] == hashlib.sha256(data).hexdigest()
    assert digests[HashAlgorithm.SHA512] == hashlib.sha512(data).hexdigest()


def test_empty_stream() -> None:
    digests, size = hash_stream(io.BytesIO(b""), [HashAlgorithm.SHA256])
    assert size == 0
    assert digests == {HashAlgorithm.SHA256: hashlib.sha256(b"").hexdigest()}


def test_cancellation_stops_hashing() -> None:
    token = CancellationToken()
    token.cancel()
    with pytest.raises(OperationCancelledError):
        hash_stream(io.BytesIO(b"x" * 10), cancel=token)


def test_algorithm_normalisation() -> None:
    algos = [HashAlgorithm.SHA512, HashAlgorithm.SHA256, HashAlgorithm.SHA512]
    assert normalise_algorithms(algos) == (HashAlgorithm.SHA256, HashAlgorithm.SHA512)
    with pytest.raises(ValueError):
        normalise_algorithms([])
