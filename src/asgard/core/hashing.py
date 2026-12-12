"""Chunked SHA-256 / SHA-512 hashing using :mod:`hashlib`.

Files are read once in fixed-size chunks and every requested algorithm is fed
from the same buffer, so memory use is constant regardless of file size.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable
from typing import BinaryIO

from asgard.core.enums import HashAlgorithm
from asgard.core.progress import CancellationToken

CHUNK_SIZE = 1024 * 1024  # 1 MiB

DEFAULT_ALGORITHMS: tuple[HashAlgorithm, ...] = (HashAlgorithm.SHA256, HashAlgorithm.SHA512)


def normalise_algorithms(algorithms: Iterable[HashAlgorithm]) -> tuple[HashAlgorithm, ...]:
    """Deduplicate and order algorithms; at least one is required."""
    unique = tuple(sorted(set(algorithms), key=lambda a: a.value))
    if not unique:
        raise ValueError("at least one hash algorithm is required")
    return unique


def hash_stream(
    stream: BinaryIO,
    algorithms: Iterable[HashAlgorithm] = DEFAULT_ALGORITHMS,
    *,
    chunk_size: int = CHUNK_SIZE,
    cancel: CancellationToken | None = None,
    on_bytes: Callable[[int], None] | None = None,
    on_first_chunk: Callable[[bytes], None] | None = None,
) -> tuple[dict[HashAlgorithm, str], int]:
    """Hash everything readable from ``stream``.

    Returns the hex digests per algorithm and the number of bytes read.
    ``on_bytes`` is called with the size of each chunk (for progress bars).
    ``on_first_chunk`` receives the first chunk (for content-type sniffing
    without a second read); it is not called for empty streams.
    """
    algos = normalise_algorithms(algorithms)
    hashers = {algo: hashlib.new(algo.value) for algo in algos}
    total = 0
    while True:
        if cancel is not None:
            cancel.raise_if_cancelled()
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        if total == 0 and on_first_chunk is not None:
            on_first_chunk(chunk)
        for hasher in hashers.values():
            hasher.update(chunk)
        total += len(chunk)
        if on_bytes is not None:
            on_bytes(len(chunk))
    return {algo: h.hexdigest() for algo, h in hashers.items()}, total


def hash_bytes(
    data: bytes, algorithms: Iterable[HashAlgorithm] = DEFAULT_ALGORITHMS
) -> dict[HashAlgorithm, str]:
    """Hash an in-memory buffer (convenience for tests and small payloads)."""
    return {a: hashlib.new(a.value, data).hexdigest() for a in normalise_algorithms(algorithms)}
