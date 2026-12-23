"""Module D: Digital Signature Analyzer (Authenticode, embedded signatures)."""

from asgard.modules.signature.analyzer import (
    RevocationStatus,
    SignatureChecker,
    SignatureResult,
    SignatureStatus,
    availability,
)

__all__ = [
    "RevocationStatus",
    "SignatureChecker",
    "SignatureResult",
    "SignatureStatus",
    "availability",
]
