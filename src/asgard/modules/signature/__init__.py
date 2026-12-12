"""Module D: Digital Signature Analyzer (Authenticode, embedded signatures)."""

from asgard.modules.signature.analyzer import (
    SignatureChecker,
    SignatureResult,
    SignatureStatus,
    availability,
)

__all__ = ["SignatureChecker", "SignatureResult", "SignatureStatus", "availability"]
