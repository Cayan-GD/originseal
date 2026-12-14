"""OriginSeal - seal the origin and trust level of content read by AI agents."""
from .core import (
    ApprovalRequired,
    Envelope,
    approve,
    guard,
    merge,
    seal,
    verify,
    SPEC_VERSION,
)

__all__ = [
    "ApprovalRequired",
    "Envelope",
    "approve",
    "guard",
    "merge",
    "seal",
    "verify",
    "SPEC_VERSION",
]
