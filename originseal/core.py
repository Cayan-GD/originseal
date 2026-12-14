"""Reference implementation of OriginSeal v0.1 (zero dependencies)."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

SPEC_VERSION = "0.1"

TRUST_ORDER = {"untrusted": 0, "verified": 1, "trusted": 2}

DEFAULT_TRUST = {
    "user": "trusted",
    "system": "trusted",
    "signed": "verified",
    "allowlisted": "verified",
}

LOW_ACTIONS = {"read_file", "search", "summarize", "read", "list"}


class ApprovalRequired(Exception):
    """Raised when a sensitive action is derived from untrusted content."""


@dataclass
class Envelope:
    content: str
    origin: Dict[str, Optional[str]]
    trust: str
    chain: List[Dict[str, Any]] = field(default_factory=list)
    signature: Optional[str] = None
    originseal: str = SPEC_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return {
            "originseal": self.originseal,
            "content": self.content,
            "origin": self.origin,
            "trust": self.trust,
            "chain": self.chain,
            "signature": self.signature,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Envelope":
        for key in ("originseal", "content", "origin", "trust", "chain", "signature"):
            if key not in d:
                raise ValueError(f"missing field: {key}")
        if d["trust"] not in TRUST_ORDER:
            raise ValueError(f"invalid trust level: {d['trust']}")
        return cls(
            content=d["content"],
            origin=d["origin"],
            trust=d["trust"],
            chain=d["chain"],
            signature=d["signature"],
            originseal=d["originseal"],
        )


def _canonical(env: Envelope) -> str:
    d = env.to_dict()
    d.pop("signature")
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _tag(env: Envelope) -> str:
    return "sha256:" + hashlib.sha256(_canonical(env).encode("utf-8")).hexdigest()


def seal(content: str, kind: str, id: Optional[str] = None, sign: bool = False) -> Envelope:
    """Wrap content in an envelope. Unknown kinds are untrusted."""
    trust = DEFAULT_TRUST.get(kind, "untrusted")
    env = Envelope(content=content, origin={"kind": kind, "id": id}, trust=trust)
    if sign:
        env.signature = _tag(env)
    return env


def merge(*parts: Envelope, separator: str = "\n") -> Envelope:
    """Merge envelopes. Result trust is the LOWEST trust of the parts."""
    if not parts:
        raise ValueError("cannot merge zero envelopes")
    lowest = min((p.trust for p in parts), key=lambda t: TRUST_ORDER[t])
    chain: List[Dict[str, Any]] = []
    for p in parts:
        if p.chain:
            chain.extend(p.chain)
        else:
            chain.append(p.origin)
    return Envelope(
        content=separator.join(p.content for p in parts),
        origin={"kind": "merged", "id": None},
        trust=lowest,
        chain=chain,
    )


def approve(env: Envelope, approver: str) -> Envelope:
    """Explicit human approval: the only way to raise trust. Recorded in chain."""
    chain = list(env.chain) if env.chain else [env.origin]
    chain.append({"kind": "human_approval", "id": approver})
    return Envelope(
        content=env.content,
        origin=env.origin,
        trust="trusted",
        chain=chain,
    )


def verify(env: Envelope) -> bool:
    """True if the envelope is well-formed and its signature (if any) matches."""
    if env.trust not in TRUST_ORDER:
        return False
    if env.signature is None:
        return True
    return env.signature == _tag(env)


def guard(env: Envelope, action: str, allow_verified: bool = False) -> bool:
    """Gate an action. Unknown actions are high sensitivity."""
    if action in LOW_ACTIONS:
        return True
    if env.trust == "trusted":
        return True
    if env.trust == "verified" and allow_verified:
        return True
    raise ApprovalRequired(
        f"action '{action}' derived from {env.trust} content requires human approval"
    )
