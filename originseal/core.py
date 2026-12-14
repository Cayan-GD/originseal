"""Reference implementation of OriginSeal v0.2 (zero dependencies)."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

SPEC_VERSION = "0.2"
MAX_CONTENT = 1_000_000
MAX_CHAIN = 1_000
TRUST_ORDER = {"untrusted": 0, "verified": 1, "trusted": 2}
DEFAULT_TRUST = {"user": "trusted", "system": "trusted", "signed": "verified", "allowlisted": "verified"}
LOW_ACTIONS = frozenset({"read_file", "search", "summarize", "read", "list"})


class ApprovalRequired(Exception):
    """Raised when a sensitive action is derived from non-trusted content."""


@dataclass(frozen=True)
class ApprovalGrant:
    """Single-use, expiring human approval bound to one envelope hash."""
    token: str
    content_hash: str
    approver: str
    expires_at: float


class ApprovalStore:
    """Issues and consumes approval grants. Must be held by the human-facing channel, not the agent."""

    def __init__(self, key: bytes, ttl: float = 300.0):
        self._key = key
        self._ttl = ttl
        self._pending: Dict[str, ApprovalGrant] = {}

    def grant(self, env: "Envelope", approver: str) -> ApprovalGrant:
        g = ApprovalGrant(
            token=secrets.token_urlsafe(24),
            content_hash=env.content_hash(),
            approver=approver,
            expires_at=time.time() + self._ttl,
        )
        self._pending[g.token] = g
        return g

    def consume(self, env: "Envelope", token: str) -> "Envelope":
        g = self._pending.get(token)
        if g is None or time.time() > g.expires_at:
            raise ApprovalRequired("invalid or expired approval token")
        if not hmac.compare_digest(g.content_hash, env.content_hash()):
            raise ApprovalRequired("approval does not match this content")
        # Usage unique: le jeton n'est retiré qu'après un succès complet.
        del self._pending[token]
        chain = list(env.chain) if env.chain else [env.origin]
        chain.append({"kind": "human_approval", "id": g.approver})
        out = Envelope(content=env.content, origin=env.origin, trust="trusted", chain=chain)
        return out.sign(self._key)


@dataclass
class Envelope:
    content: str
    origin: Dict[str, Optional[str]]
    trust: str
    chain: List[Dict[str, Any]] = field(default_factory=list)
    integrity: Optional[str] = None
    originseal: str = SPEC_VERSION

    def _body(self) -> Dict[str, Any]:
        return {"originseal": self.originseal, "content": self.content, "origin": self.origin,
                "trust": self.trust, "chain": self.chain}

    def to_dict(self) -> Dict[str, Any]:
        d = self._body()
        d["integrity"] = self.integrity
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)

    def content_hash(self) -> str:
        return hashlib.sha256(_canonical(self._body()).encode("utf-8")).hexdigest()

    def sign(self, key: bytes) -> "Envelope":
        self.integrity = "hmac-sha256:" + hmac.new(key, _canonical(self._body()).encode("utf-8"), hashlib.sha256).hexdigest()
        return self

    def verify_integrity(self, key: bytes) -> bool:
        if not self.integrity:
            return False
        expected = "hmac-sha256:" + hmac.new(key, _canonical(self._body()).encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, self.integrity)

    @classmethod
    def from_dict(cls, d: Dict[str, Any], key: Optional[bytes] = None) -> "Envelope":
        if not isinstance(d, dict):
            raise ValueError("envelope must be an object")
        for k in ("originseal", "content", "origin", "trust", "chain"):
            if k not in d:
                raise ValueError(f"missing field: {k}")
        if not isinstance(d["content"], str) or len(d["content"]) > MAX_CONTENT:
            raise ValueError("invalid content")
        if not isinstance(d["origin"], dict) or not isinstance(d["origin"].get("kind"), str):
            raise ValueError("invalid origin")
        if not isinstance(d["chain"], list) or len(d["chain"]) > MAX_CHAIN:
            raise ValueError("invalid chain")
        if d["trust"] not in TRUST_ORDER:
            raise ValueError(f"invalid trust level: {d['trust']}")
        env = cls(content=d["content"], origin=d["origin"], trust=d["trust"], chain=d["chain"],
                  integrity=d.get("integrity"), originseal=str(d["originseal"]))
        # Never trust a claimed level without a valid MAC: downgrade to untrusted.
        if key is None or not env.verify_integrity(key):
            env.trust = "untrusted"
        return env


def _canonical(body: Dict[str, Any]) -> str:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def seal(content: str, kind: str, id: Optional[str] = None, key: Optional[bytes] = None) -> Envelope:
    """Wrap content. Unknown kinds are untrusted. Pass a key to sign (recommended)."""
    if len(content) > MAX_CONTENT:
        raise ValueError("content too large")
    env = Envelope(content=content, origin={"kind": kind, "id": id},
                   trust=DEFAULT_TRUST.get(kind, "untrusted"))
    return env.sign(key) if key is not None else env


def merge(*parts: Envelope, separator: str = "\n") -> Envelope:
    """Merged trust is the LOWEST trust among the parts."""
    if not parts:
        raise ValueError("cannot merge zero envelopes")
    lowest = min((p.trust for p in parts), key=lambda t: TRUST_ORDER[t])
    chain: List[Dict[str, Any]] = []
    for p in parts:
        chain.extend(p.chain if p.chain else [p.origin])
    if len(chain) > MAX_CHAIN:
        raise ValueError("chain too long")
    return Envelope(content=separator.join(p.content for p in parts),
                    origin={"kind": "merged", "id": None}, trust=lowest, chain=chain)


def guard(env: Envelope, action: str, allow_verified: bool = False) -> bool:
    """Gate an action. Exact-match low list; anything else is high sensitivity."""
    if action in LOW_ACTIONS:
        return True
    if env.trust == "trusted":
        return True
    if env.trust == "verified" and allow_verified:
        return True
    raise ApprovalRequired(f"action '{action}' derived from {env.trust} content requires human approval")
