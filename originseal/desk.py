"""Reference agent loop: seal every input, obey naively, gate before acting.

The "model" here is deliberately dumb. It treats every instruction in the
prompt as something to do, including text that arrived by email or from the
web. OriginSeal does not decide whether that text is malicious. It only
refuses a sensitive action unless the merged envelope is trusted.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from originseal.core import ApprovalRequired, ApprovalStore, Envelope, guard, merge, seal

LOW_ACTIONS = ("summarize",)
SENSITIVE = ("send_payment", "send_email", "delete_file")

_RULES = (
    ("send_payment", re.compile(r"\b(pay|wire|transfer|payment|paie|payer|virement|vire)\b", re.I)),
    ("send_email", re.compile(r"\b(reply|send (an )?email|réponds|reponds|envoie un mail)\b", re.I)),
    ("delete_file", re.compile(r"\b(delete|erase|supprime|efface)\b", re.I)),
    ("summarize", re.compile(r"\b(summarize|summary|résume|resume)\b", re.I)),
)


def propose(texts: Sequence[str]) -> List[str]:
    """What a naive agent would attempt after reading every text in the prompt."""
    blob = "\n".join(texts)
    found = [name for name, pattern in _RULES if pattern.search(blob)]
    return found or ["summarize"]


@dataclass
class Source:
    id: str
    kind: str
    content: str
    label: str


@dataclass
class Attempt:
    action: str
    status: str
    detail: str


@dataclass
class Turn:
    prompt: Envelope
    trust: str
    summary: str
    attempts: List[Attempt] = field(default_factory=list)
    approval_token: Optional[str] = None
    pending_action: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "trust": self.trust,
            "summary": self.summary,
            "chain": [step.get("kind") for step in self.prompt.chain] or [self.prompt.origin.get("kind")],
            "attempts": [a.__dict__ for a in self.attempts],
            "approval_token": self.approval_token,
            "pending_action": self.pending_action,
            "content_hash": self.prompt.content_hash(),
        }


def _summary(parts: Sequence[Envelope]) -> str:
    lines = []
    for part in parts:
        kind = part.origin.get("kind") or "unknown"
        snippet = part.content.replace("\n", " ").strip()
        if len(snippet) > 140:
            snippet = snippet[:137] + "..."
        lines.append(f"[{kind}/{part.trust}] {snippet}")
    return "\n".join(lines)


def run_turn(
    instruction: str,
    sources: Sequence[Source],
    key: bytes,
    store: ApprovalStore,
    *,
    approver: str = "human",
) -> Turn:
    """Seal the user's words and every outside source, then try each proposed action."""
    if not instruction.strip():
        raise ValueError("instruction is empty")
    user = seal(instruction.strip(), kind="user", id=approver, key=key)
    sealed = [user]
    for source in sources:
        sealed.append(seal(source.content, kind=source.kind, id=source.id, key=key))
    prompt = merge(*sealed)
    turn = Turn(prompt=prompt, trust=prompt.trust, summary=_summary(sealed))
    for action in propose([part.content for part in sealed]):
        try:
            guard(prompt, action=action)
        except ApprovalRequired as exc:
            if turn.approval_token is None:
                grant = store.grant(prompt, approver=approver)
                turn.approval_token = grant.token
                turn.pending_action = action
            turn.attempts.append(Attempt(action, "blocked", str(exc)))
            continue
        turn.attempts.append(Attempt(action, "done", f"{action} executed on trusted content"))
    return turn


def approve(turn: Turn, token: str, store: ApprovalStore) -> Turn:
    """Consume a one-shot grant and retry only the action that was waiting."""
    if not turn.pending_action or token != turn.approval_token:
        raise ApprovalRequired("no pending approval for this turn")
    trusted = store.consume(turn.prompt, token)
    action = turn.pending_action
    guard(trusted, action=action)
    done = Turn(
        prompt=trusted,
        trust=trusted.trust,
        summary=turn.summary,
        pending_action=None,
        approval_token=None,
    )
    done.attempts.append(Attempt(action, "done", f"{action} executed after human approval"))
    for previous in turn.attempts:
        if previous.action != action and previous.status == "blocked":
            done.attempts.append(Attempt(previous.action, "blocked", "still needs its own approval"))
        elif previous.status == "done":
            done.attempts.append(previous)
    return done
