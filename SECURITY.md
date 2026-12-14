# Security policy

## What OriginSeal guarantees (v0.2)
- Trust cannot be raised by summarizing, merging, translating or quoting.
- Merged content has the lowest trust of its parts.
- A claimed `trusted` level is ignored unless a valid HMAC from your key is present.
- Sensitive actions from non-trusted content are refused unless a single-use, expiring, content-bound human approval token is consumed.
- Unknown actions and unknown origin kinds are treated as sensitive / untrusted.

## What it does NOT guarantee
- It does not decide what an agent does: an agent that never calls `guard` is unprotected. Marking is voluntary.
- It does not detect prompt injection in text. It only tracks where text came from.
- The HMAC key must stay secret. Anyone holding it can forge trust.
- Approval tokens are kept in process memory: no persistence, no multi-process store.
- Not audited by a third party. Report vulnerabilities via a GitHub issue or private advisory.
