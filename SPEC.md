# OriginSeal Specification v0.1 (draft)

The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as in RFC 2119.

## 1. Envelope

An envelope is a JSON object with these fields:

| Field | Type | Required | Description |
|---|---|---|---|
| `originseal` | string | MUST | Spec version, `"0.1"` |
| `content` | string | MUST | The payload |
| `origin` | object | MUST | `{kind, id}`; `id` MAY be null |
| `trust` | string | MUST | `trusted`, `verified` or `untrusted` |
| `chain` | array | MUST | Origins of parts, for merged content; empty for atomic content |
| `signature` | string or null | MUST | Optional integrity tag (see 5) |

## 2. Trust levels

Ordered: `trusted` > `verified` > `untrusted`.

- `trusted`: authored by the authenticated user or the operator (system prompt).
- `verified`: from a source authenticated by policy (allow-listed domain, signed document).
- `untrusted`: everything else. This is the DEFAULT for unknown origins.

## 3. Default trust by origin kind

| kind | default trust |
|---|---|
| `user`, `system` | trusted |
| `signed`, `allowlisted` | verified |
| `web`, `email`, `file`, `tool`, `unknown`, any other | untrusted |

An unknown kind MUST be treated as `untrusted`.

## 4. Propagation

1. Merging envelopes MUST yield trust equal to the LOWEST trust among the parts.
2. The merged `chain` MUST list the origin of every part (flattened).
3. Trust MUST NOT be raised by any transformation (summarizing, translating, quoting). Only an explicit human approval MAY create a new envelope with higher trust, and it MUST record the approval in `chain`.
4. Merging zero envelopes is an error.

## 5. Signature (optional)

`signature` is `null` or the string `"sha256:" + hex(SHA-256(canonical))` where `canonical` is the JSON of the envelope without `signature`, keys sorted, no whitespace, UTF-8. This detects tampering; it does not prove authorship (future versions MAY add asymmetric signatures).

## 6. Action gating

An action has a sensitivity: `low`, `high`. A policy maps action names to sensitivity; unknown actions MUST be `high`.

An agent MUST NOT execute a `high` action derived from content whose trust is `untrusted` without explicit human approval. `verified` content MAY execute `high` actions only if policy allows it.

## 7. Conformance

An implementation is conformant if it passes every vector in `conformance/vectors.json`.
