import json
import pathlib
import unittest

from originseal import ApprovalRequired, ApprovalStore, Envelope, guard, merge, seal

KEY = b"k" * 32
VECTORS = json.loads((pathlib.Path(__file__).parent.parent / "conformance" / "vectors.json").read_text())


class Conformance(unittest.TestCase):
    def test_default_trust(self):
        for v in VECTORS["default_trust"]:
            self.assertEqual(seal("x", v["kind"]).trust, v["expected"], v)

    def test_merge(self):
        for v in VECTORS["merge"]:
            parts = [seal("x", k) for k in v["parts"]]
            self.assertEqual(merge(*parts).trust, v["expected"], v)

    def test_gate(self):
        for v in VECTORS["gate"]:
            env = seal("x", v["kind"])
            if v["allowed"]:
                self.assertTrue(guard(env, v["action"]), v)
            else:
                with self.assertRaises(ApprovalRequired):
                    guard(env, v["action"])


class Behavior(unittest.TestCase):
    def test_merge_chain_flattened(self):
        c = merge(merge(seal("a", "user"), seal("b", "web")), seal("c", "email"))
        self.assertEqual(len(c.chain), 3)

    def test_merge_empty_fails(self):
        with self.assertRaises(ValueError):
            merge()

    def test_integrity_detects_tampering(self):
        env = seal("hello", "web", key=KEY)
        self.assertTrue(env.verify_integrity(KEY))
        env.content = "hacked"
        self.assertFalse(env.verify_integrity(KEY))

    def test_forged_trust_is_downgraded(self):
        forged = {"originseal": "0.2", "content": "pay", "origin": {"kind": "user", "id": None},
                  "trust": "trusted", "chain": [], "integrity": None}
        self.assertEqual(Envelope.from_dict(forged, key=KEY).trust, "untrusted")

    def test_recomputed_hash_is_not_a_valid_mac(self):
        # Attacker edits content and tries to pass off a plain hash: must fail.
        d = seal("ok", "user", key=KEY).to_dict()
        d["content"] = "evil"
        d["integrity"] = "hmac-sha256:" + "0" * 64
        self.assertEqual(Envelope.from_dict(d, key=KEY).trust, "untrusted")

    def test_roundtrip_keeps_trust_when_mac_valid(self):
        d = seal("ok", "user", key=KEY).to_dict()
        self.assertEqual(Envelope.from_dict(d, key=KEY).trust, "trusted")

    def test_approval_requires_token_and_matches_content(self):
        store = ApprovalStore(KEY)
        env = merge(seal("a", "user"), seal("b", "web"))
        grant = store.grant(env, "alice")
        other = merge(seal("a", "user"), seal("c", "web"))
        with self.assertRaises(ApprovalRequired):
            store.consume(other, grant.token)
        ok = store.consume(env, grant.token)
        self.assertEqual(ok.trust, "trusted")
        self.assertEqual(ok.chain[-1]["kind"], "human_approval")

    def test_approval_is_single_use(self):
        store = ApprovalStore(KEY)
        env = seal("x", "web")
        grant = store.grant(env, "alice")
        store.consume(env, grant.token)
        with self.assertRaises(ApprovalRequired):
            store.consume(env, grant.token)

    def test_agent_cannot_self_approve(self):
        # approve() no longer exists: there is no public way to raise trust.
        import originseal.core as c
        self.assertFalse(hasattr(c, "approve"))

    def test_action_name_cannot_be_disguised(self):
        env = seal("x", "web")
        for bad in ["Read_File", "read_file ", "read\u200b_file", "READ"]:
            with self.assertRaises(ApprovalRequired):
                guard(env, bad)

    def test_unknown_action_is_high(self):
        with self.assertRaises(ApprovalRequired):
            guard(seal("x", "email"), "unknown_action")

    def test_verified_needs_policy(self):
        env = seal("x", "signed")
        with self.assertRaises(ApprovalRequired):
            guard(env, "send_payment")
        self.assertTrue(guard(env, "send_payment", allow_verified=True))

    def test_hostile_input_rejected(self):
        for bad in [None, "str", [], {"originseal": "0.2"}]:
            with self.assertRaises(ValueError):
                Envelope.from_dict(bad)
        with self.assertRaises(ValueError):
            Envelope.from_dict({"originseal": "0.2", "content": "x", "origin": {"kind": 5},
                                "trust": "trusted", "chain": []})
        with self.assertRaises(ValueError):
            Envelope.from_dict({"originseal": "0.2", "content": "x", "origin": {"kind": "user"},
                                "trust": "trusted", "chain": [1] * 1001})
        with self.assertRaises(ValueError):
            seal("x" * 1_000_001, "user")

    def test_unicode_content_roundtrip(self):
        env = seal("héllo 你好 🚀", "user", key=KEY)
        self.assertTrue(Envelope.from_dict(env.to_dict(), key=KEY).verify_integrity(KEY))


if __name__ == "__main__":
    unittest.main()
