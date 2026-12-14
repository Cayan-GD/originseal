import json
import pathlib
import unittest

from originseal import ApprovalRequired, approve, guard, merge, seal, verify

VECTORS = json.loads(
    (pathlib.Path(__file__).parent.parent / "conformance" / "vectors.json").read_text()
)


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
        a = merge(seal("a", "user"), seal("b", "web"))
        c = merge(a, seal("c", "email"))
        self.assertEqual(len(c.chain), 3)

    def test_merge_empty_fails(self):
        with self.assertRaises(ValueError):
            merge()

    def test_signature_detects_tampering(self):
        env = seal("hello", "web", sign=True)
        self.assertTrue(verify(env))
        env.content = "hacked"
        self.assertFalse(verify(env))

    def test_approval_raises_trust_and_is_recorded(self):
        env = merge(seal("a", "user"), seal("b", "web"))
        self.assertEqual(env.trust, "untrusted")
        ok = approve(env, "alice")
        self.assertEqual(ok.trust, "trusted")
        self.assertEqual(ok.chain[-1]["kind"], "human_approval")
        self.assertTrue(guard(ok, "send_payment"))

    def test_verified_needs_policy(self):
        env = seal("x", "signed")
        with self.assertRaises(ApprovalRequired):
            guard(env, "send_payment")
        self.assertTrue(guard(env, "send_payment", allow_verified=True))


if __name__ == "__main__":
    unittest.main()
