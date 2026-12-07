"""Synthetic-only tests for the Git privacy gate (never use real values)."""
import unittest
from tools import git_privacy_gate as gate


class GitPrivacyGateTests(unittest.TestCase):
    def categories(self, line: bytes):
        return set(gate.matches(line))

    def test_blocks_synthetic_secret_patterns_without_echoing(self):
        dummy = b"sk-" + b"Q" * 36
        self.assertIn("api_key", self.categories(b"api_key=" + dummy))
        self.assertIn("private_key", self.categories(b"-----BEGIN OPENSSH " + b"PRIVATE KEY-----"))
        self.assertIn("tunnel_id", self.categories(b"tunnel_" + b"a" * 32))
        self.assertIn("jwt", self.categories(b"eyJ" + b"A" * 26 + b".eyJ" + b"B" * 26 + b"." + b"C" * 24))
        self.assertEqual(list(gate.matches(b"CONTROL_PLANE_API_KEY environment value is never logged")), [])

    def test_blocks_contacts_and_user_homes(self):
        sample = b"person@" + b"private" + b"." + b"tld"
        self.assertIn("email_or_contact", self.categories(sample))
        self.assertIn("local_username_path",
                      self.categories(b"C:" + b"\\Users\\PrivateAccount" + b"\\profile"))
        self.assertIn("unix_username_path",
                      self.categories(b"/home/" + b"PrivateAccount" + b"/settings"))
        self.assertIn("public_network_address", self.categories(b"8" + b".8" + b".8" + b".8"))
        self.assertNotIn("public_network_address", self.categories(b"127.0.0.1"))
        self.assertNotIn("email_or_contact", self.categories(b"alice@example.com"))

    def test_staged_paths_and_added_only(self):
        patch = (b"diff --git a/docs/sample.md b/docs/sample.md\n"
                 b"--- a/docs/sample.md\n"
                 b"+++ b/docs/sample.md\n"
                 b"@@ -0,0 +1 @@\n"
                 b"+the-token-is:" + b"sk-" + b"X" * 31 + b"\n")
        result = gate.inspect(["docs/sample.md"], patch)
        self.assertEqual(result[0]["reasons"], ["api_key"])
        self.assertNotIn("sk-", str(result))
        self.assertTrue(any("forbidden_private_path" in x["reasons"]
                            for x in gate.inspect(["my/credentials.json"], b"")))
        self.assertTrue(any("new_binary_requires_manual_review" in x["reasons"]
                            for x in gate.inspect(["docs/private_capture.png"], b"")))
        self.assertFalse(gate.inspect(["docs/safe.md"], b"@@ -1 +1 @@\n+safe text\n"))

    def test_dummy_but_plausible_values_are_rejected(self):
        # Even if the author calls the value 'test', no keys in Git.
        example = b"sk-" + b"a" * 28
        self.assertIn("api_key", self.categories(b"test key: " + example))


if __name__ == "__main__":
    unittest.main()
