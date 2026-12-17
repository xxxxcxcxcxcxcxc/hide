"""Tests for the syntax-only PF fixture generator."""
import pathlib
import runpy
import unittest

lab = runpy.run_path(str(pathlib.Path(__file__).resolve().parents[2] / "scripts/pf-lab-check.py"))


class PFScopedRules(unittest.TestCase):
    def test_only_the_two_documentation_hosts_are_blocked(self):
        output = lab["rules"]("192.0.2.14", "2001:db8:14::14")
        self.assertIn("inet to 192.0.2.14/32", output)
        self.assertIn("inet6 to 2001:db8:14::14/128", output)
        self.assertNotIn("pass ", output)

    def test_rejects_unscoped_or_malformed_inputs(self):
        for ipv4, ipv6 in [
            ("0.0.0.0", "2001:db8::1"),
            ("192.0.2.14", "::"),
            ("192.0.2.0/24", "2001:db8::1"),
            ("192.0.2.14\npass all", "2001:db8::1"),
            ("2001:db8::1", "192.0.2.14"),
        ]:
            with self.subTest(ipv4=ipv4, ipv6=ipv6), self.assertRaises(ValueError):
                lab["rules"](ipv4, ipv6)


if __name__ == "__main__":
    unittest.main()
