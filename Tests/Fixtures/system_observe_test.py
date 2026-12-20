#!/usr/bin/env python3
import importlib.util
import struct
from pathlib import Path
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("system_observe", Path(__file__).resolve().parents[2] / "scripts/system-observe.py")
OBSERVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OBSERVER)


class SystemObserverTests(unittest.TestCase):
    def test_guard_requires_owned_routes_resolver_and_firewall(self):
        state = {"tunnel": "utun7", "samples": [("utun7", None)] * len(OBSERVER.SAMPLES),
                 "resolver": OBSERVER.LOCAL_DNS, "firewall": ("marked anchor with exceptions", None)}
        self.assertTrue(OBSERVER.guarded_path(state))
        for change in ({"resolver": (("192.0.2.53",), None)}, {"resolver": (("127.0.0.1",), 53)}, {"firewall": ("unavailable", None)},
                       {"samples": [("en0", None)] * len(OBSERVER.SAMPLES)}):
            self.assertFalse(OBSERVER.guarded_path(state | change))

    def test_no_external_probes_without_guard(self):
        with patch.object(OBSERVER, "https") as https, patch.object(OBSERVER, "system_addresses") as resolve:
            self.assertEqual(OBSERVER.active_probes({"tunnel": None}, None), {})
            https.assert_not_called()
            resolve.assert_not_called()

    def test_interface_and_resolver_detection(self):
        self.assertEqual(OBSERVER.tunnel_name("""en0: flags=1
    inet 192.0.2.1
utun7: flags=1
    inet 198.18.25.1 --> 198.18.25.1
    inet6 fd7d:25ca:3510:90::1 prefixlen 126
"""), "utun7")
        self.assertEqual(OBSERVER.first_resolver("""DNS configuration

resolver #1
    nameserver[0] : 127.0.0.1
    port : 15553
resolver #2
    nameserver[0] : 192.0.2.53
DNS configuration (for scoped queries)
resolver #1
    nameserver[0] : 192.0.2.54
"""), OBSERVER.LOCAL_DNS)

    def test_stun_response_requires_matching_transaction_and_mapped_address(self):
        transaction = b"123456789012"
        attribute = struct.pack("!HHBBH4s", 0x0020, 8, 0, 1, 0x1234, b"\x01\x02\x03\x04")
        packet = struct.pack("!HHI12s", 0x0101, len(attribute), OBSERVER.STUN_COOKIE, transaction) + attribute
        self.assertTrue(OBSERVER.valid_stun_reply(packet, transaction))
        self.assertFalse(OBSERVER.valid_stun_reply(packet, b"000000000000"))
        self.assertFalse(OBSERVER.valid_stun_reply(packet[:-1], transaction))


if __name__ == "__main__":
    unittest.main()
