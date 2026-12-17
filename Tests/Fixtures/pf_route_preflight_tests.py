import importlib.util
import pathlib
import unittest

path = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "pf-route-preflight.py"
spec = importlib.util.spec_from_file_location("pf_route_preflight", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class PreflightTests(unittest.TestCase):
    def test_existing_tunnel_and_missing_ipv6(self):
        result = module.assess('Status: Disabled', 'anchor "com.apple/*" all',
                               'interface: utun4', '')
        self.assertTrue(any('existing tunnel' in item for item in result))
        self.assertTrue(any('IPv6 default route unavailable' in item for item in result))
        self.assertTrue(any('remain unverified' in item for item in result))

    def test_missing_data_never_implies_protection(self):
        result = module.assess('', '', '', '')
        self.assertTrue(any('status unavailable' in item for item in result))
        self.assertTrue(any('anchor reachability has not been verified' in item for item in result))
        self.assertEqual(len(result), 4)

    def test_enabled_pf_is_not_treated_as_compatible(self):
        result = module.assess('Status: Enabled', 'pass all', 'interface: en0', 'interface: en0')
        self.assertTrue(any('ownership review' in item for item in result))
        self.assertTrue(any('anchor reachability is unknown' in item for item in result))


if __name__ == '__main__':
    unittest.main()
