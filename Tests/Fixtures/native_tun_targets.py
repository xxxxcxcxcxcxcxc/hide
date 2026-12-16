"""Unit checks for the native lab's address selection. No network changes."""

from pathlib import Path
import runpy
import unittest

lab = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/native-tun-lab.py"))
choose = lab["select_targets"]
worker_targets = lab["worker_targets"]


class NativeTunTargets(unittest.TestCase):
    def test_existing_host_routes_are_skipped(self):
        def lookup(_kind, address):
            if address in ("192.0.2.14", "2001:db8:14::14"):
                return {"destination": address, "interface": "utun6"}
            return {"destination": "default", "interface": "en0"}

        targets, baselines = choose(lookup)
        addresses = [target[2] for target in targets]
        self.assertEqual(addresses, ["192.0.2.23", "2001:db8:23::23"])
        self.assertEqual(worker_targets(addresses), targets)
        self.assertEqual([entry["destination"] for entry in baselines], ["default", "default"])
        config = lab["config"](18080, "/usr/bin/python3", targets)
        self.assertEqual(config["tun"]["route-address"], ["192.0.2.23/32", "2001:db8:23::23/128"])

    def test_lab_refuses_to_replace_all_occupied_candidates(self):
        with self.assertRaisesRegex(RuntimeError, "No unused AF_INET test address"):
            choose(lambda _kind, address: {"destination": address})

    def test_worker_refuses_addresses_outside_the_lab(self):
        with self.assertRaisesRegex(RuntimeError, "reserved test addresses"):
            worker_targets(["192.168.1.1", "2001:db8:14::14"])


if __name__ == "__main__":
    unittest.main()
