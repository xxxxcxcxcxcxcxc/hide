"""Unit checks for the native lab's address selection. No network changes."""

from pathlib import Path
import runpy
import socket
import subprocess
import unittest
from unittest.mock import Mock, patch

lab = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/native-tun-lab.py"))
choose = lab["select_targets"]
worker_targets = lab["worker_targets"]


class NativeTunTargets(unittest.TestCase):
    def test_startup_diagnostics_preserve_the_first_worker_failure(self):
        evidence = "\n".join([
            "Worker: lab interface setup failed at IPv6 host route.",
            "Hide worker rejected the request or could not run the pinned engine.",
            "Worker: lab startup stopped at interface handoff.",
            "Hide worker rejected the request or could not run the pinned engine.",
            "Hide worker rejected the request or could not run the pinned engine.",
        ])
        self.assertEqual(lab["startup_diagnostics"](evidence), evidence.splitlines())

    def test_reader_requires_kernel_index_before_probes(self):
        reader = lab["wait_for_reader"]
        process = Mock()
        process.poll.side_effect = [None, None, 1]
        with patch.dict(reader.__globals__, {"log_evidence": lambda _: "Hide packet reader ready 17\n"}), \
                patch("socket.if_indextoname", return_value="utun9") as lookup:
            self.assertEqual(reader(process, None), "utun9")
            lookup.assert_called_once_with(17)
        with patch.dict(reader.__globals__, {"log_evidence": lambda _: "Hide packet reader ready 0\n"}):
            with self.assertRaises(RuntimeError):
                reader(process, None)

    def test_guard_witness_requires_blocked_packet_and_counter(self):
        targets = worker_targets(["192.0.2.23", "2001:db8:14::14"])
        witness = lab["witness_blocks"]
        with patch.dict(witness.__globals__, {"route": lambda *_: {"interface": "utun7"}, "print": Mock()}), \
                patch("socket.if_nametoindex", return_value=17), patch("socket.socket") as make_socket:
            probe = make_socket.return_value.__enter__.return_value
            probe.recv.side_effect = socket.timeout()
            commands = []
            witness(targets, "utun7", lambda *args: commands.append(args))
            self.assertEqual(commands, [(-4, b"C"), (-4, b"D"), (-6, b"C"), (-6, b"D")])
            probe.recv.side_effect = None
            probe.recv.return_value = b"unexpected"
            with self.assertRaisesRegex(RuntimeError, "received a reply"):
                witness(targets, "utun7", Mock())
            probe.recv.side_effect = socket.timeout()
            check = Mock(side_effect=[None, RuntimeError("no PF counter")])
            with self.assertRaisesRegex(RuntimeError, "no PF counter"):
                witness(targets, "utun7", check)

    def test_system_check_cli_dispatches_to_live_mode(self):
        main = lab["main"]
        dispatch = Mock()
        with patch.dict(main.__globals__, {"run_live": dispatch}), \
                patch("sys.argv", ["native-tun-lab.py", "--run", "--system-check"]):
            self.assertEqual(main(), 0)
        dispatch.assert_called_once_with("both", False, True)

    def test_live_launcher_refuses_root(self):
        with patch("os.geteuid", return_value=0), patch("subprocess.run") as run:
            with self.assertRaisesRegex(RuntimeError, "normal user"):
                lab["run_live"]("both", False)
            run.assert_not_called()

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
        self.assertNotIn("route-address", config["tun"])
        self.assertFalse(config["tun"]["auto-route"])
        self.assertEqual(config["tun"]["file-descriptor"], 3)
        self.assertIn("192.0.2.23/32", config["rules"][0])
        self.assertIn("2001:db8:23::23/128", config["rules"][0])

    def test_host_flag_also_excludes_noncanonical_destination(self):
        def lookup(_kind, address):
            if address == "2001:db8:14::14":
                return {"destination": "2001:db8:14:0::14", "host": True}
            return {"destination": "default"}

        targets, _ = choose(lookup)
        self.assertEqual(targets[1][2], "2001:db8:23::23")

    def test_retry_excludes_only_the_conflicting_address(self):
        targets = worker_targets(["192.0.2.14", "2001:db8:14::14"])
        evidence = "Worker: lab interface setup failed at IPv6 host route (exit 1: File exists)."
        conflict = lab["conflicting_target"](evidence, targets)
        self.assertEqual(conflict, "2001:db8:14::14")
        selected, _ = choose(lambda *_: {}, excluded={conflict})
        self.assertEqual([target[2] for target in selected], ["192.0.2.14", "2001:db8:23::23"])
        self.assertIsNone(lab["conflicting_target"](evidence.replace("File exists", "Invalid argument"), targets))

    def test_lab_refuses_to_replace_all_occupied_candidates(self):
        with self.assertRaisesRegex(RuntimeError, "No unused AF_INET test address"):
            choose(lambda _kind, address: {"destination": address})

    def test_worker_refuses_addresses_outside_the_lab(self):
        with self.assertRaisesRegex(RuntimeError, "reserved test addresses"):
            worker_targets(["192.168.1.1", "2001:db8:14::14"])

    def test_external_host_route_is_reported_separately_from_default_and_dns(self):
        targets = worker_targets(["192.0.2.23", "2001:db8:14::14"])
        default_v4 = {"destination": "default", "interface": "utun6"}
        external_host = {"destination": "192.0.2.23", "interface": "utun6", "mask": "255.255.255.255"}
        changes = lab["cleanup_changes"](
            [default_v4, {}], [default_v4, {}], b"same-dns", targets,
            [default_v4, {}], [external_host, {}], b"same-dns"
        )
        self.assertEqual(len(changes), 1)
        self.assertIn("IPv4 test route 192.0.2.23 changed", changes[0])
        self.assertIn("default via utun6 -> 192.0.2.23 via utun6", changes[0])

    def test_dns_change_does_not_report_any_route_change(self):
        targets = worker_targets(["192.0.2.23", "2001:db8:14::14"])
        routes = [{}, {}]
        changes = lab["cleanup_changes"](routes, routes, b"before", targets, routes, routes, b"after")
        self.assertEqual(changes, ["The system DNS snapshot changed. The lab did not configure a DNS server."])

    def test_interface_only_does_not_change_routing_or_require_unused_addresses(self):
        def occupied(_kind, address):
            return {"destination": address, "interface": "utun6"}

        targets, baselines = choose(occupied, interface_only=True)
        self.assertEqual(len(baselines), 2)
        config = lab["config"](18080, "/usr/bin/python3", targets, interface_only=True)
        self.assertFalse(config["tun"]["auto-route"])
        self.assertFalse(config["tun"]["auto-detect-interface"])
        self.assertNotIn("route-address", config["tun"])
        self.assertNotIn("proxies", config)
        self.assertEqual(config["rules"], ["MATCH,REJECT"])
        self.assertFalse(config["dns"]["enable"])

    def test_routing_fixture_never_omits_an_enabled_familys_route(self):
        targets = worker_targets(["192.0.2.23", "2001:db8:14::14"])
        with self.assertRaises(RuntimeError):
            lab["config"](18080, "/usr/bin/python3", targets[:1])

    def test_only_confirmed_lab_interface_can_receive_probes(self):
        confirm = lab["confirmed_interface"]
        self.assertIsNone(confirm([{"interface": "utun6"}], {"utun7"}))
        self.assertIsNone(confirm([{"interface": "utun7"}, {}], {"utun7"}))
        self.assertEqual(confirm([{"interface": "utun7"}], {"utun7"}), "utun7")
        self.assertEqual(confirm([{"interface": "utun7"}, {"interface": "utun7"}], {"utun7"}), "utun7")

    def test_pinned_engine_derives_lab_ipv4_from_disabled_dns_config(self):
        targets = worker_targets(["192.0.2.23", "2001:db8:14::14"])
        for interface_only in (True, False):
            config = lab["config"](18080, "/usr/bin/python3", targets, interface_only)
            self.assertNotIn("inet4-address", config["tun"])
            self.assertEqual(config["dns"]["fake-ip-range"], "198.18.25.1/16")
            self.assertFalse(config["dns"]["enable"])

    def test_ipv4_is_reported_when_mihomo_omits_its_ipv6_address(self):
        output = "utun7: flags=8051\n\tinet 198.18.25.1 --> 198.18.25.1 netmask 0xfffffffc\n"
        self.assertTrue(lab["matching_lab_addresses"](output, ("inet",)))
        self.assertFalse(lab["matching_lab_addresses"](output, ("inet", "inet6")))
        output += "\tinet6 fd7d:25ca:3510:90::1 prefixlen 126\n"
        self.assertTrue(lab["matching_lab_addresses"](output, ("inet", "inet6")))

    def test_control_bypasses_process_matching_only_on_reserved_address_and_port(self):
        targets = worker_targets(["192.0.2.23", "2001:db8:14::14"])
        rules = lab["config"](18080, "/usr/bin/python3", targets)["rules"]
        self.assertIn("(DST-PORT,48407)", rules[0])
        self.assertNotIn("PROCESS-PATH", rules[0])
        for rule in rules[:-1]:
            self.assertIn("(IP-CIDR,192.0.2.23/32)", rule)
            self.assertIn("(IP-CIDR6,2001:db8:14::14/128)", rule)
        for rule in rules[1:-1]:
            self.assertIn("(DST-PORT,48406)", rule)
            self.assertIn("PROCESS-PATH", rule)
        self.assertEqual(rules[-1], "MATCH,REJECT")

    def test_timeout_preserves_tcp_udp_and_bound_control_results(self):
        target = worker_targets(["192.0.2.23", "2001:db8:14::14"])[0]
        send_probes = lab["send_probes"]
        with patch.dict(send_probes.__globals__, {
            "route": lambda *_: {"interface": "utun7"},
            "bound_control": lambda *_: ["bound control was attempted"],
        }), patch("subprocess.run", side_effect=subprocess.TimeoutExpired("curl", 3)), patch("socket.socket") as make_socket:
            probe = make_socket.return_value.__enter__.return_value
            probe.recv.side_effect = socket.timeout("timed out")
            failures = send_probes([target], "utun7")
        self.assertEqual(len(failures), 5)
        self.assertIn("curl did not exit", failures[0])
        self.assertIn("UDP via address rule: relay timed out", failures[1])
        self.assertEqual(failures[-1], "bound control was attempted")

    def test_system_probe_requires_fresh_rejection_for_unavailable_process_rules(self):
        target = worker_targets(["192.0.2.23", "2001:db8:14::14"])[0]
        send = lab["send_probes"]
        for counts, expected in (([0, 1, 0, 1], []), ([1, 1, 1, 1], ["TCP", "UDP"])):
            with self.subTest(counts=counts), patch.dict(send.__globals__, {
                "route": lambda *_: {"interface": "utun7"},
                "bound_control": lambda *_: [],
                "rejection_count": Mock(side_effect=counts),
                "print": Mock(),
            }), patch("subprocess.run", side_effect=[
                subprocess.CompletedProcess([], 0, stdout=lab["REPLY"]),
                subprocess.CompletedProcess([], 52, stdout=b""),
            ]), patch("socket.socket") as make_socket:
                probe = make_socket.return_value.__enter__.return_value
                probe.recv.side_effect = [lab["REPLY"], socket.timeout()]
                failures = send([target], "utun7", object())
                self.assertEqual([failure.split()[1] for failure in failures], expected)

    def test_unlisted_probe_requires_new_rejection_for_its_destination(self):
        target = worker_targets(["192.0.2.23", "2001:db8:14::14"])[1]
        check = lab["check_unlisted_process"]
        unrelated = "[TCP] 198.18.25.1:50000 --> 192.0.2.23:48406 match Match using REJECT"
        expected = "[TCP] [fd7d:25ca:3510:90::1]:50000 --> [2001:db8:14::14]:48406 match Match using REJECT"
        with patch.dict(check.__globals__, {"route": lambda *_: {"interface": "utun7"}}):
            with patch.dict(check.__globals__, {"log_evidence": lambda _: unrelated}), patch("subprocess.run"):
                with self.assertRaisesRegex(RuntimeError, "AF_INET6 unlisted application rejection"):
                    check(None, target, "utun7")
            evidence = iter(["", expected])
            with patch.dict(check.__globals__, {"log_evidence": lambda _: next(evidence)}):
                with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 1, stdout=b"")) as run:
                    check(None, target, "utun7")
                    self.assertIn("-6", run.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
