"""Run the actual worker and pinned engine without privileges or a TUN."""
import array
import json
import os
import runpy
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import time
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKER = ROOT / ".build/debug/HideTUNWorker"
ENGINE = ROOT / ".build/mihomo-check/mihomo"


@unittest.skipIf(os.geteuid() == 0, "Run as a normal user")
class WorkerTests(unittest.TestCase):
    def test_system_guard_requires_installed_authorized_helper(self):
        for action in ("--system-profile-guard", "--recover-system", "--diagnose-system"):
            result = subprocess.run([WORKER, action], input=b"", capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 82)  # System guard authorization rejected.
            self.assertEqual(result.stdout, b"")

    def test_refuses_untrusted_inputs(self):
        for args in (["--offline", "/usr/bin/true"], ["--interface-only"], ["--lend-utun"], ["--lend-lab"],
                     ["--lend-lab", "0.0.0.0/0", "::/0"], ["--lend-fixture"],
                     ["--offline", ENGINE, "--config", "/dev/null"]):
            with self.subTest(args=args):
                with subprocess.Popen([WORKER, *args], stdin=subprocess.PIPE, stderr=subprocess.PIPE) as worker:
                    self.assertEqual(worker.wait(timeout=5), 1)

    def test_pf_lifetime_across_packet_reader_shutdown(self):
        lab = runpy.run_path(str(ROOT / "scripts/native-tun-lab.py"))
        targets = lab["worker_targets"](["192.0.2.14", "2001:db8:14::14"])
        with lab["packet_guard"](targets, offline=True) as change:
            change(17)
            with subprocess.Popen([WORKER, "--offline", ENGINE], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as worker:
                self.assertTrue(select.select([worker.stdout], [], [], 5)[0])
                child = int(worker.stdout.readline().split()[1])
                os.kill(child, signal.SIGKILL)
                self.assertEqual(worker.wait(timeout=5), 1)
            change(0)

    def test_pf_rejects_bad_targets_and_state_transitions(self):
        good = ["192.0.2.23", "2001:db8:14::14"]
        for addresses, request in [(["0.0.0.0/0", good[1]], b""),
                                   ([good[0], "::/0"], b""),
                                   (good, struct.pack("!i", -1)),
                                   (good, struct.pack("!ii", 17, 18)),
                                   (good, struct.pack("!iii", 17, 0, 17)),
                                   (good, b"x")]:
            with self.subTest(addresses=addresses, request=request):
                result = subprocess.run([WORKER, "--check-guard", *addresses], input=request,
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 1)
        live = subprocess.run([WORKER, "--guard-lab", *good], input=b"", capture_output=True, timeout=5)
        self.assertEqual(live.returncode, 1)
        self.assertFalse(live.stdout)

    def test_local_handoff_to_pinned_engine(self):
        result = subprocess.run([WORKER, "--verify-local-handoff", ENGINE],
                                capture_output=True, timeout=15, check=True)
        self.assertIn(b"Verified local descriptor handoff", result.stdout)

    def test_private_profile_input(self):
        profile = {"mode": "rule", "ipv6": True, "allow-lan": False, "rules": ["MATCH,REJECT"],
                   "tun": {"enable": True, "route-address": ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]}}
        command = [WORKER, "--check-profile", ENGINE]
        data = json.dumps(profile).encode()
        with tempfile.TemporaryFile() as source:
            for body, expected in [(data, 0), (b"", 1), (b" " * (16 * 1024 * 1024 + 1), 1),
                                   (json.dumps(dict(profile, listeners=[])).encode(), 1),
                                   (json.dumps(dict(profile, sniffer={"enable": False})).encode(), 0),
                                   (json.dumps(dict(profile, sniffer={"enable": True})).encode(), 1),
                                   (json.dumps(dict(profile, sniffer={"enable": False, "override-destination": True})).encode(), 1),
                                   (json.dumps(dict(profile, rules=["MATCH,DIRECT"])).encode(), 1)]:
                source.seek(0)
                source.truncate()
                source.write(body)
                source.seek(0)
                result = subprocess.run(command, stdin=source, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, expected)
                self.assertFalse(result.stdout)
                if body:
                    self.assertNotIn(body[:15], result.stderr)
        with tempfile.NamedTemporaryFile() as linked:
            linked.write(data)
            linked.seek(0)
            self.assertEqual(subprocess.run(command, stdin=linked, capture_output=True, timeout=5).returncode, 1)
        self.assertEqual(subprocess.run(command, input=data, capture_output=True, timeout=5).returncode, 1)

    def test_scoped_config_matches_packet_lab(self):
        lab = runpy.run_path(str(ROOT / "scripts/native-tun-lab.py"))
        path = lab["executable_path"]()
        addresses = ["192.0.2.23", "2001:db8:14::14"]
        expected = lab["config"](18080, path, lab["worker_targets"](addresses))
        result = subprocess.run([WORKER, "--check", ENGINE, "--scoped", "18080", *addresses, path],
                                check=True, capture_output=True, timeout=10)
        self.assertEqual(json.loads(result.stdout), expected)

    def test_scope_cannot_widen_routes_or_inject_rules(self):
        valid = ["18080", "192.0.2.14", "2001:db8:14::14", "/usr/bin/python3"]
        for index, value in [(0, "0"), (0, "65536"), (1, "0.0.0.0/0"), (2, "::/0"),
                             (3, "/tmp/test),DIRECT"), (3, "relative")]:
            args = valid.copy()
            args[index] = value
            with self.subTest(value=value):
                result = subprocess.run([WORKER, "--check", ENGINE, "--scoped", *args],
                                        capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 1)
                self.assertFalse(result.stdout)

    def test_worker_crash_retires_engine_and_private_directory(self):
        with subprocess.Popen([WORKER, "--offline", ENGINE], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as worker:
            self.assertTrue(select.select([worker.stdout], [], [], 5)[0])
            label, pid = worker.stdout.readline().split()
            self.assertEqual(label, b"child")
            pid = int(pid)
            command = subprocess.check_output(["/bin/ps", "-p", str(pid), "-o", "command="], text=True)
            directory = Path(command.split()[0]).parent
            self.assertTrue(directory.name.startswith("Hide-Packets-"))
            self.assertTrue((directory / "config.json").is_file())
            tun = json.loads((directory / "config.json").read_text())["tun"]
            self.assertTrue(tun["enable"])
            self.assertEqual(tun["file-descriptor"], 3)
            self.assertFalse(tun["auto-route"])
            worker.kill()
            self.assertEqual(worker.wait(timeout=5), -9)
            # Keep our original input pipe open so only the worker's death
            # can trigger cleanup. The owner inherits stdout until it exits.
            self.assertTrue(select.select([worker.stdout], [], [], 5)[0])
            self.assertEqual(worker.stdout.read(1), b"")
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)
            self.assertFalse(directory.exists())

    def test_profile_guard_limits_requests_and_requires_engine_exit(self):
        endpoint = b"tcp 192.0.2.14 443"
        header = b"v1 en0 1380\n"
        good = header + endpoint
        for request in (header, header + b"tcp server.invalid 443", good + b"\n" + endpoint,
                        b"v1 lo0 1380\n" + endpoint, b"v1 en0 9000\n" + endpoint, good):
            owner, peer = socket.socketpair()
            with self.subTest(request=request), owner, peer, subprocess.Popen(
                [WORKER, "--offline-profile-guard"], stdin=subprocess.PIPE, stdout=peer, stderr=subprocess.PIPE
            ) as guard:
                peer.close()
                owner.settimeout(5)
                owner.sendall(bytes([len(request)]) + request)
                if request == good:
                    version, ancillary, _, _ = owner.recvmsg(1, socket.CMSG_SPACE(4))
                    self.assertEqual(version, b"\x01")
                    level, kind, body = ancillary[0]
                    self.assertEqual((level, kind), (socket.SOL_SOCKET, socket.SCM_RIGHTS))
                    os.close(array.array("i", body)[0])
                    self.assertEqual(owner.recv(1), b"\x01")
                    owner.sendall(b"\x02")
                    self.assertEqual(owner.recv(1), b"\x03")
                    owner.sendall(b"\x04")
                    self.assertEqual(owner.recv(1), b"\x05")
                    # Try to release with the engine pipe still open.
                    owner.sendall(b"\x06")
                self.assertEqual(owner.recv(1), b"")
                self.assertEqual(guard.wait(timeout=5), 1)

    def test_profile_guard_accepts_full_ipv6_carrier_rules(self):
        request = (b"v1 en123456789 1380\n"
                   b"tcp 2001:db8:ffff:ffff:ffff:ffff:ffff:ffff 65535\n"
                   b"udp 2001:db8:ffff:ffff:ffff:ffff:ffff:fffe 65535")
        owner, peer = socket.socketpair()
        with owner, peer, subprocess.Popen([WORKER, "--offline-profile-guard"], stdin=subprocess.PIPE,
                                            stdout=peer, stderr=subprocess.PIPE) as guard:
            peer.close()
            owner.settimeout(5)
            owner.sendall(bytes([len(request)]) + request)
            version, ancillary, _, _ = owner.recvmsg(1, socket.CMSG_SPACE(4))
            self.assertEqual(version, b"\x01")
            os.close(array.array("i", ancillary[0][2])[0])
            self.assertEqual(owner.recv(1), b"\x01")
            owner.sendall(b"\x02")
            self.assertEqual(owner.recv(1), b"\x03")
            owner.sendall(b"\x04")
            self.assertEqual(owner.recv(1), b"\x05")
            guard.stdin.close()
            owner.sendall(b"\x08")
            self.assertEqual(owner.recv(1), b"\x07")
            self.assertEqual(guard.wait(timeout=5), 0)

    def test_staged_profile_guard_waits_for_preparation_and_holds_block(self):
        request = b"v2 en0 1380\ntcp 192.0.2.14 443"
        for finish in (True, False):
            owner, peer = socket.socketpair()
            with self.subTest(finish=finish), owner, peer, subprocess.Popen(
                [WORKER, "--offline-profile-guard"], stdin=subprocess.PIPE, stdout=peer, stderr=subprocess.PIPE
            ) as guard:
                peer.close()
                owner.settimeout(5)
                owner.sendall(bytes([len(request)]) + request)
                self.assertEqual(owner.recv(1), b"\x08")
                # Preparation must finish before an interface is handed off.
                self.assertFalse(select.select([owner], [], [], 0.1)[0])
                if not finish:
                    guard.stdin.close()
                    self.assertEqual(owner.recv(1), b"")
                    self.assertEqual(guard.wait(timeout=5), 1)
                    continue
                owner.sendall(b"\x09")
                version, ancillary, _, _ = owner.recvmsg(1, socket.CMSG_SPACE(4))
                self.assertEqual(version, b"\x01")
                level, kind, body = ancillary[0]
                self.assertEqual((level, kind), (socket.SOL_SOCKET, socket.SCM_RIGHTS))
                os.close(array.array("i", body)[0])
                self.assertEqual(owner.recv(1), b"\x01")
                owner.sendall(b"\x02")
                self.assertEqual(owner.recv(1), b"\x03")
                owner.sendall(b"\x04")
                self.assertEqual(owner.recv(1), b"\x05")
                guard.stdin.close()
                owner.sendall(b"\x08")
                self.assertEqual(owner.recv(1), b"\x07")
                self.assertEqual(guard.wait(timeout=5), 0)

    def test_guard_observes_engine_pipe_without_owner_notification(self):
        for request in (b"\x02", b"\x03"):
            owner, peer = socket.socketpair()
            with self.subTest(request=request), owner, peer:
                owner.settimeout(5)
                with subprocess.Popen([WORKER, "--offline-engine-guard"], stdin=subprocess.PIPE,
                                      stdout=peer, stderr=subprocess.PIPE) as guard:
                    peer.close()
                    self.assertEqual(owner.recv(1), b"\x01")
                    owner.sendall(request)
                    if request == b"\x02":
                        self.assertEqual(owner.recv(1), b"\x03")
                        guard.stdin.close()
                        self.assertEqual(owner.recv(1), b"\x05")
                        self.assertEqual(guard.wait(timeout=5), 0)
                    else:
                        self.assertEqual(owner.recv(1), b"")
                        self.assertEqual(guard.wait(timeout=5), 1)

    def test_guard_retires_when_owner_is_suspended_and_core_dies(self):
        with subprocess.Popen([WORKER, "--offline", ENGINE], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as worker:
            self.assertTrue(select.select([worker.stdout], [], [], 8)[0])
            core = int(worker.stdout.readline().split()[1])
            owner = int(subprocess.check_output(["/bin/ps", "-p", str(core), "-o", "ppid="]))
            children = subprocess.check_output(["/usr/bin/pgrep", "-P", str(owner)]).split()
            guard, = [int(pid) for pid in children if int(pid) != core]
            os.kill(owner, signal.SIGSTOP)
            try:
                os.kill(core, signal.SIGKILL)
                deadline = time.monotonic() + 4
                while time.monotonic() < deadline:
                    state = subprocess.run(["/bin/ps", "-p", str(guard), "-o", "state="],
                                           capture_output=True).stdout.strip()
                    if not state or state.startswith(b"Z"):
                        break
                    time.sleep(.05)
                else:
                    self.fail("The guard still depended on the suspended owner")
            finally:
                os.kill(owner, signal.SIGCONT)
            self.assertEqual(worker.wait(timeout=5), 1)

    def test_lease(self):
        for action in ("eof", "signal", "child-exit", "stalled-engine", "stop-byte"):
            with self.subTest(action=action), subprocess.Popen(
                [WORKER, "--offline", ENGINE], stdin=subprocess.PIPE, stdout=subprocess.PIPE
            ) as worker:
                try:
                    self.assertTrue(select.select([worker.stdout], [], [], 5)[0])
                    label, pid = worker.stdout.readline().split()
                    self.assertEqual(label, b"child")
                    pid = int(pid)
                    time.sleep(.4)
                    self.assertIsNone(worker.poll())
                    os.kill(pid, 0)
                    if action == "signal":
                        worker.terminate()
                    elif action == "child-exit":
                        os.kill(pid, signal.SIGKILL)
                    elif action == "stalled-engine":
                        os.kill(pid, signal.SIGSTOP)
                        worker.stdin.close()
                    elif action == "stop-byte":
                        worker.stdin.write(b"x")
                        worker.stdin.flush()
                    else:
                        worker.stdin.close()
                    self.assertEqual(worker.wait(timeout=5), 1 if action == "child-exit" else 0)
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)
                finally:
                    if worker.poll() is None:
                        worker.terminate()


if __name__ == "__main__":
    unittest.main()
