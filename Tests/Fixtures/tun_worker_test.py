"""Run the actual worker and pinned engine without privileges or a TUN."""
import os
from pathlib import Path
import select
import subprocess
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKER = ROOT / ".build/debug/HideTUNWorker"
ENGINE = ROOT / ".build/mihomo-check/mihomo"


@unittest.skipIf(os.geteuid() == 0, "Run as a normal user")
class WorkerTests(unittest.TestCase):
    def test_refuses_untrusted_inputs(self):
        for args in (["--offline", "/usr/bin/true"], ["--interface-only"],
                     ["--offline", ENGINE, "--config", "/dev/null"]):
            with self.subTest(args=args):
                with subprocess.Popen([WORKER, *args], stdin=subprocess.PIPE, stderr=subprocess.PIPE) as worker:
                    self.assertEqual(worker.wait(timeout=5), 1)

    def test_lease(self):
        for action in ("eof", "signal", "child-exit"):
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
                        os.kill(pid, 9)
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
