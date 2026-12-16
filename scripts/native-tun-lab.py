#!/usr/bin/env python3
"""Verify the scoped Hide! TUN lab. Live mode needs a local sudo session."""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / ".build/mihomo-check/mihomo"
# Uncompressed arm64 binary from the checksum-verified Mihomo v1.19.35 release.
ENGINE_SHA256 = "059cdc6ea7b10b4fdbf61be6541160a833a095f53ba1618aec3363a8c37c0f05"
TARGET_CHOICES = [
    ("inet", socket.AF_INET, ("192.0.2.14", "192.0.2.23", "198.51.100.87", "203.0.113.42")),
    ("inet6", socket.AF_INET6, ("2001:db8:14::14", "2001:db8:23::23", "2001:db8:87::87")),
]
REPLY = b"Hide native TUN fixture"
SUDO = "/usr/bin/sudo"
CURL = "/usr/bin/curl"
WORKER_LIFETIME = 20


def config(port, python_path, targets):
    if not 1024 <= port <= 65535:
        raise ValueError("Invalid local relay port.")
    if not Path(python_path).is_absolute() or re.search(r"[,()\x00-\x1f\x7f]", python_path):
        raise ValueError("The fixture requires an absolute Python path without rule delimiters.")
    return {
        "mode": "rule", "ipv6": True, "allow-lan": False, "find-process-mode": "always",
        "dns": {"enable": False},
        "tun": {
            "enable": True, "stack": "gvisor", "auto-route": True,
            "auto-detect-interface": False, "dns-mode": "disabled", "mtu": 1380,
            "inet4-address": ["198.18.25.1/30"],
            "inet6-address": ["fd7d:25ca:3510:90::1/126"],
            "route-address": [f"{address}/{32 if family == socket.AF_INET else 128}"
                              for _, family, address in targets],
        },
        "proxies": [{
            "name": "Hide-TUN-Lab", "type": "socks5", "server": "127.0.0.1",
            "port": port, "udp": True, "interface-name": "lo0",
        }],
        "rules": [
            f"AND,((PROCESS-PATH,{CURL}),(NETWORK,tcp)),Hide-TUN-Lab",
            f"AND,((PROCESS-PATH,{python_path}),(NETWORK,udp)),Hide-TUN-Lab",
            "MATCH,REJECT",
        ],
    }


def stop(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def engine_command(engine, directory, relay_port, python_path, targets):
    path = directory / "config.json"
    path.write_text(json.dumps(config(relay_port, python_path, targets), ensure_ascii=False))
    return [str(engine), "-d", str(directory), "-f", str(path)]


def executable_path():
    buffer = ctypes.create_string_buffer(4096)
    libproc = ctypes.CDLL("/usr/lib/libproc.dylib")
    libproc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    libproc.proc_pidpath.restype = ctypes.c_int
    if libproc.proc_pidpath(os.getpid(), buffer, ctypes.sizeof(buffer)) <= 0:
        raise RuntimeError("The lab could not identify its UDP test process.")
    return os.fsdecode(buffer.value)


def worker(engine, relay_port, python_path, addresses):
    if os.geteuid() != 0:
        raise RuntimeError("The native TUN worker needs administrator privileges.")
    targets = worker_targets(addresses)
    with engine.open("rb") as source:
        binary = source.read(64 * 1024 * 1024 + 1)
    if hashlib.sha256(binary).hexdigest() != ENGINE_SHA256:
        raise RuntimeError("The TUN lab requires the pinned Mihomo v1.19.35 arm64 binary.")
    with tempfile.TemporaryDirectory(prefix="hide-tun-worker-") as directory:
        directory = Path(directory)
        staged = directory / "mihomo"
        staged.write_bytes(binary)
        staged.chmod(0o700)
        command = engine_command(staged, directory, relay_port, python_path, targets)

        if any(route(kind, address).get("destination") == address for kind, _, address in targets):
            raise RuntimeError("A selected host route was acquired before startup. Run the lab again.")

        def finish(_signal, _frame):
            raise SystemExit(0)

        signal.signal(signal.SIGTERM, finish)
        signal.signal(signal.SIGINT, finish)
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                   env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})
        try:
            deadline = time.monotonic() + WORKER_LIFETIME
            while process.poll() is None and time.monotonic() < deadline:
                readable, _, _ = select.select([sys.stdin.fileno()], [], [], 0.2)
                if readable:
                    break
            if process.returncode not in (None, 0):
                return process.returncode
            return 0
        finally:
            stop(process)


def route(family, address):
    result = subprocess.run(["/sbin/route", "-n", "get", f"-{family}", address],
                            capture_output=True, text=True, timeout=3)
    if result.returncode:
        return {}
    fields = {}
    for line in result.stdout.splitlines():
        key, _, value = line.strip().partition(":")
        if key in {"destination", "mask", "gateway", "interface"}:
            fields[key] = value.strip()
    return fields


def select_targets(lookup=route):
    result = []
    for kind, family, choices in TARGET_CHOICES:
        for address in choices:
            baseline = lookup(kind, address)
            if baseline.get("destination") != address:
                result.append(((kind, family, address), baseline))
                break
        else:
            raise RuntimeError(f"No unused {family.name} test address was found. No routes changed.")
    return [target for target, _ in result], [baseline for _, baseline in result]


def worker_targets(addresses):
    if len(addresses) != len(TARGET_CHOICES):
        raise RuntimeError("Expected one scoped test address per IP family.")
    targets = []
    for (kind, family, choices), address in zip(TARGET_CHOICES, addresses):
        if address not in choices:
            raise RuntimeError("The lab only accepts its reserved test addresses.")
        targets.append((kind, family, address))
    return targets


def system_routes():
    return [route(kind, "default") for kind, _, _ in TARGET_CHOICES]


def dns_state():
    result = subprocess.run(["/usr/sbin/scutil", "--dns"], capture_output=True, check=True, timeout=3)
    return hashlib.sha256(result.stdout).digest()


def log_evidence(log):
    return os.pread(log.fileno(), 262_144, 0).decode(errors="replace")


def route_summary(entry):
    if not entry:
        return "no route"
    return f"{entry.get('destination', 'unknown destination')} via {entry.get('interface', 'unknown interface')}"


def route_change(label, before, after):
    if before == after:
        return None
    changed = ", ".join(sorted(key for key in before.keys() | after.keys() if before.get(key) != after.get(key)))
    return f"{label} changed ({changed}): {route_summary(before)} -> {route_summary(after)}."


def cleanup_changes(defaults, addresses, dns, targets, current_defaults, current_addresses, current_dns):
    changes = []
    for index, (_, family, address) in enumerate(targets):
        label = "IPv4" if family == socket.AF_INET else "IPv6"
        changes.append(route_change(f"{label} default route", defaults[index], current_defaults[index]))
        changes.append(route_change(f"{label} test route {address}", addresses[index], current_addresses[index]))
    if dns != current_dns:
        changes.append("The system DNS snapshot changed. The lab did not configure a DNS server.")
    return [change for change in changes if change]


def wait_for_tunnel(process, previous, defaults, targets):
    deadline = time.monotonic() + 6
    routes = [{} for _ in targets]
    while process.poll() is None and time.monotonic() < deadline:
        for index, current in enumerate(system_routes()):
            label = "IPv4" if index == 0 else "IPv6"
            change = route_change(f"{label} default route", defaults[index], current)
            if change:
                raise RuntimeError(change)
        routes = [route(kind, address) for kind, _, address in targets]
        interfaces = [entry.get("interface", "") for entry in routes]
        if len(set(interfaces)) == 1 and interfaces[0].startswith("utun") and interfaces[0] not in previous:
            return interfaces[0]
        time.sleep(0.15)
    state = ", ".join(
        f"{address} -> {entry.get('interface', 'no route')}"
        + (" (already present)" if entry.get("interface") in previous else "")
        for (_, _, address), entry in zip(targets, routes)
    )
    raise RuntimeError(f"No common new utun captured both addresses. Last observed: {state}.")


def send_probes(targets):
    for _, family, address in targets:
        endpoint = f"[{address}]" if family == socket.AF_INET6 else address
        reply = subprocess.run([CURL, "--silent", "--show-error", "--fail", "--noproxy", "*",
                                "--max-time", "2", f"http://{endpoint}:48406/"],
                               capture_output=True, timeout=3)
        if reply.returncode or reply.stdout != REPLY:
            raise RuntimeError(f"TCP probe through {family.name} failed.")
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.settimeout(2)
            probe.sendto(b"Hide UDP probe", (address, 48406))
            if probe.recv(1024) != REPLY:
                raise RuntimeError(f"UDP probe through {family.name} returned an unexpected response.")
        print(f"{family.name}: TCP and UDP reached the local relay through the application rules.")


def check_unlisted_process(log, address):
    def rejections():
        return log_evidence(log).count("match Match using REJECT")

    previous = rejections()
    result = subprocess.run(
        ["/usr/bin/nc", "-w", "2", address, "48406"],
        input=b"GET / HTTP/1.1\r\nHost: 192.0.2.14\r\nConnection: close\r\n\r\n",
        capture_output=True, timeout=3
    )
    if b"200 OK" in result.stdout or rejections() <= previous:
        raise RuntimeError("The unlisted application rejection could not be verified.")
    print("An unlisted process reached Mihomo and was rejected.")


def run_live(engine):
    if os.geteuid() == 0:
        raise RuntimeError("Run the launcher as your normal user. It requests privileges for the temporary worker.")
    auth = subprocess.run([SUDO, "-n", "/usr/bin/true"], capture_output=True, timeout=3)
    if auth.returncode:
        raise RuntimeError("Administrator authorization is pending. Run sudo -v in your Terminal first.")

    # Use the same nonprivileged local relay as the packet integration tests.
    sys.path.insert(0, str(ROOT / "Tests/Fixtures"))
    from mihomo_loopback import Relay, serve

    previous = set(subprocess.check_output(["/sbin/ifconfig", "-l"], text=True, timeout=3).split())
    defaults = system_routes()
    targets, addresses = select_targets()
    print("Selected test addresses: " + " and ".join(address for _, _, address in targets), flush=True)
    dns = dns_state()
    existing_tunnels = sorted({
        entry["interface"] for entry in defaults if entry.get("interface", "").startswith("utun")
    })
    if existing_tunnels:
        print("A pre-existing tunnel already serves a default route: " + ", ".join(existing_tunnels), flush=True)

    with tempfile.TemporaryFile(mode="w+") as log, serve(Relay, REPLY) as relay:
        command = [
            SUDO, "-n", "/usr/bin/python3", "-I", str(Path(__file__).resolve()), "--worker",
            "--engine", str(engine), "--relay-port", str(relay.server_address[1]),
            "--python-path", executable_path(),
            "--targets", *(address for _, _, address in targets),
        ]
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=log, stderr=log)
        problems = []
        try:
            interface = wait_for_tunnel(process, previous, defaults, targets)
            print(f"Both test routes selected new interface {interface}.", flush=True)
            if dns_state() != dns:
                raise RuntimeError("System DNS changed during this test.")
            send_probes(targets)
            check_unlisted_process(log, targets[0][2])
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            problems.append(f"Probe stopped: {error}")
        except KeyboardInterrupt:
            problems.append("Probe stopped by the user.")
        finally:
            try:
                process.stdin.close()
                try:
                    process.wait(timeout=7)
                except subprocess.TimeoutExpired:
                    stop(process)
                if process.returncode:
                    problems.append(f"The privileged worker exited with status {process.returncode}.")
                for _ in range(10):
                    changes = cleanup_changes(
                        defaults, addresses, dns, targets, system_routes(),
                        [route(kind, ip) for kind, _, ip in targets], dns_state()
                    )
                    if not changes:
                        break
                    time.sleep(0.2)
                problems.extend(f"After stop: {change}" for change in changes)
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                problems.append(f"Cleanup could not be verified: {error}")

        evidence = log_evidence(log)
        if problems:
            engine_messages = [
                line for line in evidence.splitlines()
                if line.startswith("Native TUN lab: ") or 'level=error' in line
            ]
            problems.extend(engine_messages[-4:])
            raise RuntimeError("\n".join(problems))
        if "using Hide-TUN-Lab" in evidence:
            print("Mihomo recorded the test relay in its route decisions.")
        print("Test routes, default routes and DNS match their initial state.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Validate the config without changing routes.")
    mode.add_argument("--run", action="store_true", help="Run the time-limited, privileged two-address lab.")
    mode.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--engine", type=Path, default=ENGINE)
    parser.add_argument("--relay-port", type=int, default=18080, help=argparse.SUPPRESS)
    parser.add_argument("--python-path", help=argparse.SUPPRESS)
    parser.add_argument("--targets", nargs=2, default=[], help=argparse.SUPPRESS)
    args = parser.parse_args()
    engine = args.engine.resolve(strict=True)
    if args.worker:
        if args.python_path is None:
            raise RuntimeError("Missing the test process identity.")
        return worker(engine, args.relay_port, args.python_path, args.targets)
    if args.run:
        run_live(engine)
    else:
        targets, _ = select_targets()
        with tempfile.TemporaryDirectory(prefix="hide-tun-config-") as directory:
            command = engine_command(engine, Path(directory), args.relay_port, executable_path(), targets)
            subprocess.run([command[0], "-t", *command[1:]], check=True, timeout=10)
        print("Validated the scoped configuration for " + " and ".join(address for _, _, address in targets)
              + ". No system routes were changed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"Native TUN lab: {error}", file=sys.stderr)
        raise SystemExit(1)
