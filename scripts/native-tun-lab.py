#!/usr/bin/env python3
"""Verify the scoped Hide! TUN lab. Live mode needs a local sudo session."""

import argparse
import contextlib
import ctypes
import errno
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / ".build/mihomo-check/mihomo"
TARGET_CHOICES = [
    ("inet", socket.AF_INET, ("192.0.2.14", "192.0.2.23", "198.51.100.87", "203.0.113.42")),
    ("inet6", socket.AF_INET6, ("2001:db8:14::14", "2001:db8:23::23", "2001:db8:87::87")),
]
REPLY = b"Hide native TUN fixture"
SUDO = "/usr/bin/sudo"
TUN_WORKER = ROOT / ".build/debug/HideTUNWorker"
CURL = "/usr/bin/curl"
APPLICATION_PORT = 48406
CONTROL_PORT = 48407
DARWIN_BOUND_IF = {socket.AF_INET: (socket.IPPROTO_IP, 25), socket.AF_INET6: (socket.IPPROTO_IPV6, 125)}
LAB_ADDRESSES = {"inet": "198.18.25.1", "inet6": "fd7d:25ca:3510:90::1"}


def config(port, python_path, targets, interface_only=False):
    if not 1024 <= port <= 65535:
        raise ValueError("Invalid local relay port.")
    if not Path(python_path).is_absolute() or re.search(r"[,()\x00-\x1f\x7f]", python_path):
        raise ValueError("The fixture requires an absolute Python path without rule delimiters.")
    tun = {
        "enable": True, "stack": "gvisor", "auto-route": False,
        "file-descriptor": 3, "recvmsgx": False, "sendmsgx": False,
        "auto-detect-interface": False, "dns-mode": "disabled", "mtu": 1380,
        "inet6-address": [LAB_ADDRESSES["inet6"] + "/126"],
    }
    value = {
        "mode": "rule", "ipv6": True, "allow-lan": False,
        # Mihomo derives the TUN IPv4 address from this field even when DNS is disabled.
        "dns": {"enable": False, "fake-ip-range": LAB_ADDRESSES["inet"] + "/16"},
        "tun": tun, "rules": ["MATCH,REJECT"],
    }
    if interface_only:
        return value

    routes = worker_targets([address for _, _, address in targets])
    target_rules = ",".join(
        f"(IP-CIDR{'6' if family == socket.AF_INET6 else ''},{address}/{128 if family == socket.AF_INET6 else 32})"
        for _, family, address in routes
    )
    scope = f"(OR,({target_rules}))"
    value.update({
        "find-process-mode": "always",
        "log-level": "info",
        "proxies": [{
            "name": "Hide-TUN-Lab", "type": "socks5", "server": "127.0.0.1",
            "port": port, "udp": True, "interface-name": "lo0",
        }],
        "rules": [
            f"AND,({scope},(DST-PORT,{CONTROL_PORT})),Hide-TUN-Lab",
            f"AND,({scope},(DST-PORT,{APPLICATION_PORT}),(PROCESS-PATH,{CURL}),(NETWORK,tcp)),Hide-TUN-Lab",
            f"AND,({scope},(DST-PORT,{APPLICATION_PORT}),(PROCESS-PATH,{python_path}),(NETWORK,udp)),Hide-TUN-Lab",
            "MATCH,REJECT",
        ],
    })
    return value


def stop(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def engine_command(engine, directory, relay_port, python_path, targets, interface_only=False):
    path = directory / "config.json"
    path.write_text(json.dumps(config(relay_port, python_path, targets, interface_only), ensure_ascii=False))
    return [str(engine), "-d", str(directory), "-f", str(path)]


def executable_path():
    buffer = ctypes.create_string_buffer(4096)
    libproc = ctypes.CDLL("/usr/lib/libproc.dylib")
    libproc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    libproc.proc_pidpath.restype = ctypes.c_int
    if libproc.proc_pidpath(os.getpid(), buffer, ctypes.sizeof(buffer)) <= 0:
        raise RuntimeError("The lab could not identify its UDP test process.")
    return os.fsdecode(buffer.value)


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
        elif key == "flags" and "HOST" in value:
            fields["host"] = True
    return fields


def select_targets(lookup=route, interface_only=False, excluded=()):
    result = []
    for kind, family, choices in TARGET_CHOICES:
        for address in choices:
            if address in excluded:
                continue
            baseline = lookup(kind, address)
            if interface_only or (baseline.get("destination") != address and not baseline.get("host")):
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


def startup_diagnostics(evidence):
    worker_messages = []
    engine_messages = []
    for line in evidence.splitlines():
        if line.startswith(("Native TUN lab: ", "Worker: ", "Hide worker rejected", "sudo: ")):
            worker_messages.append(line)
        elif 'level=error' in line or "[TUN] Tun adapter listening at:" in line:
            engine_messages.append(line)
    return worker_messages + engine_messages[-4:]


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


def interfaces():
    return set(subprocess.check_output(["/sbin/ifconfig", "-l"], text=True, timeout=3).split())


def matching_lab_addresses(output, families):
    addresses = set(re.findall(r"^\s+(inet6?) (\S+)", output, re.MULTILINE))
    return {(family, LAB_ADDRESSES[family]) for family in families} <= addresses


def lab_interfaces(candidates, families=("inet", "inet6")):
    result = set()
    for name in sorted(candidates):
        if not re.fullmatch(r"utun[0-9]+", name):
            continue
        info = subprocess.run(["/sbin/ifconfig", name], capture_output=True, text=True, timeout=3)
        if info.returncode:
            continue
        if matching_lab_addresses(info.stdout, families):
            result.add(name)
    return result


def confirmed_interface(routes, owned_interfaces):
    candidates = {entry.get("interface") for entry in routes}
    if len(candidates) == 1 and candidates <= owned_interfaces:
        return next(iter(candidates))
    return None


def wait_for_reader(process, log):
    deadline = time.monotonic() + 25
    while process.poll() is None and time.monotonic() < deadline:
        ready = re.search(r"^Hide packet reader ready ([1-9][0-9]*)$", log_evidence(log), re.MULTILINE)
        if ready:
            return socket.if_indextoname(int(ready[1]))
        time.sleep(0.05)
    raise RuntimeError("The unprivileged packet reader did not confirm the interface.")


def wait_for_tunnel(process, previous, defaults, targets, interface_only, reader):
    deadline = time.monotonic() + 6
    routes = [{} for _ in targets]
    added = set()
    owned = set()
    ipv4_owned = set()
    required = {"inet", *(kind for kind, _, _ in targets)} if not interface_only else {"inet", "inet6"}
    while process.poll() is None and time.monotonic() < deadline:
        for index, current in enumerate(system_routes()):
            label = "IPv4" if index == 0 else "IPv6"
            change = route_change(f"{label} default route", defaults[index], current)
            if change:
                raise RuntimeError(change)
        added = interfaces() - previous
        owned = lab_interfaces(added, required) & {reader}
        if interface_only:
            ipv4_owned = lab_interfaces(added, ("inet",)) & {reader}
            if len(owned) == 1:
                return next(iter(owned))
        else:
            routes = [route(kind, address) for kind, _, address in targets]
            interface = confirmed_interface(routes, owned)
            if interface:
                return interface
        time.sleep(0.15)

    status = "New interfaces: " + (", ".join(sorted(added)) or "none")
    status += ". Matching lab addresses: " + (", ".join(sorted(owned)) or "none") + "."
    if interface_only:
        if len(ipv4_owned) == 1 and process.poll() is None:
            return next(iter(ipv4_owned))
        raise RuntimeError(f"No new utun carried the expected lab IPv4 address. {status}")
    state = ", ".join(
        f"{address} -> {entry.get('interface', 'no route')}"
        + (" (already present)" if entry.get("interface") in previous else "")
        for (_, _, address), entry in zip(targets, routes)
    )
    raise RuntimeError(f"The selected routes did not reach a single lab interface. Last observed: {state}. {status}")


def bound_control(target, interface):
    kind, family, address = target
    if not lab_interfaces({interface}, (kind,)):
        return [f"{family.name} bound control unavailable: {interface} lacks its lab address."]
    index = socket.if_nametoindex(interface)
    outcomes = []
    for transport, socktype in (("TCP", socket.SOCK_STREAM), ("UDP", socket.SOCK_DGRAM)):
        label = f"{family.name} {transport} bound to {interface}"
        try:
            with socket.socket(family, socktype) as probe:
                probe.settimeout(2)
                level, option = DARWIN_BOUND_IF[family]
                probe.setsockopt(level, option, index)
                probe.bind((LAB_ADDRESSES[kind], 0))
                probe.connect((address, CONTROL_PORT))
                if transport == "TCP":
                    probe.sendall(b"GET / HTTP/1.1\r\nHost: hide-tun-lab\r\nConnection: close\r\n\r\n")
                    with http.client.HTTPResponse(probe) as response:
                        response.begin()
                        reply = response.read(len(REPLY) + 1)
                else:
                    probe.sendall(b"Hide UDP probe")
                    reply = probe.recv(1024)
            outcomes.append(f"{label}: " + ("local relay replied." if reply == REPLY else "unexpected reply."))
        except (socket.timeout, http.client.HTTPException, OSError) as error:
            outcomes.append(f"{label}: {error}.")
    return outcomes


def rejection_count(log, target, transport):
    _, family, address = target
    host = f"[{address}]" if family == socket.AF_INET6 else address
    destination = f"--> {host}:{APPLICATION_PORT} "
    return sum(f"[{transport}]" in line and destination in line and "match Match using REJECT" in line
               for line in log_evidence(log).splitlines())


def send_probes(targets, interface, system_log=None):
    failures = []
    for target in targets:
        kind, family, address = target
        initial_errors = len(failures)
        endpoint = f"[{address}]" if family == socket.AF_INET6 else address
        for port, mode in ((CONTROL_PORT, "address rule"), (APPLICATION_PORT, "application rule")):
            if route(kind, address).get("interface") != interface:
                raise RuntimeError(f"The {family.name} test route left {interface}. Probes stopped.")
            allow_block = system_log is not None and port == APPLICATION_PORT
            tcp_rejections = rejection_count(system_log, target, "TCP") if allow_block else 0
            try:
                reply = subprocess.run([CURL, "--silent", "--show-error", "--fail", "--noproxy", "*",
                                        "--max-time", "2", f"http://{endpoint}:{port}/"],
                                       capture_output=True, timeout=3)
                if reply.returncode == 0 and reply.stdout == REPLY:
                    print(f"{family.name} TCP via {mode}: local relay replied.", flush=True)
                elif (allow_block and reply.returncode in (52, 56) and not reply.stdout
                      and rejection_count(system_log, target, "TCP") > tcp_rejections):
                    print(f"{family.name} TCP application attribution unavailable; Mihomo rejected the connection.", flush=True)
                else:
                    failures.append(f"{family.name} TCP via {mode}: missing relay response (curl {reply.returncode}).")
            except subprocess.TimeoutExpired:
                failures.append(f"{family.name} TCP via {mode}: curl did not exit before the deadline.")
            udp_rejections = rejection_count(system_log, target, "UDP") if allow_block else 0
            try:
                if route(kind, address).get("interface") != interface:
                    raise RuntimeError(f"The {family.name} test route left {interface}. Probes stopped.")
                with socket.socket(family, socket.SOCK_DGRAM) as probe:
                    probe.settimeout(2)
                    probe.sendto(b"Hide UDP probe", (address, port))
                    if probe.recv(1024) != REPLY:
                        failures.append(f"{family.name} UDP via {mode}: unexpected response.")
                    else:
                        print(f"{family.name} UDP via {mode}: local relay replied.", flush=True)
            except socket.timeout:
                if allow_block and rejection_count(system_log, target, "UDP") > udp_rejections:
                    print(f"{family.name} UDP application attribution unavailable; Mihomo rejected the datagram.", flush=True)
                else:
                    failures.append(f"{family.name} UDP via {mode}: relay timed out.")
            except OSError as error:
                failures.append(f"{family.name} UDP via {mode}: {error}.")
        if len(failures) != initial_errors:
            failures.extend(bound_control(target, interface))
    return failures


def check_unlisted_process(log, target, interface):
    kind, family, address = target
    if route(kind, address).get("interface") != interface:
        raise RuntimeError(f"The {family.name} test route left {interface}. Probes stopped.")
    previous = rejection_count(log, target, "TCP")
    flag = "-6" if family == socket.AF_INET6 else "-4"
    result = subprocess.run(
        ["/usr/bin/nc", flag, "-w", "2", address, str(APPLICATION_PORT)],
        input=f"GET / HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n".encode(),
        capture_output=True, timeout=3
    )
    if b"200 OK" in result.stdout or rejection_count(log, target, "TCP") <= previous:
        raise RuntimeError(f"The {family.name} unlisted application rejection could not be verified.")
    print(f"{family.name} TCP from an unlisted process: Mihomo rejected the connection.", flush=True)


def witness_blocks(targets, interface, change):
    # A timeout alone proves nothing. Require the exact PF rule's outbound
    # counter to increase while the local packet reader is still running.
    index = socket.if_nametoindex(interface)
    for kind, family, address in targets:
        if route(kind, address).get("interface") != interface:
            raise RuntimeError("Guard witness route changed.")
        command = -4 if family == socket.AF_INET else -6
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            level, option = DARWIN_BOUND_IF[family]
            probe.setsockopt(level, option, index)
            probe.bind((LAB_ADDRESSES[kind], 0))
            probe.settimeout(.25)
            change(command, b"C")
            try:
                probe.sendto(b"Hide guard witness", (address, CONTROL_PORT))
                probe.recv(1024)
            except socket.timeout:
                pass
            except OSError as error:
                if error.errno not in (errno.EACCES, errno.EPERM):
                    raise
            else:
                raise RuntimeError("A blocked test datagram received a reply.")
            change(command, b"D")
        print(f"PF counted a blocked {family.name} datagram.", flush=True)


@contextlib.contextmanager
def packet_guard(targets, *, offline=False):
    if not targets:
        yield None
        return
    # Keep the control pipe outside the engine process tree. An engine crash
    # cannot release the destination blocks while the launcher is cleaning up.
    command = ([TUN_WORKER, "--check-guard"] if offline else
               [SUDO, "-n", "/Library/PrivilegedHelperTools/org.hideclient.lab/HideTUNWorker", "--guard-lab"])
    command.extend(address for _, _, address in targets)
    guard = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)

    def change(index, expected=None):
        if index is not None:
            if guard.stdin.write(struct.pack("!i", index)) != 4:
                raise RuntimeError("Incomplete guard request.")
        expected = expected or (b"T" if index else b"B")
        if not select.select([guard.stdout], [], [], 10)[0] or guard.stdout.read(1) != expected:
            raise RuntimeError("PF did not confirm the scoped rules. Check PF status and the active anchor.")

    try:
        change(None)
        yield change
    finally:
        guard.stdin.close()
        guard.stdout.close()
        # Never kill the privileged owner while it is removing its private rules.
        if guard.wait(timeout=12) != 0:
            raise RuntimeError("PF guard failed. Check PF status and private anchor cleanup.")


def conflicting_target(evidence, targets):
    for _, family, address in targets:
        label = "IPv4" if family == socket.AF_INET else "IPv6"
        if re.search(rf"^Worker: lab interface setup failed at {label} host route \(exit [1-9][0-9]*: File exists\)\.$",
                     evidence, re.MULTILINE):
            return address
    return None


def run_live(probe_family, interface_only, system_check=False):
    excluded = set()
    while True:
        conflict = run_live_attempt(probe_family, interface_only, excluded, system_check)
        if conflict is None:
            return
        excluded.add(conflict)
        print(f"Host route {conflict} became occupied. Selecting another reserved address after cleanup.", flush=True)


def run_live_attempt(probe_family, interface_only, excluded, system_check):
    if os.geteuid() == 0:
        raise RuntimeError("Run the launcher as your normal user.")
    auth = subprocess.run([SUDO, "-n", "/usr/bin/true"], capture_output=True, timeout=3)
    if auth.returncode:
        raise RuntimeError("Use scripts/check-tun-worker.sh to authorize the temporary worker.")

    # Use the same nonprivileged local relay as the packet integration tests.
    sys.path.insert(0, str(ROOT / "Tests/Fixtures"))
    from mihomo_loopback import Relay, serve

    previous = interfaces()
    defaults = system_routes()
    targets, addresses = select_targets(interface_only=interface_only, excluded=excluded)
    probes = [target for target in targets if probe_family in ("both", target[0])]
    if interface_only:
        print("Interface-only mode. No test routes or traffic probes.", flush=True)
    else:
        print("Selected test addresses: " + " and ".join(address for _, _, address in probes), flush=True)
    dns = dns_state()
    existing_tunnels = sorted({
        entry["interface"] for entry in defaults if entry.get("interface", "").startswith("utun")
    })
    if existing_tunnels:
        print("A pre-existing tunnel already serves a default route: " + ", ".join(existing_tunnels), flush=True)

    with packet_guard([] if interface_only else targets) as guard, \
            tempfile.TemporaryFile(mode="w+") as log, serve(Relay, REPLY) as relay:
        command = [TUN_WORKER, "--run-lab", ENGINE]
        if interface_only:
            command.append("--interface-only")
        else:
            command.extend(["--scoped", str(relay.server_address[1]),
                            *(address for _, _, address in targets), executable_path()])
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=log, stderr=log)
        problems = []
        active = False
        try:
            reader = wait_for_reader(process, log)
            interface = wait_for_tunnel(process, previous, defaults, probes, interface_only, reader)
            print(f"Verified the lab interface {interface}.", flush=True)
            if interface_only:
                ipv6_status = "present" if lab_interfaces({interface}) else "not assigned"
                print(f"Lab IPv4 address present. Lab IPv6 address {ipv6_status}.", flush=True)
            if interface_only and [route(kind, ip) for kind, _, ip in targets] != addresses:
                raise RuntimeError("An existing test route changed in interface-only mode.")
            if dns_state() != dns:
                raise RuntimeError("System DNS changed during this test.")
            if not interface_only:
                witness_blocks(probes, interface, guard)
                guard(socket.if_nametoindex(interface))
                active = True
                print("PF loaded destination blocks outside the verified test interface.", flush=True)
                problems.extend(send_probes(probes, interface, log if system_check else None))
                if not problems:
                    for target in probes:
                        check_unlisted_process(log, target, interface)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            problems.append(f"Probe stopped: {error}")
        except KeyboardInterrupt:
            problems.append("Probe stopped by the user.")
        finally:
            if guard:
                try:
                    guard(0)
                    if active and process.poll() is None:
                        witness_blocks(probes, interface, guard)
                except (OSError, RuntimeError) as error:
                    problems.append(f"PF shutdown check failed: {error}")
            try:
                process.stdin.close()
                try:
                    process.wait(timeout=7)
                except subprocess.TimeoutExpired:
                    stop(process)
                if process.returncode:
                    problems.append(f"The packet worker exited with status {process.returncode}.")
                for _ in range(10):
                    changes = cleanup_changes(
                        defaults, addresses, dns, targets, system_routes(),
                        [route(kind, ip) for kind, _, ip in targets], dns_state()
                    )
                    remaining = lab_interfaces(interfaces() - previous, ("inet",))
                    if remaining:
                        changes.append("Lab interface still present: " + ", ".join(sorted(remaining)) + ".")
                    if not changes:
                        break
                    time.sleep(0.2)
                problems.extend(f"After stop: {change}" for change in changes)
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                problems.append(f"Cleanup could not be verified: {error}")

        evidence = log_evidence(log)
        if problems:
            # Only retry a route collision before readiness, after an otherwise clean shutdown.
            if not interface_only and problems == [
                "Probe stopped: The unprivileged packet reader did not confirm the interface.",
                "The packet worker exited with status 1.",
            ]:
                conflict = conflicting_target(evidence, targets)
                if conflict:
                    return conflict
            decisions = [
                line for line in evidence.splitlines()
                if any(address in line for _, _, address in probes)
                and any(marker in line for marker in ("[TCP]", "[UDP]", "[Process]"))
            ]
            if not interface_only:
                problems.append(f"Mihomo recorded {len(decisions)} test packet or process decisions.")
                problems.extend(decisions[-12:])
            problems.extend(startup_diagnostics(evidence))
            raise RuntimeError("\n".join(problems))
        if "using Hide-TUN-Lab" in evidence:
            print("Mihomo recorded the test relay in its route decisions.")
        print("Test routes, default routes and DNS match their initial state.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Validate the config without changing routes.")
    mode.add_argument("--run", action="store_true", help="Run the time-limited, privileged two-address lab.")
    parser.add_argument("--interface-only", action="store_true", help="Create the test interface without installing routes.")
    parser.add_argument("--system-check", action="store_true",
                        help="Allow only witnessed process rejections when testing system-wide routing.")
    parser.add_argument("--probe-family", choices=("both", "ipv4", "ipv6"), default="both",
                        help="Check traffic for both families or only the selected family.")
    parser.add_argument("--engine", type=Path, default=ENGINE)
    args = parser.parse_args()
    if args.system_check and not args.run:
        parser.error("--system-check requires --run.")
    if args.run:
        if args.engine != ENGINE:
            parser.error("The installed worker only accepts its pinned engine.")
        probe_family = {"both": "both", "ipv4": "inet", "ipv6": "inet6"}[args.probe_family]
        run_live(probe_family, args.interface_only, args.system_check)
    else:
        targets, _ = select_targets(interface_only=args.interface_only)
        with tempfile.TemporaryDirectory(prefix="hide-tun-config-") as directory:
            command = engine_command(args.engine.resolve(strict=True), Path(directory), 18080, executable_path(), targets, args.interface_only)
            subprocess.run([command[0], "-t", *command[1:]], check=True, timeout=10)
        description = "interface-only configuration" if args.interface_only else (
            "scoped configuration for " + " and ".join(address for _, _, address in targets)
        )
        print(f"Validated the {description}. No system routes were changed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"Native TUN lab: {error}", file=sys.stderr)
        raise SystemExit(1)
