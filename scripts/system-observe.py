#!/usr/bin/env python3
"""Bounded independent macOS system-session observations. No network changes."""

import argparse
import ipaddress
import os
import re
import socket
import struct
import subprocess
import sys
from urllib.parse import urlsplit


HTTPS = "https://www.gstatic.com/generate_204"
DNS = "198.18.25.2"
LOCAL_DNS = (("127.0.0.1",), 15553)
STUN = "stun.cloudflare.com"
STUN_COOKIE = 0x2112A442
# Numeric route lookups only. No packets are sent to these documentation/sample addresses.
SAMPLES = ("192.0.2.1", "198.18.25.2", "1.1.1.1", "2001:db8::1", "8000::1")
ANCHOR = "/sbin/pfctl", "-a", "com.apple/000-hide.system"


def command(arguments, timeout=4):
    try:
        result = subprocess.run(arguments, capture_output=True, text=True,
                                stdin=subprocess.DEVNULL, timeout=timeout,
                                env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})
        return result.stdout if result.returncode == 0 else None
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None


def tunnel_name(report):
    interfaces = re.split(r"(?m)^(?=\S)", report or "")
    matches = []
    for interface in interfaces:
        name = re.match(r"^(utun\d+):", interface)
        if (name and re.search(r"(?m)^\s+inet 198\.18\.25\.1\s", interface)
                and re.search(r"(?m)^\s+inet6 fd7d:25ca:3510:90::1(?:%\S+)?\s", interface)):
            matches.append(name.group(1))
    return matches[0] if len(matches) == 1 else None


def route(address, family=None):
    family = family or ("-inet6" if ipaddress.ip_address(address).version == 6 else "-inet")
    report = command(["/sbin/route", "-n", "get", family, address])
    if report is None:
        return None
    fields = dict(re.findall(r"(?m)^\s*(interface|gateway):\s*(\S+)\s*$", report))
    return (fields["interface"], fields.get("gateway")) if "interface" in fields else None


def first_resolver(report):
    match = re.search(r"(?m)^DNS configuration\s*\n(?:\s*\n)*resolver #1\s*\n"
                      r"(.*?)(?=^resolver #\d+|^DNS configuration \(|\Z)",
                      report or "", re.DOTALL)
    if not match:
        return None
    servers = tuple(re.findall(r"(?m)^\s+nameserver\[\d+\]\s*:\s*(\S+)\s*$", match.group(1)))
    ports = re.findall(r"(?m)^\s+port\s*:\s*(\d+)\s*$", match.group(1))
    return servers, int(ports[0]) if len(ports) == 1 else None


def firewall():
    # Read only. A separate terminal may have no administrator ticket.
    rules = command(["/usr/bin/sudo", "-n", *ANCHOR, "-s", "rules"])
    info = command(["/usr/bin/sudo", "-n", "/sbin/pfctl", "-s", "info"])
    if rules is None or info is None:
        return "unavailable", None
    lines = rules.splitlines()
    if not lines:
        return "empty", None
    if not re.search(r"(?m)^Status:\s+Enabled\b", info):
        return "disabled or unknown", None
    if not lines[-1].strip().endswith('label "hide-system-block"'):
        return "unrecognized", None
    labels = command(["/usr/bin/sudo", "-n", *ANCHOR, "-s", "labels"])
    count = re.search(r"(?m)^hide-system-block\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+(\d+)\s+\d+\s*$", labels or "")
    return ("marked block only" if len(lines) == 3 else "marked anchor with exceptions",
            int(count.group(1)) if count else None)


def snapshot():
    return {
        "tunnel": tunnel_name(command(["/sbin/ifconfig"])),
        "samples": tuple(route(address) for address in SAMPLES),
        "defaults": (route("default", "-inet"), route("default", "-inet6")),
        "resolver": first_resolver(command(["/usr/sbin/scutil", "--dns"])),
        "firewall": firewall(),
    }


def active_path(state):
    tunnel = state["tunnel"]
    return bool(tunnel and state["resolver"] == LOCAL_DNS and
                all(path and path[0] == tunnel for path in state["samples"]))


def guarded_path(state):
    return active_path(state) and state["firewall"][0] == "marked anchor with exceptions"


def describe(label, state):
    own = state["tunnel"]
    print(f"\n{label}")
    print("- Hide-address interface: " + (own or "not observed"))
    print("- Independent split-route / DNS-address lookup samples: " +
          ", ".join("Hide" if own and path and path[0] == own else "other" if path else "unavailable"
                    for path in state["samples"]))
    print("- First unscoped resolver: " + ("Hide" if state["resolver"] == LOCAL_DNS else
                                          "other" if state["resolver"] else "unavailable"))
    print("- Hide PF anchor: " + state["firewall"][0])


def interface_bytes(name):
    report = command(["/usr/sbin/netstat", "-ibn", "-I", name])
    rows = (report or "").splitlines()
    try:
        header = rows[0].split()
        row = next(line.split() for line in rows[1:] if line.split()[0:1] == [name] and "<Link#" in line)
        return int(row[header.index("Ibytes")]), int(row[header.index("Obytes")])
    except (IndexError, StopIteration, ValueError):
        return None


def https(url, version, pinned=None):
    args = ["/usr/bin/curl", "-q", "--noproxy", "*", "--proto", "=https", f"-{version}",
            "--silent", "--connect-timeout", "4", "--max-time", "7", "--output", "/dev/null",
            "--write-out", "%{http_code} %{remote_ip}"]
    if pinned:
        address = f"[{pinned}]" if version == 6 else pinned
        parts = urlsplit(url)
        args += ["--resolve", f"{parts.hostname}:{parts.port or 443}:{address}"]
    result = command(args + [url], 9)
    fields = (result or "").split()
    if len(fields) == 2 and re.fullmatch(r"[1-5]\d\d", fields[0]):
        try:
            return fields[0], str(ipaddress.ip_address(fields[1]))
        except ValueError:
            pass
    return None


def udp_echo(host, port):
    version = ipaddress.ip_address(host).version
    payload = os.urandom(24)
    try:
        with socket.socket(socket.AF_INET6 if version == 6 else socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.connect((host, port))
            sock.sendall(payload)
            return sock.recv(25) == payload
    except OSError:
        return False


def system_addresses(host):
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        report = command(["/usr/bin/dscacheutil", "-q", "host", "-a", "name", host])
        addresses = []
        for candidate in re.findall(r"(?m)^(?:ip_address|ipv6_address):\s*(\S+)\s*$", report or ""):
            try:
                addresses.append(str(ipaddress.ip_address(candidate)))
            except ValueError:
                continue
        return addresses


def valid_stun_reply(packet, transaction):
    if len(packet) < 20:
        return False
    kind, length, cookie, received = struct.unpack_from("!HHI12s", packet)
    if kind != 0x0101 or cookie != STUN_COOKIE or received != transaction or length % 4 or length + 20 != len(packet):
        return False
    offset = 20
    mapped = False
    while offset < len(packet):
        if offset + 4 > len(packet):
            return False
        attribute, size = struct.unpack_from("!HH", packet, offset)
        start = offset + 4
        offset = start + (size + 3) // 4 * 4
        if offset > len(packet):
            return False
        if attribute == 0x0020 and size in (8, 20):
            family = packet[start + 1]
            mapped = family == (1 if size == 8 else 2)
    return mapped


def stun_binding(host):
    version = ipaddress.ip_address(host).version
    transaction = os.urandom(12)
    try:
        with socket.socket(socket.AF_INET6 if version == 6 else socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.connect((host, 3478))
            sock.sendall(struct.pack("!HHI12s", 0x0001, 0, STUN_COOKIE, transaction))
            return valid_stun_reply(sock.recv(2048), transaction)
    except OSError:
        return False


def active_probes(state, args):
    own = state["tunnel"]
    if not guarded_path(state):
        print("No network probes sent. Hide's sampled routes/resolver or firewall readback are missing.")
        return {}
    before = interface_bytes(own)
    replies = {}
    addresses = system_addresses(urlsplit(args.https_endpoint).hostname)
    for version in (4, 6):
        if not guarded_path(snapshot()):
            print("Route/DNS observations changed. Remaining probes skipped.")
            break
        address = next((address for address in addresses if ipaddress.ip_address(address).version == version
                        and (path := route(address)) and path[0] == own), None)
        if address is None:
            print(f"- Ordinary HTTPS IPv{version}: no resolved address with a matching tunnel route.")
            continue
        result = https(args.https_endpoint, version, address)
        if result:
            code, address = result
            path = route(address)
            print(f"- Ordinary HTTPS IPv{version}: HTTP {code}; destination route " +
                  ("matches Hide" if path and path[0] == own else "changed or unavailable"))
            if path and path[0] == own:
                replies[version] = address
        else:
            print(f"- Ordinary HTTPS IPv{version}: no HTTPS response (unresolved or unreachable).")
    if guarded_path(snapshot()):
        resolved = command(["/usr/bin/dscacheutil", "-q", "host", "-a", "name", "example.com"])
        print("- macOS system hostname lookup: " + ("answer observed (may be cached)" if resolved and
              re.search(r"(?m)^ip_address:\s*\S+", resolved) else "no answer"))
    if guarded_path(snapshot()):
        reply = command(["/usr/bin/dig", "@" + DNS, "example.com", "A", "+time=2", "+tries=1", "+noall", "+answer"], 4)
        print("- Explicit tunnel DNS request: " + ("answer observed" if reply and reply.strip() else "no answer"))
    if args.udp_echo:
        host, port = args.udp_echo
        path = route(host)
        if guarded_path(snapshot()) and path and path[0] == own:
            print("- Ordinary UDP echo: " + ("matching payload received" if udp_echo(host, port) else "no matching reply"))
        else:
            print("- UDP echo skipped; route or guard observations do not match Hide.")
    elif guarded_path(snapshot()):
        stun_addresses = system_addresses(STUN)
        for version in (4, 6):
            if not guarded_path(snapshot()):
                print("- Remaining UDP probes skipped; route or guard observations changed.")
                break
            host = next((address for address in stun_addresses if ipaddress.ip_address(address).version == version
                         and (path := route(address)) and path[0] == own), None)
            if host is None:
                print(f"- Ordinary UDP IPv{version} (public STUN): no address with a matching tunnel route.")
                continue
            print(f"- Ordinary UDP IPv{version} (public STUN): " + ("matching response" if stun_binding(host) else "no response"))
    after = interface_bytes(own)
    if before is not None and after is not None and all(end >= start for start, end in zip(before, after)):
        print(f"- Hide interface byte deltas: in {after[0] - before[0]}, out {after[1] - before[1]} (includes other traffic).")
    else:
        print("- Hide interface byte counters: unavailable.")
    return replies


def observe_cycle(args, profile):
    before = snapshot()
    describe(f"Before connecting — {profile}", before)
    if before["tunnel"]:
        print("Hide's interface already exists. Disconnect and unlock before recording a clean baseline.")
        return 2
    if any(path and path[0].startswith("utun") for path in before["defaults"]):
        print("An existing VPN owns a default route. Preserve it; use a compatible test host for system activation.")
        return 2
    if before["firewall"][0] != "empty":
        print("A clean Hide PF anchor could not be observed. Check authorization and recovery before connecting.")
        return 2
    input(f"Connect a saved {profile} profile in Hide. Once the attempt finishes, press Enter to observe and send bounded HTTPS/DNS probes. ")
    connected = snapshot()
    describe("Connection attempt", connected)
    replies = active_probes(connected, args)
    choice = input("If running, click Disconnect (keep the firewall block). Press Enter for readback, or type 'probe' to attempt HTTPS to the previously reached endpoint. If blocking fails, that endpoint may receive your current IP. ")
    blocked = snapshot()
    describe("After disconnect, before unlock", blocked)
    if choice.strip() == "probe":
        if blocked["tunnel"] or blocked["firewall"][0] != "marked block only" or not replies:
            print("Blocked-phase traffic probe skipped. The marked block-only anchor and previous HTTPS response are required.")
        else:
            print("- Explicit block witness: the selected endpoint could receive this request if blocking fails.")
            for version, address in replies.items():
                reached = https(args.https_endpoint, version, address)
                print(f"- Blocked-phase HTTPS IPv{version}: " + ("RESPONSE OBSERVED — unexpected" if reached else "no HTTPS response"))
            count = firewall()[1]
            initial = blocked["firewall"][1]
            print("- PF outbound block counter: " + (f"+{count - initial}" if count is not None and initial is not None and count >= initial else "unavailable"))
    input("If blocked, click Unlock Internet. Press Enter after restoration. ")
    restored = snapshot()
    describe("After unlock", restored)
    for key, label in (("defaults", "Default-route interface/gateway snapshots"),
                       ("samples", "Sample route interface/gateway snapshots"),
                       ("resolver", "First resolver address snapshot")):
        print(f"- {label}: " + ("unavailable" if before[key] is None or restored[key] is None else
                                "matches baseline" if before[key] == restored[key] else "changed"))
    print("Observed results only. Endpoint/path verification, transition leaks and complete system coverage remain pending.")
    if restored["tunnel"] or restored["firewall"][0] != "empty" or any(before[key] != restored[key] for key in ("defaults", "samples", "resolver")):
        print("A clean baseline was not restored. Stop and use Hide's recovery procedure.")
        return 2
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--https-endpoint", default=HTTPS, help="HTTPS endpoint (defaults to the same HTTP 204 probe as Hide)")
    parser.add_argument("--udp-echo", nargs=2, metavar=("ADDRESS", "PORT"), help="An echo receiver you own")
    parser.add_argument("--cycles", type=int, choices=(1, 4), default=1, help="One selected profile, or VPN, Tor over VPN, Tor and Hybrid in sequence")
    args = parser.parse_args()
    try:
        url = urlsplit(args.https_endpoint)
        if (url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None or
                url.query or url.fragment or not (1 <= (url.port or 443) <= 65535)):
            raise ValueError
        if args.udp_echo:
            host, value = args.udp_echo
            port = int(value)
            if not 1 <= port <= 65535 or not ipaddress.ip_address(host).is_global:
                raise ValueError
            args.udp_echo = (str(ipaddress.ip_address(host)), port)
    except ValueError:
        parser.error("Use a valid HTTPS URL without credentials/query/fragment and an optional public numeric UDP endpoint.")
    if sys.platform != "darwin" or os.geteuid() == 0 or not sys.stdin.isatty():
        parser.error("Run interactively as an ordinary macOS user.")
    print("Read-only Hide session observations. Quit this observer at any prompt with Ctrl-C.")
    print("No settings are changed. Numeric routes are sampled, never exhaustive. PF readback needs an existing sudo ticket.")
    print("Active probes contact the configured HTTPS endpoint, the system DNS resolver and either the public Cloudflare STUN service or your optional UDP echo receiver. Mapped addresses are discarded.")
    profiles = ("VPN", "Tor over VPN", "Tor-only", "Hybrid") if args.cycles == 4 else ("selected",)
    for profile in profiles:
        result = observe_cycle(args, profile)
        if result != 0:
            return result
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        print("\nObserver stopped. The app session is unchanged. Disconnect/unlock in Hide or use documented recovery.")
        sys.exit(1)
