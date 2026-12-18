"""Verify synthetic IPv4 and IPv6 datagrams through the fd adapter and Mihomo."""
import contextlib
import json
import pathlib
import socket
import struct
import subprocess
import sys
import time

from mihomo_loopback import Relay, serve, wait_for_port


IP_FAMILIES = [
    (socket.AF_INET, "198.18.0.2", "192.0.2.10"),
    (socket.AF_INET6, "2001:db8:1::2", "2001:db8:2::10"),
]
SOURCE_PORT = 40123
DESTINATION_PORT = 443


def checksum(packet):
    if len(packet) % 2:
        packet += b"\x00"
    words = struct.unpack(f"!{len(packet) // 2}H", packet)
    total = sum(words)
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def request(family, source, destination):
    body = b"hide packet fixture"
    length = len(body) + 8
    udp = struct.pack("!4H", SOURCE_PORT, DESTINATION_PORT, length, 0)
    src = socket.inet_pton(family, source)
    dst = socket.inet_pton(family, destination)
    if family == socket.AF_INET6:
        pseudo_header = struct.pack("!16s16sI3xB", src, dst, length, 17)
        udp = udp[:6] + struct.pack("!H", checksum(pseudo_header + udp + body) or 65535)
        header = struct.pack("!IHBB16s16s", 6 << 28, length, 17, 64, src, dst)
    else:
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + length, 0, 0, 64, 17, 0, src, dst)
        header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + udp + body


def verify_reply(packet, family, source, destination):
    if family == socket.AF_INET6:
        assert packet[0] >> 4 == 6 and packet[6] == 17, packet[:40].hex()
        assert packet[8:24] == socket.inet_pton(family, destination)
        assert packet[24:40] == socket.inet_pton(family, source)
        offset = 40
    else:
        assert packet[0] >> 4 == 4 and packet[9] == 17, packet[:20].hex()
        assert packet[12:16] == socket.inet_pton(family, destination)
        assert packet[16:20] == socket.inet_pton(family, source)
        offset = (packet[0] & 15) * 4
    assert struct.unpack_from("!2H", packet, offset) == (DESTINATION_PORT, SOURCE_PORT)
    assert packet[offset + 8:] == b"Hide packet relay"

@contextlib.contextmanager
def process(args, log, **kwargs):
    proc = subprocess.Popen(args, stdout=log, stderr=log, **kwargs)
    try:
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def run(core, adapter, file):
    config = json.loads(file.read_text())
    with serve(Relay, b"Hide packet relay") as relay:
        relay.drop_first = True
        config["proxies"][0]["port"] = relay.server_address[1]
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            listener = reservation.getsockname()[1]
        config.update({"mixed-port": listener, "bind-address": "127.0.0.1", "allow-lan": False, "ipv6": True})
        file.write_text(json.dumps(config))
        with (file.parent / "packet.log").open("w+") as log:
            try:
                with process([core, "-d", str(file.parent), "-f", str(file)], log) as mihomo:
                    wait_for_port(mihomo, listener)
                    test_packet(adapter, listener, log)
            except Exception:
                log.seek(0)
                print(log.read(), file=sys.stderr)
                raise


def test_packet(adapter, listener, log):
    for family, source, destination in IP_FAMILIES:
        test_address_family(adapter, listener, log, family, source, destination)


def test_address_family(adapter, listener, log, family, source, destination):
    local, upstream = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with local, upstream:
        descriptor = upstream.fileno()
        args = [
            adapter, "--device", f"fd://{descriptor}",
            "--proxy", f"socks5://127.0.0.1:{listener}", "--mtu", "1380",
        ]
        with process(args, log, pass_fds=(descriptor,)) as tunnel:
            local.settimeout(0.35)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and tunnel.poll() is None:
                local.send(request(family, source, destination))
                try:
                    verify_reply(local.recv(2048), family, source, destination)
                    return
                except TimeoutError:
                    continue
            raise RuntimeError(f"The packet adapter did not return a UDP reply for {family.name}")


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]))
