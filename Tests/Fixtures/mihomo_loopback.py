"""Exercise a generated Hide! route using local SOCKS and HTTP fixtures."""
import contextlib
import errno
import http.server
import json
import pathlib
import random
import select
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time


def bind_datagram(sock):
    # Keep both ends of this local fixture separate from the engine's
    # wildcard ephemeral ports, as well as the scan's listener ports.
    for _ in range(64):
        try:
            sock.bind(("127.0.0.1", random.randrange(10240, 20000)))
            return
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
    raise RuntimeError("Cannot reserve a local UDP port")


class Relay(socketserver.StreamRequestHandler):
    def handle(self):
        greeting = self.rfile.read(2)
        if len(greeting) != 2 or greeting[0] != 5:
            return
        self.rfile.read(greeting[1])
        self.wfile.write(b"\x05\x00")
        header = self.rfile.read(4)
        if len(header) != 4 or header[0] != 5 or header[2] != 0:
            return
        length = {1: 4, 4: 16}.get(header[3])
        if header[3] == 3:
            length = self.rfile.read(1)[0]
        if length is None:
            return
        self.rfile.read(length + 2)
        if header[1] == 3:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as incoming:
                bind_datagram(incoming)
                self.wfile.write(udp_address(incoming.getsockname(), reply=True))
                # Keep the association usable for retransmissions until TCP closes.
                peer = None
                while True:
                    readable, _, _ = select.select([incoming, self.connection], [], [], 8)
                    if self.connection in readable or incoming not in readable:
                        return
                    packet, sender = incoming.recvfrom(65535)
                    if len(packet) < 4 or packet[:3] != b"\x00\x00\x00":
                        return
                    header_length = {1: 10, 4: 22}.get(packet[3])
                    if header_length is None or len(packet) < header_length:
                        return
                    if peer is None:
                        peer = sender
                        if getattr(self.server, "drop_first", False):
                            continue
                    if peer == sender:
                        incoming.sendto(packet[:header_length] + self.server.response, sender)
        if header[1] != 1:
            return
        self.wfile.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        while True:
            line = self.rfile.readline()
            if line in (b"\r\n", b""):
                break
        body = self.server.response
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: " +
                         str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)


class DirectWitness(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.arrivals += 1
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"direct witness")


@contextlib.contextmanager
def serve(handler, response=b"", transport=socketserver.ThreadingTCPServer):
    with transport(("127.0.0.1", 0), handler) as server:
        server.daemon_threads = True
        server.response = response
        server.arrivals = 0
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


class UDPWitness(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.arrivals += 1
        self.request[1].sendto(b"direct UDP witness", self.client_address)


def udp_address(address, reply=False):
    host, port = address
    prefix = b"\x05\x00\x00\x01" if reply else b"\x00\x00\x00\x01"
    return prefix + socket.inet_aton(host) + struct.pack("!H", port)


def check_udp(port, target, expected, user=None, scan=None):
    with contextlib.ExitStack() as local:
        # Match the app's per-scan source port lifetime.
        udp = (scan or local).enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        bind_datagram(udp)
        udp.settimeout(2)
        with socket.create_connection(("127.0.0.1", port), timeout=2) as control:
            with control.makefile("rwb", buffering=0) as stream:
                if user:
                    from tor_upstream_loopback import authenticate
                    assert authenticate(stream, user["username"].encode(), user["password"].encode()) == b"\x01\x00"
                else:
                    control.sendall(b"\x05\x01\x00")
                    assert stream.read(2) == b"\x05\x00"
                control.sendall(b"\x05\x03" + udp_address(udp.getsockname())[2:])
                response = stream.read(10)
                assert response[:4] == b"\x05\x00\x00\x01", response
                relay_host = socket.inet_ntoa(response[4:8])
                relay_port = struct.unpack("!H", response[8:])[0]
                udp.connect((relay_host, relay_port))
                # Match the client retries on the same association at 0, 1 and 3 s.
                for timeout in (1, 2, 2):
                    udp.settimeout(timeout)
                    udp.send(udp_address(target) + b"preview")
                    try:
                        packet = udp.recv(1024)
                    except socket.timeout:
                        continue
                    assert packet == udp_address(target) + expected, packet
                    return
                raise TimeoutError("No UDP reply on listener %d" % port)


def wait_for_port(process, port):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline and process.poll() is None:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as control:
                # The port opens before the mixed listener can serve SOCKS.
                control.sendall(b"\x05\x01\x00")
                if control.recv(2) == b"\x05\x00":
                    return
        except OSError:
            pass
        time.sleep(0.05)
    raise RuntimeError("Mihomo did not open its local listener")


def check_scan(engine, config_file):
    config = json.loads(config_file.read_text())
    with contextlib.ExitStack() as stack:
        for proxy in config["proxies"]:
            relay = stack.enter_context(serve(Relay, proxy["name"].encode()))
            name = proxy["name"]
            proxy.clear()
            proxy.update(name=name, type="socks5", server="127.0.0.1", port=relay.server_address[1], udp=True)
        config_file.write_text(json.dumps(config))
        process = subprocess.Popen([engine, "-d", str(config_file.parent), "-f", str(config_file)])
        try:
            for listener, proxy in zip(config["listeners"], config["proxies"]):
                port = listener["port"]
                user = listener["users"][0]
                credentials = user["username"] + ":" + user["password"]
                command = ["/usr/bin/curl", "--silent", "--fail", "--max-time", "3", "--noproxy", "",
                           "--proxy", f"socks5h://127.0.0.1:{port}", "--proxy-user", credentials,
                           "http://127.0.0.1:1/"]
                deadline = time.monotonic() + 5
                while True:
                    result = subprocess.run(command, capture_output=True, timeout=4)
                    if result.returncode == 0:
                        break
                    assert time.monotonic() < deadline and process.poll() is None, result.returncode
                    time.sleep(0.05)
                assert result.stdout == proxy["name"].encode()
                check_udp(port, ("192.0.2.53", 53), proxy["name"].encode(), user, stack)
        finally:
            process.kill()
            process.wait()


def check(engine, config_file, application_rules=False):
    directory = config_file.parent
    config = json.loads(config_file.read_text())
    with serve(DirectWitness) as witness, contextlib.ExitStack() as relays:
        bodies = {}
        for relay in config["proxies"]:
            body = relay["name"].encode()
            server = relays.enter_context(serve(Relay, body))
            relay["port"] = server.server_address[1]
            bodies[relay["name"]] = body

        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        config.update({"mixed-port": port, "bind-address": "127.0.0.1", "allow-lan": False})
        config_file.write_text(json.dumps(config))
        with (directory / "engine.log").open("w+") as log:
            process = subprocess.Popen(
                [engine, "-d", str(directory), "-f", str(config_file)], stdout=log, stderr=log
            )
            try:
                wait_for_port(process, port)
                command = [
                    "/usr/bin/curl", "--silent", "--show-error", "--fail", "--max-time", "3",
                    "--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{port}",
                    f"http://127.0.0.1:{witness.server_address[1]}/",
                ]
                tunneled = subprocess.run(command, capture_output=True, timeout=5)
                if application_rules:
                    if tunneled.returncode == 0:
                        assert tunneled.stdout == bodies["Hide-Tor"], tunneled.stdout
                        print("Application routing: the local engine matched curl's executable path.")
                    else:
                        evidence = (directory / "engine.log").read_text()
                        assert "find process error for 127.0.0.1: process not found" in evidence, tunneled.stderr
                        assert "match Match using REJECT" in evidence, evidence
                        print("Application routing: process attribution unavailable. The engine blocked the connection.")
                    reject_count = (directory / "engine.log").read_text().count("match Match using REJECT")
                    blocked = subprocess.run([
                        "/usr/bin/nc", "-w", "2", "-X", "5", "-x", f"127.0.0.1:{port}",
                        "127.0.0.1", str(witness.server_address[1]),
                    ], input=b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                        capture_output=True, timeout=5)
                    assert b"200 OK" not in blocked.stdout, blocked.stdout
                    assert (directory / "engine.log").read_text().count("match Match using REJECT") > reject_count, blocked.stderr
                else:
                    assert tunneled.returncode == 0, tunneled.stderr
                    rule = next(rule for rule in config["rules"] if rule.startswith("NETWORK,tcp,"))
                    assert tunneled.stdout == bodies[rule.rsplit(",", 1)[1]], tunneled.stdout
                    with serve(UDPWitness, transport=socketserver.ThreadingUDPServer) as udp_witness:
                        rule = next(rule for rule in config["rules"] if rule.startswith("NETWORK,udp,"))
                        check_udp(port, udp_witness.server_address, bodies[rule.rsplit(",", 1)[1]])
                        assert udp_witness.arrivals == 0, "A datagram reached the direct witness"

                relays.close()
                disconnected = subprocess.run(command, capture_output=True, timeout=5)
                assert disconnected.returncode != 0, disconnected.stdout
                assert witness.arrivals == 0, "A request reached the direct witness"
            except Exception:
                log.seek(0)
                print(log.read(), file=sys.stderr)
                raise
            finally:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    if "--scan" in sys.argv[3:]:
        check_scan(sys.argv[1], pathlib.Path(sys.argv[2]))
    else:
        check(sys.argv[1], pathlib.Path(sys.argv[2]), "--process-rules" in sys.argv[3:])
