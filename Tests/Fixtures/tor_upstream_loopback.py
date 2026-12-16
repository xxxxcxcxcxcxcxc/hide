"""Verify the Tor entry SOCKS listener against a private local witness."""

import json
import socket
import socketserver
import struct
import sys

from mihomo_loopback import serve


class TCPWitness(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.arrivals += 1
        self.request.sendall(b"direct witness")


def authenticate(stream, username, password):
    stream.write(b"\x05\x01\x02")
    assert stream.read(2) == b"\x05\x02", "The listener did not require authentication"
    request = bytes([1, len(username)]) + username + bytes([len(password)]) + password
    stream.write(request)
    return stream.read(2)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "reserve":
        with socket.socket() as reservation, socket.socket() as dead:
            reservation.bind(("127.0.0.1", 0))
            dead.bind(("127.0.0.1", 0))
            print(reservation.getsockname()[1], dead.getsockname()[1])
        return

    config = json.load(sys.stdin)
    address = ("127.0.0.1", config["port"])
    username = config["username"].encode()
    password = config["password"].encode()
    with socket.create_connection(address, timeout=3) as client:
        client.sendall(b"\x05\x01\x00")
        assert client.recv(2) != b"\x05\x00", "The listener allowed an unauthenticated client"

    with socket.create_connection(address, timeout=3) as client, client.makefile("rwb", buffering=0) as stream:
        assert authenticate(stream, username, b"wrong-password") != b"\x01\x00", "Invalid credentials were accepted"

    with serve(TCPWitness) as witness:
        with socket.create_connection(address, timeout=3) as client, client.makefile("rwb", buffering=0) as stream:
            assert authenticate(stream, username, password) == b"\x01\x00", "Valid credentials were rejected"
            stream.write(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", witness.server_address[1]))
            response = stream.read(4)
            if response[:2] == b"\x05\x00":
                # The SOCKS listener can acknowledge before its outbound finishes dialing.
                length = {1: 4, 4: 16}.get(response[3])
                if response[3] == 3:
                    length = stream.read(1)[0]
                assert length is not None, "Invalid SOCKS address type"
                stream.read(length + 2)
                try:
                    stream.write(b"GET / HTTP/1.1\r\nHost: local.test\r\n\r\n")
                    assert b"direct witness" not in stream.read(128), "The listener dialed directly"
                except (socket.timeout, BrokenPipeError, ConnectionResetError):
                    pass
    assert witness.arrivals == 0, "A connection reached the direct witness"
    print("Tor upstream required authentication and blocked direct fallback after VPN loss.")


if __name__ == "__main__":
    main()
