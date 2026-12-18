"""Echo one synthetic SOCKS datagram without forwarding it."""
import socket
import sys
import select


def exact(stream, count):
    data = stream.read(count)
    assert len(data) == count
    return data


with socket.socket() as listener, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    relay.bind(("127.0.0.1", 0))
    relay.settimeout(5)
    print(listener.getsockname()[1], flush=True)
    client, _ = listener.accept()
    with client, client.makefile("rb") as stream:
        client.settimeout(5)
        version, count = exact(stream, 2)
        assert version == 5 and 2 in exact(stream, count)
        client.sendall(b"\x05\x02")
        version, count = exact(stream, 2)
        assert version == 1 and exact(stream, count) == b"test"
        assert exact(stream, exact(stream, 1)[0]) == b"secret"
        client.sendall(b"\x01\x00")
        assert exact(stream, 4) == b"\x05\x03\x00\x01"
        exact(stream, 6)
        client.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + relay.getsockname()[1].to_bytes(2, "big"))
        packet, peer = relay.recvfrom(512)
        if "--ipv6" in sys.argv:
            expected = b"\x00\x00\x00\x04" + socket.inet_pton(socket.AF_INET6, "2001:db8::1") + b"\x30\x39"
            assert packet[:22] == expected
        else:
            assert packet[:10] == b"\x00\x00\x00\x01\xc0\x00\x02\x01\x30\x39"
        if "--drop-first" not in sys.argv:
            relay.sendto(packet, peer)
        for _ in range(2):
            readable, _, _ = select.select([client, relay], [], [], 5)
            if relay not in readable:
                break
            retry, sender = relay.recvfrom(512)
            assert retry == packet and sender == peer
            relay.sendto(retry, sender)
        else:
            stream.read(1)
