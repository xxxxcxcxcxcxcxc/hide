"""Observe one managed transport connection to a synthetic bridge. Never relay it."""
import socket


def exact(stream, count):
    data = stream.read(count)
    assert len(data) == count
    return data


with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(15)
    print(listener.getsockname()[1], flush=True)
    client, _ = listener.accept()
    with client, client.makefile("rb") as stream:
        client.settimeout(5)
        version, count = exact(stream, 2)
        assert version == 5 and 2 in exact(stream, count)
        client.sendall(b"\x05\x02")
        version, count = exact(stream, 2)
        assert version == 1 and exact(stream, count) == b"fixture_user"
        assert exact(stream, exact(stream, 1)[0]) == b"fixture_password"
        client.sendall(b"\x01\x00")
        assert exact(stream, 4) == b"\x05\x01\x00\x01"
        assert exact(stream, 6) == socket.inet_aton("192.0.2.23") + b"\x01\xbb"
        client.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
        print("Verified managed transport SOCKS upstream", flush=True)
