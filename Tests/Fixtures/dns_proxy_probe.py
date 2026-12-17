"""Exercise Mihomo DNS through a synthetic SOCKS5 relay; never leave loopback."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time


def listener(kind=socket.SOCK_STREAM):
    sock = socket.socket(socket.AF_INET, kind)
    sock.bind(('127.0.0.1', 0))
    if kind == socket.SOCK_STREAM:
        sock.listen()
    return sock


def read_exact(sock, count):
    data = b''
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError()
        data += chunk
    return data


def query(name):
    return (b'\x13\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' +
            b''.join(bytes([len(part)]) + part for part in name.split(b'.')) +
            b'\x00\x00\x01\x00\x01')


def main(binary):
    proxy, witness = listener(), listener()
    proxy_port, witness_port = proxy.getsockname()[1], witness.getsockname()[1]
    probe = listener(socket.SOCK_DGRAM)
    dns_port = probe.getsockname()[1]
    probe.close()
    probe = listener(socket.SOCK_DGRAM)
    probe.settimeout(.3)
    witness.settimeout(.3)
    observations = []
    failure_attempt = threading.Event()

    def serve_proxy():
        conn, _ = proxy.accept()
        with conn:
            conn.settimeout(3)
            header = read_exact(conn, 2)
            read_exact(conn, header[1])
            conn.sendall(b'\x05\x00')
            header = read_exact(conn, 4)
            assert header[3] == 1
            address = socket.inet_ntoa(read_exact(conn, 4))
            port = int.from_bytes(read_exact(conn, 2), 'big')
            observations.append((address, port))
            conn.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00')
            length = int.from_bytes(read_exact(conn, 2), 'big')
            request = read_exact(conn, length)
            response = (request[:2] + b'\x81\x80' + request[4:6] +
                        b'\x00\x01\x00\x00\x00\x00' + request[12:] +
                        b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01')
            conn.sendall(len(response).to_bytes(2, 'big') + response)

    thread = threading.Thread(target=serve_proxy, daemon=True)
    thread.start()
    with tempfile.TemporaryDirectory() as directory:
        config = {'mode': 'rule', 'log-level': 'silent', 'dns': {
            'enable': True, 'listen': f'127.0.0.1:{dns_port}', 'ipv6': True,
            'enhanced-mode': 'redir-host', 'use-hosts': False, 'use-system-hosts': False,
            'nameserver': [f'tcp://127.0.0.1:{witness_port}#fixture']},
            'proxies': [{'name': 'fixture', 'type': 'socks5', 'server': '127.0.0.1', 'port': proxy_port}],
            'rules': ['MATCH,REJECT']}
        path = os.path.join(directory, 'config.json')
        with open(path, 'w', encoding='utf8') as file:
            json.dump(config, file)
        process = subprocess.Popen([binary, '-d', directory, '-f', path],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            response = None
            for _ in range(20):
                assert process.poll() is None
                probe.sendto(query(b'first.example'), ('127.0.0.1', dns_port))
                try:
                    response = probe.recv(512)
                    break
                except socket.timeout:
                    time.sleep(.1)
            assert response is not None and response.endswith(b'\xc0\x00\x02\x01')
            thread.join(timeout=3)
            assert not thread.is_alive() and observations == [('127.0.0.1', witness_port)]
            # Keep the listener alive long enough to prove the second query attempted
            # the proxy, then close that connection without a SOCKS handshake.
            def refuse_proxy():
                conn, _ = proxy.accept()
                failure_attempt.set()
                conn.close()
            failure_thread = threading.Thread(target=refuse_proxy, daemon=True)
            failure_thread.start()
            # A distinct uncached query must not reach the DNS server directly when SOCKS fails.
            probe.sendto(query(b'second.example'), ('127.0.0.1', dns_port))
            assert failure_attempt.wait(3), 'Second DNS request did not reach SOCKS'
            witness.settimeout(3)
            try:
                conn, _ = witness.accept()
                conn.close()
                raise AssertionError('DNS server was contacted directly')
            except socket.timeout:
                pass
        finally:
            process.terminate()
            process.wait(timeout=5)
            proxy.close()
            witness.close()
            probe.close()


if __name__ == '__main__':
    main(sys.argv[1])
