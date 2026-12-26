"""Exercise Mihomo DNS through a synthetic SOCKS5 relay; never leave loopback."""
import base64
import ssl
import urllib.parse
import json
import os
import socket
import struct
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


def dns_frame(name):
    payload = query(name)
    source, destination = system_addresses()
    src, dst = socket.inet_aton(source), socket.inet_aton(destination)
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 28 + len(payload), 0, 0, 64, 17, 0, src, dst)
    total = sum(struct.unpack('!10H', header))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    header = header[:10] + struct.pack('!H', 65535 - total) + header[12:]
    udp = struct.pack('!HHHH', 51808, 53, 8 + len(payload), 0)
    return struct.pack('!I', socket.AF_INET) + header + udp + payload


def system_addresses():
    if '--system-addresses' in sys.argv:
        return '198.18.25.1', '198.18.25.2'
    return '198.18.25.2', '192.0.2.53'


def main(binary):
    certificates = tempfile.TemporaryDirectory()
    cert = os.path.join(certificates.name, "cert.pem")
    key = os.path.join(certificates.name, "key.pem")
    subprocess.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", key, "-out", cert], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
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
            tls = context.wrap_socket(conn, server_side=True)
            headers = b''
            while b'\r\n\r\n' not in headers:
                headers += tls.recv(4096)
            path = headers.split(b' ')[1].decode()
            encoded = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)['dns'][0]
            request = base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4))
            response = (request[:2] + b'\x81\x80' + request[4:6] +
                        b'\x00\x01\x00\x00\x00\x00' + request[12:] +
                        b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01')
            tls.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: ' + str(len(response)).encode() + b'\r\nConnection: close\r\n\r\n' + response)
            tls.close()

    thread = threading.Thread(target=serve_proxy, daemon=True)
    thread.start()
    with tempfile.TemporaryDirectory() as directory:
        config = {'mode': 'rule', 'log-level': 'silent', 'dns': {
            'enable': True, 'listen': f'127.0.0.1:{dns_port}', 'ipv6': True,
            'enhanced-mode': 'redir-host', 'use-hosts': False, 'use-system-hosts': False,
            'nameserver': [f'https://127.0.0.1:{witness_port}/dns-query#fixture&skip-cert-verify=true']},
            'proxies': [{'name': 'fixture', 'type': 'socks5', 'server': '127.0.0.1', 'port': proxy_port}],
            'rules': ['MATCH,REJECT']}
        packet = '--packet' in sys.argv
        local_listener = '--local-listener' in sys.argv
        inherited = ()
        if packet:
            if local_listener:
                packet_peer, reader = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            else:
                probe.close()
                probe, reader = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                packet_peer = probe
                probe.settimeout(.3)
            inherited = (reader.fileno(),)
            config['tun'] = json.load(sys.stdin)
            config['tun']['file-descriptor'] = reader.fileno()
            if not local_listener:
                del config['dns']['listen']
            config['dns']['fake-ip-range'] = '198.18.25.1/16'

        def send_query(name):
            if packet and not local_listener:
                probe.send(dns_frame(name))
            else:
                probe.sendto(query(name), ('127.0.0.1', dns_port))

        path = os.path.join(directory, 'config.json')
        with open(path, 'w', encoding='utf8') as file:
            json.dump(config, file)
        process = subprocess.Popen([binary, '-d', directory, '-f', path],
                                   pass_fds=inherited, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            response = None
            # A queued packet survives core startup. Avoid racing duplicate
            # requests against the one-shot SOCKS witness under parallel load.
            if packet and not local_listener:
                probe.settimeout(8)
                send_query(b'first.example')
                response = probe.recv(512)
            for _ in range(20 if response is None else 0):
                assert process.poll() is None
                send_query(b'first.example')
                try:
                    response = probe.recv(512)
                    break
                except socket.timeout:
                    time.sleep(.1)
            assert response is not None and response.endswith(b'\xc0\x00\x02\x01')
            if packet and not local_listener:
                source, destination = system_addresses()
                assert response[16:24] == socket.inet_aton(destination) + socket.inet_aton(source)
                assert response[24:28] == struct.pack('!HH', 53, 51808)
                assert response[32:34] == b'\x13\x37'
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
            send_query(b'second.example')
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
            if packet:
                reader.close()
                if local_listener:
                    packet_peer.close()
            proxy.close()
            witness.close()
            probe.close()


if __name__ == '__main__':
    main(sys.argv[1])
