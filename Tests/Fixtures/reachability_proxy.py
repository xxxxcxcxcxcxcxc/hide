import http.server
import select
import socket
import socketserver
import ssl
import sys
import threading

class HTTPS(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        status = 204 if self.path == "/ok" else 200 if self.path in ("/subscription", "/large") else 302
        self.send_response(status)
        self.end_headers()
        if self.path == "/subscription":
            self.wfile.write(b"proxies:\n  - name: sample\n    type: hysteria2\n    server: example.test\n    port: 443\n    password: test\n")
        if self.path == "/large":
            self.wfile.write(b"x" * 140000)
    def log_message(self, *_):
        pass

class Proxy(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(4)
        def read(n):
            data = b""
            while len(data) < n:
                part = sock.recv(n - len(data))
                if not part:
                    raise EOFError
                data += part
            return data
        try:
            head = read(2)
            methods = read(head[1])
            if 2 not in methods:
                return
            sock.sendall(b"\x05\x02")
            auth = read(2)
            user = read(auth[1])
            password = read(read(1)[0])
            if user != b"test" or password != b"secret":
                sock.sendall(b"\x01\x01")
                return
            sock.sendall(b"\x01\x00")
            head = read(4)
            if head[3] == 3:
                host = read(read(1)[0]).decode()
            elif head[3] == 1:
                host = socket.inet_ntoa(read(4))
            else:
                return
            port = int.from_bytes(read(2), "big")
            if host not in ("localhost", "127.0.0.1") or port != self.server.target:
                return
            with socket.create_connection(("127.0.0.1", port), timeout=4) as upstream:
                sock.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                while True:
                    readable, _, _ = select.select([sock, upstream], [], [], 4)
                    if not readable:
                        break
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            return
                        (upstream if source is sock else sock).sendall(data)
        except (OSError, EOFError):
            return

with socketserver.ThreadingTCPServer(("127.0.0.1", 0), HTTPS) as server:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(sys.argv[1], sys.argv[2])
    server.socket = context.wrap_socket(server.socket, server_side=True)
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy) as proxy:
        proxy.target = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        print(proxy.server_address[1], server.server_address[1], flush=True)
        sys.stdin.read(1)
        proxy.shutdown()
        server.shutdown()
