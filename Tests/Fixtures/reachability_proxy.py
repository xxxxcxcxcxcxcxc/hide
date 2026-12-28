import base64
import gzip
import http.server
import json
import select
import socket
import socketserver
import ssl
import sys
import threading
import time

class HTTPS(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/dns-query?dns=") and self.headers.get("Accept") == "application/dns-message":
            question = base64.urlsafe_b64decode(self.path.split("=", 1)[1] + "===")[12:]
            v6_only = question.startswith(b"\x02v6\x04test\x00")
            if not v6_only and question not in (b"\x03vpn\x04test\x00\x00\x01\x00\x01", b"\x03vpn\x04test\x00\x00\x1c\x00\x01"):
                self.send_error(400)
                return
            address = socket.inet_pton(socket.AF_INET, "192.0.2.9") if question[-3] == 1 else socket.inet_pton(socket.AF_INET6, "2001:db8::9")
            self.send_response(200)
            self.send_header("Content-Type", "application/dns-message")
            self.end_headers()
            if v6_only and question[-3] == 1:
                self.wfile.write(bytes.fromhex("000081800001000000000000") + question)
                return
            self.wfile.write(bytes.fromhex("000081800001000100000000") + question +
                             b"\xc0\x0c" + question[-4:] + bytes.fromhex("0000003c00") + bytes([len(address)]) + address)
            return
        if self.path == "/bulk-subscription":
            body = (b"proxies:\n  - {name: sample, type: hysteria2, server: example.test, port: 443, password: test}\n"
                    + b"# provider metadata\n" * 170000)
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.end_headers()
            self.wfile.write(gzip.compress(body))
            return
        if self.path == "/device-bound":
            if self.headers.get("User-Agent") != "Happ/1.0 Hide/0.4" or self.headers.get("X-HWID") != "a" * 32:
                self.send_error(403)
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"hy2://sample@node.example:443?sni=node.example#Example")
            return
        if self.path == "/unavailable":
            self.send_error(502)
            return
        if self.path in ("/egress-a", "/egress-b", "/egress-malformed", "/egress-redirect"):
            self.send_response(302 if self.path == "/egress-redirect" else 200)
            if self.path == "/egress-redirect":
                self.send_header("Location", "/egress-a")
            self.end_headers()
            replies = {"/egress-a": b"8.8.8.8\n", "/egress-b": b"2001:4860:4860::8888\n",
                       "/egress-malformed": b"8.8.8.8, 1.1.1.1", "/egress-redirect": b"8.8.8.8\n"}
            self.wfile.write(replies[self.path])
            return
        if self.path == "/OpaqueAb12Cd34":
            if self.headers.get("User-Agent") != "mihomo/1.19.35":
                self.send_error(406)
                return
            self.send_response(302)
            self.send_header("Location", "/OpaqueSubscription")
            self.send_header("Subscription-Userinfo", "upload=0; download=0; total=1; expire=0")
            old_policy = base64.b64encode(json.dumps({"BlockSites": ["full:old.example"]}).encode()).decode()
            self.send_header("Routing", "happ://routing/add/" + old_policy)
            self.end_headers()
            return
        if self.path == "/OpaqueSubscription":
            self.send_response(200)
            self.send_header("sUbScRiPtIoN-uSeRiNfO", "upload=10; download=20; total=100; expire=2000000000")
            rule_policy = base64.b64encode(json.dumps({"Name": "Fixture", "GlobalProxy": "true", "BlockSites": ["full:blocked.example"], "ProxySites": ["domain:work.example"], "RouteOrder": "BLOCK_DIRECT_PROXY"}).encode()).decode()
            self.send_header("rOuTiNg", "happ://routing/onadd/" + rule_policy)
            self.end_headers()
            self.wfile.write(b"hy2://sample@node.example:443?sni=node.example#Example")
            return
        if self.path == "/RedirectLoop":
            self.send_response(302)
            self.send_header("Location", "/RedirectLoop")
            self.end_headers()
            return
        if self.path == "/speed-denied":
            self.send_error(403)
            return
        if self.path == "/speed":
            if self.headers.get("Range") != "bytes=0-9999999":
                self.send_error(400)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.end_headers()
            for _ in range(120):
                try:
                    self.wfile.write(b"x" * 4096)
                except OSError:
                    break
                time.sleep(0.1)
            return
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
            local_tor = self.server.address_family == socket.AF_UNIX
            if local_tor:
                if 0 not in methods:
                    return
                sock.sendall(b"\x05\x00")
            else:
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
            elif head[3] == 4:
                host = socket.inet_ntop(socket.AF_INET6, read(16))
            else:
                return
            port = int.from_bytes(read(2), "big")
            allowed = ("vpn.test",) if local_tor else ("localhost", "127.0.0.1", "192.0.2.9", "2001:db8::9")
            if host not in allowed or port != self.server.target:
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
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy) as proxy, \
            socketserver.ThreadingUnixStreamServer(sys.argv[3], Proxy) as tor:
        tor.target = server.server_address[1]
        threading.Thread(target=tor.serve_forever, daemon=True).start()
        proxy.target = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        print(proxy.server_address[1], server.server_address[1], flush=True)
        sys.stdin.read(1)
        tor.shutdown()
        proxy.shutdown()
        server.shutdown()
