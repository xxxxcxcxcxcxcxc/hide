import CryptoKit
import Darwin
import Foundation
import HideEngine

/// Only fixed Tor control commands are exposed. No destinations, credentials,
/// circuit fingerprints or control replies are written to logs.
struct TorControl: Sendable {
    enum Failure: Error { case unavailable, invalidReply, authentication }
    let socket: URL
    let cookie: URL

    struct Circuit: Equatable, Sendable {
        let id: String
        let relays: [String]
    }

    func circuits() throws -> [Circuit] {
        let channel = try Channel(socket: socket, cookie: cookie)
        return Self.parseCircuits(try channel.command("GETINFO circuit-status"))
    }

    struct Observation: Sendable {
        let builtCount: Int
        let activeCount: Int
        let addresses: [String?]
    }

    static func displayedCircuit(_ built: [Circuit], activeIDs: Set<String>) -> Circuit? {
        built.first { activeIDs.contains($0.id) } ?? built.first
    }

    func observe(hideEntry: Bool = false) throws -> Observation {
        let channel = try Channel(socket: socket, cookie: cookie)
        let built = Self.parseCircuits(try channel.command("GETINFO circuit-status"))
        let activeIDs = Self.activeCircuitIDs(try channel.command("GETINFO stream-status"))
        let active = built.filter { activeIDs.contains($0.id) }
        let circuit = Self.displayedCircuit(built, activeIDs: activeIDs)
        let addresses = circuit?.relays.enumerated().map { index, fingerprint -> String? in
            if hideEntry && index == 0 { return nil }
            guard let reply = try? channel.command("GETINFO ns/id/" + fingerprint) else { return nil }
            return Self.parseEndpoints(reply).sorted {
                if $0.address.contains(":") != $1.address.contains(":") { return !$0.address.contains(":") }
                return $0.address < $1.address
            }.first?.address
        } ?? []
        return .init(builtCount: built.count, activeCount: active.count, addresses: addresses)
    }

    static func activeCircuitIDs(_ lines: [String]) -> Set<String> {
        Set(lines.compactMap { line -> String? in
            let fields = line.split(separator: " ")
            guard fields.count >= 4, fields[1] == "SUCCEEDED", fields[2] != "0",
                  fields[2].allSatisfy(\.isNumber) else { return nil }
            return String(fields[2])
        })
    }

    func newCircuit() throws {
        let channel = try Channel(socket: socket, cookie: cookie)
        _ = try channel.command("SIGNAL NEWNYM")
    }

    static func parseCircuits(_ response: [String]) -> [Circuit] {
        response.compactMap { line in
            let fields = line.split(separator: " ")
            guard fields.count >= 4, fields[1] == "BUILT",
                  fields.contains("PURPOSE=GENERAL"), fields[0].allSatisfy(\.isNumber) else { return nil }
            let relays = fields[2].split(separator: ",").compactMap { relay -> String? in
                guard relay.first == "$", relay.count >= 41 else { return nil }
                let fingerprint = String(relay.dropFirst().prefix(40))
                return fingerprint.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) ||
                    (97...102).contains($0) }) ? fingerprint.uppercased() : nil
            }
            guard relays.count == fields[2].split(separator: ",").count, relays.count >= 3 else { return nil }
            return Circuit(id: String(fields[0]), relays: relays)
        }
    }

    /// The network status identifies advertised relay OR endpoints. The caller
    /// still has to intersect them with the upstream's actual connections.
    func relayEndpoints(_ fingerprint: String) throws -> Set<PacketFilterPolicy.Endpoint> {
        guard fingerprint.utf8.count == 40,
              fingerprint.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) }) else {
            throw Failure.invalidReply
        }
        let channel = try Channel(socket: socket, cookie: cookie)
        return Self.parseEndpoints(try channel.command("GETINFO ns/id/" + fingerprint))
    }

    static func parseEndpoints(_ lines: [String]) -> Set<PacketFilterPolicy.Endpoint> {
        var result = Set<PacketFilterPolicy.Endpoint>()
        for line in lines {
            let fields = line.split(separator: " ")
            if fields.first == "r", fields.count >= 8, let port = Int(fields[fields.count - 2]),
               let endpoint = try? PacketFilterPolicy.Endpoint(address: String(fields[fields.count - 3]), port: port, carrier: .tcp) {
                result.insert(endpoint)
            } else if fields.first == "a", fields.count == 2,
                      let split = fields[1].lastIndex(of: ":"), let port = Int(fields[1][fields[1].index(after: split)...]),
                      let endpoint = try? PacketFilterPolicy.Endpoint(address: String(fields[1][..<split])
                        .trimmingCharacters(in: CharacterSet(charactersIn: "[]")), port: port, carrier: .tcp) {
                result.insert(endpoint)
            }
        }
        return result
    }

    private final class Channel {
        private var fd: Int32 = -1
        private var buffer = Data()
        private var consumed = 0

        init(socket: URL, cookie: URL) throws {
            var info = stat()
            guard socket.isFileURL, cookie.isFileURL, socket.deletingLastPathComponent() == cookie.deletingLastPathComponent(),
                  lstat(socket.path, &info) == 0, info.st_mode & S_IFMT == S_IFSOCK, info.st_uid == geteuid(),
                  lstat(cookie.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(),
                  info.st_mode & 0o077 == 0, info.st_size == 32 else { throw Failure.unavailable }
            let bytes = try Data(contentsOf: cookie)
            guard bytes.count == 32 else { throw Failure.authentication }
            fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else { throw Failure.unavailable }
            do {
                var timeout = timeval(tv_sec: 2, tv_usec: 0)
                var enabled: Int32 = 1
                guard setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0,
                      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0,
                      setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, 4) == 0 else { throw Failure.unavailable }
                var address = sockaddr_un()
                address.sun_family = sa_family_t(AF_UNIX)
                address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
                let path = Array(socket.path.utf8) + [0]
                guard path.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw Failure.unavailable }
                withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path) }
                guard withUnsafePointer(to: &address, { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                    }
                }) == 0 else { throw Failure.unavailable }
                try authenticate(cookie: bytes)
            } catch {
                close(fd)
                fd = -1
                throw error
            }
        }

        deinit { if fd >= 0 { close(fd) } }

        private func authenticate(cookie: Data) throws {
            let nonce = withUnsafeBytes(of: UUID().uuid) { Data($0) } + withUnsafeBytes(of: UUID().uuid) { Data($0) }
            let reply = try command("AUTHCHALLENGE SAFECOOKIE " + Self.hex(nonce))
            guard let line = reply.first, line.hasPrefix("AUTHCHALLENGE "),
                  let hash = line.split(separator: " ").first(where: { $0.hasPrefix("SERVERHASH=") }),
                  let serverNonce = line.split(separator: " ").first(where: { $0.hasPrefix("SERVERNONCE=") }),
                  let expected = Self.unhex(String(hash.dropFirst(11))),
                  let server = Self.unhex(String(serverNonce.dropFirst(12))), server.count == 32, expected.count == 32 else {
                throw Failure.authentication
            }
            let message = cookie + nonce + server
            let serverKey = SymmetricKey(data: Data("Tor safe cookie authentication server-to-controller hash".utf8))
            guard HMAC<SHA256>.isValidAuthenticationCode(expected, authenticating: message, using: serverKey) else {
                throw Failure.authentication
            }
            let clientKey = SymmetricKey(data: Data("Tor safe cookie authentication controller-to-server hash".utf8))
            let proof = Data(HMAC<SHA256>.authenticationCode(for: message, using: clientKey))
            _ = try command("AUTHENTICATE " + Self.hex(proof))
        }

        private static func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }
        private static func unhex(_ value: String) -> Data? {
            guard value.utf8.count == 64, value.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }) else { return nil }
            var result = Data()
            var index = value.startIndex
            while index < value.endIndex {
                let end = value.index(index, offsetBy: 2)
                guard let byte = UInt8(value[index..<end], radix: 16) else { return nil }
                result.append(byte)
                index = end
            }
            return result
        }

        func command(_ command: String) throws -> [String] {
            consumed = 0
            let bytes = Data((command + "\r\n").utf8)
            var offset = 0
            while offset < bytes.count {
                let count = bytes.withUnsafeBytes { Darwin.send(fd, $0.baseAddress!.advanced(by: offset), bytes.count - offset, 0) }
                guard count > 0 else { throw Failure.unavailable }
                offset += count
            }
            var result = [String]()
            while true {
                let line = try readLine()
                guard line.hasPrefix("250"), line.count >= 4 else { throw Failure.invalidReply }
                let prefix = line.dropFirst(3).first
                let content = String(line.dropFirst(4))
                if prefix == "+" {
                    while true {
                        let data = try readLine()
                        if data == "." { break }
                        result.append(data.hasPrefix("..") ? String(data.dropFirst()) : data)
                    }
                } else if prefix == "-" {
                    if let index = content.firstIndex(of: "=") {
                        result.append(String(content[content.index(after: index)...]))
                    } else {
                        result.append(content)
                    }
                } else if prefix == " " {
                    if content != "OK" { result.append(content) }
                    return result
                } else { throw Failure.invalidReply }
            }
        }

        private func readLine() throws -> String {
            while buffer.firstIndex(of: 10) == nil {
                var bytes = [UInt8](repeating: 0, count: 4096)
                let count = recv(fd, &bytes, bytes.count, 0)
                guard count > 0, consumed + buffer.count + count <= 262_144 else { throw Failure.invalidReply }
                buffer.append(contentsOf: bytes.prefix(count))
            }
            guard let newline = buffer.firstIndex(of: 10) else { throw Failure.invalidReply }
            let line = buffer[..<newline]
            guard line.last == 13, let value = String(data: Data(line.dropLast()), encoding: .utf8) else {
                throw Failure.invalidReply
            }
            consumed += line.count + 1
            buffer.removeSubrange(...newline)
            return value
        }
    }
}
