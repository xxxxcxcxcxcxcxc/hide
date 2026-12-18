import HideEngine
import Darwin
import Foundation

struct UDPEchoTarget {
    let host: String
    let address: in_addr_t
    let port: UInt16

    init(host: String, port: UInt16) throws {
        var ip = in_addr()
        guard port > 0, !host.utf8.contains(0),
            host.withCString({ inet_pton(AF_INET, $0, &ip) }) == 1,
            (1...223).contains(UInt8(truncatingIfNeeded: UInt32(bigEndian: ip.s_addr) >> 24))
        else {
            throw UDPProbeError.invalidAddress
        }
        self.host = host
        self.address = ip.s_addr
        self.port = port
    }
}

enum UDPReachability {
    static func verify(node: ImportedNode, engine: URL, target: UDPEchoTarget, route: TransportRoute? = nil) async throws -> Bool
    {
        let localPort = try LocalListenerPort.reserve()
        let runtime = try MihomoTorUpstreamRuntime(
            probeNode: node, port: localPort, udpProbe: target, route: route)
        try await runtime.launch(binary: engine)
        do {
            let result = try await probe(
                proxy: localPort, username: runtime.username, password: runtime.password,
                address: target.address, port: target.port)
            try Task.checkCancellation()
            guard await runtime.isRunning else { throw UDPProbeError.failed }
            try await runtime.stop()
            return result
        } catch {
            try await runtime.stop()
            throw error
        }
    }

    static func probe(
        proxy: UInt16, username: String, password: String, address: in_addr_t, port: UInt16
    ) async throws -> Bool {
        let tcp = socket(AF_INET, SOCK_STREAM, 0)
        let udp = socket(AF_INET, SOCK_DGRAM, 0)
        guard tcp >= 0, udp >= 0 else {
            if tcp >= 0 { close(tcp) }
            if udp >= 0 { close(udp) }
            throw UDPProbeError.failed
        }
        defer {
            close(tcp)
            close(udp)
        }
        var enabled: Int32 = 1
        guard
            setsockopt(tcp, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
                == 0,
            fcntl(tcp, F_SETFL, O_NONBLOCK) == 0, fcntl(udp, F_SETFL, O_NONBLOCK) == 0
        else {
            throw UDPProbeError.failed
        }
        let deadline = ContinuousClock.now.advanced(by: .seconds(4))
        func ready(_ fd: Int32, _ events: Int32) async throws {
            var item = pollfd(fd: fd, events: Int16(events), revents: 0)
            while ContinuousClock.now < deadline {
                try Task.checkCancellation()
                let result = poll(&item, 1, 0)
                if result > 0 { return }
                if result < 0 && errno != EINTR { throw UDPProbeError.failed }
                try await Task.sleep(for: .milliseconds(20))
            }
            throw UDPProbeError.failed
        }
        func connectTo(_ fd: Int32, _ ip: in_addr_t, _ port: UInt16) async throws {
            var a = sockaddr_in()
            a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            a.sin_family = sa_family_t(AF_INET)
            a.sin_addr = in_addr(s_addr: ip)
            a.sin_port = port.bigEndian
            let result = withUnsafePointer(
                to: &a,
                {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                })
            if result != 0 {
                guard errno == EINPROGRESS else { throw UDPProbeError.failed }
                try await ready(fd, Int32(POLLOUT))
                var error: Int32 = 0
                var size = socklen_t(MemoryLayout<Int32>.size)
                guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0, error == 0 else {
                    throw UDPProbeError.failed
                }
            }
        }
        func sendAll(_ bytes: [UInt8]) async throws {
            var sent = 0
            while sent < bytes.count {
                try await ready(tcp, Int32(POLLOUT))
                let n = bytes.withUnsafeBytes {
                    Darwin.send(tcp, $0.baseAddress!.advanced(by: sent), bytes.count - sent, 0)
                }
                guard n > 0 else { throw UDPProbeError.failed }
                sent += n
            }
        }
        func readExact(_ count: Int) async throws -> [UInt8] {
            var data = [UInt8](repeating: 0, count: count)
            var offset = 0
            while offset < count {
                try await ready(tcp, Int32(POLLIN))
                let n = data.withUnsafeMutableBytes {
                    Darwin.recv(tcp, $0.baseAddress!.advanced(by: offset), count - offset, 0)
                }
                guard n > 0 else { throw UDPProbeError.failed }
                offset += n
            }
            return data
        }
        try await connectTo(tcp, in_addr_t(INADDR_LOOPBACK).bigEndian, proxy)
        try await sendAll([5, 1, 2])
        guard try await readExact(2) == [5, 2] else { throw UDPProbeError.failed }
        let user = Array(username.utf8)
        let pass = Array(password.utf8)
        guard (1...255).contains(user.count), (1...255).contains(pass.count) else {
            throw UDPProbeError.failed
        }
        try await sendAll([1, UInt8(user.count)] + user + [UInt8(pass.count)] + pass)
        guard try await readExact(2) == [1, 0] else { throw UDPProbeError.failed }
        try await sendAll([5, 3, 0, 1, 127, 0, 0, 1, 0, 0])
        let reply = try await readExact(10)
        guard reply[0] == 5, reply[1] == 0, reply[2] == 0, reply[3] == 1,
            Array(reply[4...7]) == [127, 0, 0, 1] || Array(reply[4...7]) == [0, 0, 0, 0]
        else { throw UDPProbeError.failed }
        let relayPort = UInt16(reply[8]) << 8 | UInt16(reply[9])
        guard relayPort != 0 else { throw UDPProbeError.failed }
        try await connectTo(udp, in_addr_t(INADDR_LOOPBACK).bigEndian, relayPort)
        let nonce = Array(UUID().uuidString.utf8)
        var ip = address
        let ipBytes = withUnsafeBytes(of: &ip) { Array($0) }
        let packet = [UInt8](
            [0, 0, 0, 1] + ipBytes + [UInt8(port >> 8), UInt8(port & 255)] + nonce)
        // Keep the association and nonce across retries. A second handshake
        // would test a different relay and discard late replies.
        let start = ContinuousClock.now
        var sends = [start, start.advanced(by: .seconds(1)), start.advanced(by: .seconds(3))][...]
        var received = [UInt8](repeating: 0, count: 512)
        while ContinuousClock.now < deadline {
            try Task.checkCancellation()
            if let next = sends.first, ContinuousClock.now >= next {
                try await ready(udp, Int32(POLLOUT))
                guard packet.withUnsafeBytes({ Darwin.send(udp, $0.baseAddress, $0.count, 0) }) == packet.count
                else { throw UDPProbeError.failed }
                sends = sends.dropFirst()
            }
            let count = Darwin.recv(udp, &received, received.count, 0)
            if count >= 0 { return count == packet.count && received.prefix(count).elementsEqual(packet) }
            guard errno == EAGAIN || errno == EINTR else { throw UDPProbeError.failed }
            try await Task.sleep(for: .milliseconds(20))
        }
        throw UDPProbeError.failed
    }
}

enum UDPProbeError: Error { case invalidAddress, failed }

extension UDPReachability {
    /// Exercise the native Darwin packet path with a private datagram pair.
    /// No system interface, listener or route is installed for this check.
    static func verifyPacket(node: ImportedNode, engine: URL, target: UDPEchoTarget,
                             route: TransportRoute?, tunnel: TunnelSettings) async throws -> Bool {
        guard node.supportsUDP else { throw UDPProbeError.failed }
        let vpn = MihomoVPNConfiguration(policy: Preset.vpn.policy, candidates: .init(nodes: [node]),
            verified: .init(udp: [node.id]), transportInterface: route?.interface)
        // System and Mixed require an assigned interface address. The local
        // datagram pair uses gVisor regardless of the live profile stack.
        let profile = try MihomoNativeTUNPreflight.configuration(
            vpn: vpn, tunnel: .init(stack: .gvisor, mtu: tunnel.mtu))
        return try await packetExchange(engine: engine, profile: profile, target: target)
    }

    static func packetExchange(engine: URL, profile: Data, target: UDPEchoTarget) async throws -> Bool {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &pair) == 0 else { throw UDPProbeError.failed }
        defer { close(pair[0]); close(pair[1]) }
        guard fcntl(pair[0], F_SETFL, O_NONBLOCK) == 0 else { throw UDPProbeError.failed }
        // A family prefix without an IP header cannot become network traffic.
        // Queue it before launch so only the engine can drain it.
        var marker = UInt32(AF_INET).bigEndian
        guard send(pair[0], &marker, 4, 0) == 4 else { throw UDPProbeError.failed }
        let worker = try NativePacketEngine(binary: engine, profile: profile, packetSocket: pair[1])
        let passed: Bool
        do {
            try Task.checkCancellation()
            // O_NONBLOCK alone precedes the packet reader. Wait for the
            // marker to disappear without consuming it from this process.
            let startup = ContinuousClock.now.advanced(by: .seconds(5))
            while true {
                let flags = fcntl(pair[1], F_GETFL)
                guard flags >= 0, worker.running, ContinuousClock.now < startup else {
                    throw UDPProbeError.failed
                }
                if flags & O_NONBLOCK != 0 {
                    let pending = recv(pair[1], &marker, 4, MSG_PEEK | MSG_DONTWAIT)
                    if pending < 0 && errno == EAGAIN { break }
                    guard pending == 4 || (pending < 0 && errno == EINTR) else { throw UDPProbeError.failed }
                }
                try await Task.sleep(for: .milliseconds(20))
            }
            let packet = EchoPacket(target: target)
            try packet.send(to: pair[0])
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            let start = ContinuousClock.now
            var retries = [start.advanced(by: .seconds(1)), start.advanced(by: .seconds(3))][...]
            var received = false
            while worker.running && ContinuousClock.now < deadline {
                var response = [UInt8](repeating: 0, count: 2048)
                let count = recv(pair[0], &response, response.count, 0)
                if count > 0 {
                    received = packet.matches(Array(response.prefix(count)))
                    break
                }
                guard count == -1, errno == EAGAIN || errno == EINTR else { throw UDPProbeError.failed }
                if let retry = retries.first, ContinuousClock.now >= retry {
                    try Task.checkCancellation()
                    try packet.send(to: pair[0])
                    retries = retries.dropFirst()
                }
                try await Task.sleep(for: .milliseconds(25))
            }
            passed = received && worker.running
        } catch {
            try await worker.stop()
            throw error
        }
        try await worker.stop()
        try Task.checkCancellation()
        return passed
    }
}

private struct EchoPacket {
    let frame: [UInt8]

    init(target: UDPEchoTarget) {
        let payload = withUnsafeBytes(of: UUID().uuid) { Array($0) }
        let source = UInt16.random(in: 49152...65535)
        let port = target.port
        let ip = withUnsafeBytes(of: target.address) { Array($0) }
        // utun prefix, IPv4 with no options, UDP with optional checksum omitted.
        var bytes: [UInt8] = [0,0,0,UInt8(AF_INET), 0x45,0,0,44, 0,0,0,0, 64,17,0,0, 198,18,0,2]
        bytes += ip
        var sum = 0
        for i in stride(from: 4, to: 24, by: 2) { sum += Int(bytes[i]) * 256 + Int(bytes[i+1]) }
        while sum > 65535 { sum = (sum & 65535) + (sum >> 16) }
        bytes[14] = UInt8(truncatingIfNeeded: ~sum >> 8)
        bytes[15] = UInt8(truncatingIfNeeded: ~sum)
        bytes += [UInt8(source >> 8), UInt8(truncatingIfNeeded: source),
                  UInt8(port >> 8), UInt8(truncatingIfNeeded: port), 0,24,0,0]
        frame = bytes + payload
    }

    func send(to fd: Int32) throws {
        guard frame.withUnsafeBytes({ Darwin.send(fd, $0.baseAddress, $0.count, 0) }) == frame.count else {
            throw UDPProbeError.failed
        }
    }

    func matches(_ response: [UInt8]) -> Bool {
        response.count == frame.count && response[..<5] == frame[..<5] &&
        response[6...7] == frame[6...7] && response[13] == 17 &&
        response[16..<20] == frame[20..<24] && response[20..<24] == frame[16..<20] &&
        response[24..<26] == frame[26..<28] && response[26..<28] == frame[24..<26] &&
        response[28..<30] == frame[28..<30] && response[32...] == frame[32...]
    }
}
