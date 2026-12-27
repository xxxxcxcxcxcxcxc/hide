import Darwin
import Foundation

enum LocalListenerPort {
    static func reserve() throws -> UInt16 {
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw VPNReachabilityError.upstreamStopped }
        defer { close(descriptor) }
        return try bindLoopback(descriptor)
    }

    // Keep Mihomo's inbound listeners outside the default macOS ephemeral
    // range. Its wildcard UDP outbounds can otherwise share a listener port
    // and feed loopback replies back into that listener.
    // Keep UDP clients out of both the listener and ephemeral port pools.
    // Retry bind collisions on this socket so its reservation stays live.
    static func bindScanClient(_ fd: Int32) throws {
        for _ in 0..<64 {
            let port = UInt16.random(in: 10240..<20000)
            if (try? bindLoopback(fd, port: port)) == port { return }
        }
        throw UDPProbeError.failed
    }

    static func scanPort(used: inout Set<UInt16>) throws -> UInt16 {
        for _ in 0..<64 {
            let port = UInt16.random(in: 20000..<49152)
            guard !used.contains(port) else { continue }
            let tcp = socket(AF_INET, SOCK_STREAM, 0)
            guard tcp >= 0 else { throw VPNReachabilityError.upstreamStopped }
            defer { close(tcp) }
            let udp = socket(AF_INET, SOCK_DGRAM, 0)
            guard udp >= 0 else { throw VPNReachabilityError.upstreamStopped }
            defer { close(udp) }
            guard (try? bindLoopback(tcp, port: port)) == port,
                  (try? bindLoopback(udp, port: port)) == port else { continue }
            used.insert(port)
            return port
        }
        throw VPNReachabilityError.upstreamStopped
    }

    static func bindLoopback(_ descriptor: Int32, port: UInt16 = 0) throws -> UInt16 {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr = in_addr(s_addr: in_addr_t(INADDR_LOOPBACK).bigEndian)
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard result == 0 else { throw VPNReachabilityError.upstreamStopped }
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let found = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(descriptor, $0, &length) }
        }
        let port = UInt16(bigEndian: address.sin_port)
        guard found == 0, port >= 1024 else { throw VPNReachabilityError.upstreamStopped }
        return port
    }
}
