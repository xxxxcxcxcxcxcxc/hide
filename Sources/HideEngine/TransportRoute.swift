import Darwin
import Foundation

/// A read-only RTM_GET lookup. No DNS, subprocess arguments or network probes.
package struct TransportRoute: Equatable, Sendable {
    package enum Failure: LocalizedError {
        case unavailable, changed, differentInterfaces

        package var errorDescription: String? {
            switch self {
            case .unavailable: "Cannot confirm a supported network interface for the VPN server."
            case .changed: "The route changed during validation. Check the profile again."
            case .differentInterfaces: "The VPN servers use different interfaces. Choose servers on the same network path."
            }
        }
    }
    package let interface: String
    package let index: UInt32
    package let gateway: Data?

    package struct Lookup: Sendable {
        package let route: TransportRoute
        package let flags: Int32

        package init(route: TransportRoute, flags: Int32) {
            self.route = route
            self.flags = flags
        }
    }

    package init(interface: String, index: UInt32, gateway: Data? = nil) {
        self.interface = interface
        self.index = index
        self.gateway = gateway
    }

    package static func isNumeric(_ address: String) -> Bool {
        destinationBytes(address) != nil
    }

    private static func destinationBytes(_ address: String, scope: UInt32? = nil) -> Data? {
        var v4 = sockaddr_in()
        var v6 = sockaddr_in6()
        guard !address.utf8.contains(0) else { return nil }
        if inet_pton(AF_INET, address, &v4.sin_addr) == 1 {
            v4.sin_family = sa_family_t(AF_INET)
            v4.sin_len = UInt8(MemoryLayout.size(ofValue: v4))
            return withUnsafeBytes(of: v4) { Data($0) }
        } else if inet_pton(AF_INET6, address, &v6.sin6_addr) == 1 {
            v6.sin6_family = sa_family_t(AF_INET6)
            v6.sin6_len = UInt8(MemoryLayout.size(ofValue: v6))
            if let scope, withUnsafeBytes(of: v6.sin6_addr, { $0[0] == 0xfe && $0[1] & 0xc0 == 0x80 }) {
                v6.sin6_scope_id = scope
            }
            return withUnsafeBytes(of: v6) { Data($0) }
        }
        return nil
    }

    /// Recheck both families against the descriptor owner, even during a single-family probe.
    package static func verifyTunnel(index: Int32, ipv4: String, ipv6: String,
                                     lookup: (String) async throws -> Self = Self.lookup) async throws {
        guard index > 0, !ipv4.contains(":"), ipv6.contains(":"),
              isNumeric(ipv4), isNumeric(ipv6) else { throw Failure.unavailable }
        let v4 = try await lookup(ipv4)
        let v6 = try await lookup(ipv6)
        guard v4.index == UInt32(index), v6.index == v4.index, v4.interface == v6.interface,
              v4.interface.hasPrefix("utun"), PacketFilterPolicy.supportsUplink(v4.interface) else {
            throw Failure.changed
        }
    }

    package static func lookup(_ address: String) async throws -> Self {
        try Task.checkCancellation()
        let result = try await Task.detached { try lookupNow(address).route }.value
        try Task.checkCancellation()
        return result
    }

    /// The macOS route socket also supports an interface-scoped lookup. This
    /// is shared by the app's preflight and the helper's physical path checks.
    package static func lookupNow(_ address: String, scope: UInt32? = nil) throws -> Lookup {
        if let scope, !(1...UInt32(UInt16.max)).contains(scope) { throw Failure.unavailable }
        guard let destination = destinationBytes(address, scope: scope) else { throw Failure.unavailable }
        let fd = socket(PF_ROUTE, SOCK_RAW, 0)
        guard fd >= 0 else { throw Failure.unavailable }
        defer { close(fd) }
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
            throw Failure.unavailable
        }
        let headerSize = MemoryLayout<rt_msghdr>.size
        var header = rt_msghdr()
        header.rtm_msglen = UInt16(headerSize + destination.count)
        header.rtm_version = UInt8(RTM_VERSION)
        header.rtm_type = UInt8(RTM_GET)
        header.rtm_addrs = RTA_DST
        header.rtm_seq = Int32.random(in: 1...Int32.max)
        if let scope {
            header.rtm_flags = RTF_IFSCOPE
            header.rtm_index = UInt16(scope)
        }
        let request = withUnsafeBytes(of: header) { Data($0) } + destination
        guard request.withUnsafeBytes({ write(fd, $0.baseAddress, $0.count) }) == request.count else {
            throw Failure.unavailable
        }
        var buffer = [UInt8](repeating: 0, count: 8192)
        let deadline = ContinuousClock.now.advanced(by: .seconds(1))
        while ContinuousClock.now < deadline {
            var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = poll(&event, 1, 25)
            if ready == 0 || (ready < 0 && errno == EINTR) { continue }
            guard ready > 0 else { throw Failure.unavailable }
            let count = read(fd, &buffer, buffer.count)
            if count < 0 && (errno == EAGAIN || errno == EINTR) {
                continue
            }
            guard count > 0 else { throw Failure.unavailable }
            guard count >= headerSize else { continue }
            let reply = buffer.withUnsafeBytes { $0.loadUnaligned(as: rt_msghdr.self) }
            guard reply.rtm_type == RTM_GET, reply.rtm_version == RTM_VERSION,
                  reply.rtm_pid == getpid(), reply.rtm_seq == header.rtm_seq else { continue }
            guard reply.rtm_errno == 0, reply.rtm_msglen == count,
                  reply.rtm_flags & (RTF_UP | RTF_REJECT | RTF_BLACKHOLE) == RTF_UP,
                  reply.rtm_addrs & RTA_DST != 0, reply.rtm_index != 0 else { throw Failure.unavailable }
            var name = [CChar](repeating: 0, count: Int(IFNAMSIZ))
            let index = UInt32(reply.rtm_index)
            guard if_indextoname(index, &name) != nil else { throw Failure.unavailable }
            var gateway: Data?
            if reply.rtm_addrs & RTA_GATEWAY != 0 {
                guard count > headerSize else { throw Failure.unavailable }
                // Darwin route sockaddrs are padded to four-byte boundaries.
                let offset = headerSize + ((Int(buffer[headerSize]) + 3) & ~3)
                guard offset > headerSize, offset < count else { throw Failure.unavailable }
                let end = offset + Int(buffer[offset])
                guard end > offset, end <= count else { throw Failure.unavailable }
                gateway = Data(buffer[offset..<end])
            }
            return Lookup(route: Self(interface: name.withUnsafeBufferPointer { String(cString: $0.baseAddress!) },
                                      index: index, gateway: gateway), flags: reply.rtm_flags)
        }
        throw Failure.unavailable
    }
}
