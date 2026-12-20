import Darwin
import Foundation

/// The helper owns the interface. Closing its last descriptor removes attached
/// routes, including a partial installation. Never delete a route by prefix.
package struct SystemRoutes: Equatable, Sendable {
    package static let prefixes = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]
    package private(set) var tunnelDefaults = Set<UInt32>()
    private var owners = [String: Set<UInt32>]()

    package var warning: String? {
        if !owners.isEmpty { return "A required split route is already in use. Hide! will not replace it." }
        if !tunnelDefaults.isEmpty { return "Another tunnel carries default traffic. System routing could conflict." }
        return nil
    }

    package static func read() throws -> Self {
        try parse(readTable())
    }

    package static func readTable() throws -> Data {
        var mib = [CTL_NET, PF_ROUTE, 0, AF_UNSPEC, NET_RT_DUMP, 0]
        for _ in 0..<3 {
            var size = 0
            guard sysctl(&mib, 6, nil, &size, nil, 0) == 0, (1...16_777_216).contains(size) else {
                throw TransportRoute.Failure.unavailable
            }
            var data = Data(count: size)
            let result = data.withUnsafeMutableBytes { sysctl(&mib, 6, $0.baseAddress, &size, nil, 0) }
            if result == -1 && errno == ENOMEM { continue }
            guard result == 0, size > 0, size <= data.count else { throw TransportRoute.Failure.unavailable }
            data.count = size
            return data
        }
        throw TransportRoute.Failure.unavailable
    }

    package static func parse(_ data: Data) throws -> Self {
        var routes = Self()
        var offset = 0
        let header = MemoryLayout<rt_msghdr>.size
        guard data.startIndex == 0, !data.isEmpty else { throw TransportRoute.Failure.unavailable }
        while offset < data.count {
            guard data.count - offset >= header else { throw TransportRoute.Failure.unavailable }
            let msg = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: rt_msghdr.self) }
            let end = offset + Int(msg.rtm_msglen)
            guard msg.rtm_version == RTM_VERSION, end <= data.count, end >= offset + header else {
                throw TransportRoute.Failure.unavailable
            }
            var pos = offset + header
            offset = end
            guard msg.rtm_flags & (RTF_HOST | RTF_IFSCOPE) == 0,
                  msg.rtm_addrs & (RTA_DST | RTA_NETMASK) == RTA_DST | RTA_NETMASK else { continue }
            func address() throws -> Data.SubSequence {
                guard pos < end else { throw TransportRoute.Failure.unavailable }
                let length = Int(data[pos])
                guard pos + length <= end else { throw TransportRoute.Failure.unavailable }
                defer { pos += max(4, (length + 3) & ~3) }
                return data[pos..<(pos + length)]
            }
            let destination = try address()
            guard destination.count >= 2 else { throw TransportRoute.Failure.unavailable }
            let family = Int32(destination[destination.startIndex + 1])
            guard family == AF_INET || family == AF_INET6 else { continue }
            if msg.rtm_addrs & RTA_GATEWAY != 0 { _ = try address() }
            // BSD strips trailing zeroes from masks, including the entire default mask.
            let start = family == AF_INET ? 4 : 8
            let width = family == AF_INET ? 4 : 16
            let mask = try address().dropFirst(start).prefix(width)
            guard mask.dropFirst().allSatisfy({ $0 == 0 }) else { continue }
            let index = UInt32(msg.rtm_index)
            if (mask.first ?? 0) == 0 {
                var name = [CChar](repeating: 0, count: Int(IFNAMSIZ))
                let isTunnel = name.withUnsafeMutableBufferPointer { buffer in
                    if_indextoname(index, buffer.baseAddress).map { String(cString: $0).hasPrefix("utun") } ?? false
                }
                if isTunnel {
                    routes.tunnelDefaults.insert(index)
                }
            } else if mask.first == 128 {
                guard let byte = destination.dropFirst(start).first else { throw TransportRoute.Failure.unavailable }
                let slot = (family == AF_INET ? 0 : 2) + Int(byte >> 7)
                routes.owners[prefixes[slot], default: []].insert(index)
            }
        }
        return routes
    }

    /// Call inside sendNewTunnel before lending the descriptor. The guard must
    /// remain active across rollback. Never retry a failed add as a change.
    package static func install(index: UInt32, name: String,
                                snapshot: () throws -> Self = read,
                                requireGuard: () throws -> Void,
                                add: ([String]) throws -> Void) throws {
        guard index != 0, name.hasPrefix("utun"), PacketFilterPolicy.supportsUplink(name) else {
            throw TransportRoute.Failure.unavailable
        }
        var expected = [String: Set<UInt32>]()
        for prefix in prefixes {
            try Task.checkCancellation()
            try requireGuard()
            let table = try snapshot()
            guard table.tunnelDefaults.isEmpty, table.owners == expected else {
                throw TransportRoute.Failure.changed
            }
            let family = prefix.contains(":") ? "-inet6" : "-inet"
            try add(["-n", "add", family, "-net", prefix, "-interface", name])
            expected[prefix] = [index]
        }
        try Task.checkCancellation()
        try requireGuard()
        try snapshot().verify(index: index)
    }

    package func verify(index: UInt32) throws {
        guard index > 0, tunnelDefaults.isEmpty, Self.prefixes.allSatisfy({ owners[$0] == [index] }) else {
            throw TransportRoute.Failure.changed
        }
    }
}
