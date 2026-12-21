import Darwin
import Foundation

/// The exact unscoped host route to a selected numeric VPN carrier. Tags distinguish
/// a route created by the helper from existing routes during crash recovery.
package struct CarrierRoutePin: Codable, Equatable, Sendable {
    package let destination: String
    package let interface: String
    package let index: UInt32
    package let gateway: String?
    package let gatewayScope: UInt32?

    package static let tags = RTF_PROTO1 | RTF_PROTO2

    package init(destination: String, interface: String, index: UInt32, gateway: String?, gatewayScope: UInt32?) throws {
        guard interface.hasPrefix("en"), PacketFilterPolicy.supportsUplink(interface), (1...UInt32(UInt16.max)).contains(index),
              let host = Self.canonical(destination), host == destination else { throw SystemHelper.Failure.carrierRouteFailed }
        if let gateway {
            guard Self.canonical(gateway) == gateway, gateway.contains(":") == host.contains(":"), gateway != host,
                  gatewayScope == (Self.linkLocal(gateway) ? index : nil) else { throw SystemHelper.Failure.carrierRouteFailed }
        } else if gatewayScope != nil { throw SystemHelper.Failure.carrierRouteFailed }
        self.destination = destination
        self.interface = interface
        self.index = index
        self.gateway = gateway
        self.gatewayScope = gatewayScope
    }

    package static func canonical(_ address: String) -> String? {
        guard !address.utf8.contains(0) else { return nil }
        let family = address.contains(":") ? AF_INET6 : AF_INET
        var bytes = [UInt8](repeating: 0, count: family == AF_INET6 ? 16 : 4)
        guard inet_pton(family, address, &bytes) == 1 else { return nil }
        return numeric(family: family, bytes: bytes)
    }

    private static func numeric(family: Int32, bytes: [UInt8]) -> String? {
        var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let capacity = socklen_t(output.count)
        guard bytes.withUnsafeBytes({ inet_ntop(family, $0.baseAddress, &output, capacity) }) != nil else { return nil }
        return output.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
    }

    private static func linkLocal(_ address: String) -> Bool {
        var bytes = [UInt8](repeating: 0, count: 16)
        return inet_pton(AF_INET6, address, &bytes) == 1 && bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80
    }

    package static func fromLookup(_ lookup: TransportRoute.Lookup, destination: String,
                                   interface: String, index: UInt32) throws -> Self {
        guard lookup.route.interface == interface, lookup.route.index == index,
              lookup.flags & (RTF_UP | RTF_REJECT | RTF_BLACKHOLE) == RTF_UP else {
            throw SystemHelper.Failure.carrierRouteLookupFailed
        }
        if lookup.flags & RTF_GATEWAY == 0 {
            return try Self(destination: destination, interface: interface, index: index, gateway: nil, gatewayScope: nil)
        }
        guard let raw = lookup.route.gateway, let gateway = sockaddrAddress(raw) else {
            throw SystemHelper.Failure.carrierRouteLookupFailed
        }
        let scope = linkLocal(gateway.address) ? gateway.scope ?? index : gateway.scope
        return try Self(destination: destination, interface: interface, index: index,
                        gateway: gateway.address, gatewayScope: scope)
    }

    package func verifyNextHop(lookup: (String, UInt32) throws -> TransportRoute.Lookup = {
        try TransportRoute.lookupNow($0, scope: $1)
    }) throws {
        // A scoped lookup of the carrier may lose its previous unscoped
        // route after /1 installation. The original next hop is still valid
        // if the kernel can reach it directly on the same physical interface.
        if let result = try? lookup(destination, index),
           (try? Self.fromLookup(result, destination: destination, interface: interface, index: index)) == self {
            return
        }
        guard let gateway, let result = try? lookup(gateway, index),
              result.route.interface == interface, result.route.index == index,
              result.flags & (RTF_UP | RTF_GATEWAY | RTF_REJECT | RTF_BLACKHOLE) == RTF_UP else {
            throw SystemHelper.Failure.carrierNextHopFailed
        }
    }

    /// A physical-interface lookup can report IFSCOPE even when it resolves
    /// the same gateway as the unscoped route. Ownership is checked separately
    /// using the unscoped host entries in the kernel table.
    package static func parseLookup(_ report: String, destination: String, interface: String, index: UInt32) throws -> Self {
        let fields = Dictionary(report.split(separator: "\n").compactMap { line -> (String, String)? in
            let pair = line.split(separator: ":", maxSplits: 1)
            guard pair.count == 2 else { return nil }
            return (pair[0].trimmingCharacters(in: .whitespaces), pair[1].trimmingCharacters(in: .whitespaces))
        }, uniquingKeysWith: { first, _ in first })
        guard fields["interface"] == interface, let text = fields["flags"], text.hasPrefix("<"), text.hasSuffix(">") else {
            throw SystemHelper.Failure.carrierRouteFailed
        }
        let flags = Set(text.dropFirst().dropLast().split(separator: ","))
        guard flags.contains("UP"), flags.isDisjoint(with: ["REJECT", "BLACKHOLE"]) else {
            throw SystemHelper.Failure.carrierRouteFailed
        }
        var gateway: String?
        var scope: UInt32?
        if flags.contains("GATEWAY") {
            guard let raw = fields["gateway"] else { throw SystemHelper.Failure.carrierRouteFailed }
            let parts = raw.split(separator: "%", omittingEmptySubsequences: false)
            guard parts.count <= 2, let first = parts.first, let numeric = canonical(String(first)) else {
                throw SystemHelper.Failure.carrierRouteFailed
            }
            gateway = numeric
            if linkLocal(numeric) {
                guard parts.count == 1 || parts[1] == interface || UInt32(parts[1]) == index else { throw SystemHelper.Failure.carrierRouteFailed }
                scope = index
            } else if parts.count != 1 { throw SystemHelper.Failure.carrierRouteFailed }
        }
        return try Self(destination: destination, interface: interface, index: index, gateway: gateway, gatewayScope: scope)
    }

    package func arguments(add: Bool) -> [String] {
        var args = ["-n", add ? "add" : "delete", destination.contains(":") ? "-inet6" : "-inet", "-host", destination]
        if let gateway { args += [gatewayScope == nil ? gateway : gateway + "%" + interface, "-ifp", interface] }
        else { args += ["-interface", interface] }
        return args + ["-static", "-proto1", "-proto2"]
    }

    package struct Record: Equatable {
        package let destination: String
        package let index: UInt32
        package let flags: Int32
        package let gateway: String?
        package let gatewayScope: UInt32?

        package var tagged: Bool { flags & CarrierRoutePin.tags == CarrierRoutePin.tags }
        package func samePath(_ pin: CarrierRoutePin) -> Bool {
            destination == pin.destination && index == pin.index && gateway == pin.gateway && gatewayScope == pin.gatewayScope
        }
        package func matches(_ pin: CarrierRoutePin) -> Bool {
            samePath(pin) && flags & (RTF_UP | RTF_REJECT | RTF_BLACKHOLE | RTF_IFSCOPE) == RTF_UP
        }
        package func owned(_ pin: CarrierRoutePin) -> Bool {
            tagged && matches(pin) && flags & (RTF_STATIC | RTF_HOST) == RTF_STATIC | RTF_HOST
        }
    }

    package func requiresRemoval(_ records: [Record]) throws -> Bool {
        // A foreign replacement can be retained. An expected route with
        // stripped tags is ambiguous and requires manual recovery.
        if records.allSatisfy({ !$0.tagged && !$0.samePath(self) }) { return false }
        guard records.count == 1, records[0].owned(self) else { throw SystemHelper.Failure.recoveryRequired }
        return true
    }

    /// Read the exact unscoped host routes without RTM_GET, which can create clones.
    package static func exactHosts(_ data: Data, destinations: Set<String>) throws -> [Record] {
        var result = [Record]()
        let headerSize = MemoryLayout<rt_msghdr>.size
        var offset = 0
        guard data.startIndex == 0, !data.isEmpty else { throw TransportRoute.Failure.unavailable }
        while offset < data.count {
            guard data.count - offset >= headerSize else { throw TransportRoute.Failure.unavailable }
            let message = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: rt_msghdr.self) }
            let end = offset + Int(message.rtm_msglen)
            guard message.rtm_version == RTM_VERSION, end >= offset + headerSize, end <= data.count else { throw TransportRoute.Failure.unavailable }
            var pos = offset + headerSize
            offset = end
            guard message.rtm_flags & RTF_IFSCOPE == 0, message.rtm_addrs & RTA_DST != 0 else { continue }
            func nextAddress() throws -> Data {
                guard pos < end else { throw TransportRoute.Failure.unavailable }
                let size = Int(data[pos])
                let padded = max(4, (size + 3) & ~3)
                guard pos + padded <= end else { throw TransportRoute.Failure.unavailable }
                defer { pos += padded }
                return Data(data[pos..<(pos + size)])
            }
            let raw = try nextAddress()
            guard raw.count >= 2 else { throw TransportRoute.Failure.unavailable }
            guard [AF_INET, AF_INET6].contains(Int32(raw[1])) else { continue }
            guard let host = sockaddrAddress(raw) else { throw TransportRoute.Failure.unavailable }
            guard destinations.contains(host.address) else { continue }
            let gatewayData = message.rtm_addrs & RTA_GATEWAY != 0 ? try nextAddress() : Data()
            if message.rtm_flags & RTF_HOST == 0 {
                guard message.rtm_addrs & RTA_NETMASK != 0 else { continue }
                let mask = try nextAddress()
                let span = raw[1] == UInt8(AF_INET) ? 4..<8 : 8..<24
                guard mask.count >= span.upperBound, mask[span].allSatisfy({ $0 == 255 }) else { continue }
            }
            var gateway: String?
            var scope: UInt32?
            if message.rtm_flags & RTF_GATEWAY != 0 {
                guard let next = sockaddrAddress(gatewayData) else { throw TransportRoute.Failure.unavailable }
                gateway = next.address
                scope = next.scope
                if linkLocal(next.address), scope == nil { scope = UInt32(message.rtm_index) }
            }
            result.append(.init(destination: host.address, index: UInt32(message.rtm_index), flags: message.rtm_flags,
                                gateway: gateway, gatewayScope: scope))
        }
        return result
    }

    private static func sockaddrAddress(_ raw: Data) -> (address: String, scope: UInt32?)? {
        guard raw.count >= 2 else { return nil }
        switch Int32(raw[1]) {
        case AF_INET:
            guard raw.count >= 8, let value = numeric(family: AF_INET, bytes: Array(raw[4..<8])) else { return nil }
            return (value, nil)
        case AF_INET6:
            guard raw.count >= 24 else { return nil }
            var bytes = Array(raw[8..<24])
            var scope = raw.count >= 28 ? raw.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 24, as: UInt32.self) } : 0
            if bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80 {
                // Darwin can embed the zone in the second word of a link-local address.
                let embedded = UInt32(bytes[2]) << 8 | UInt32(bytes[3])
                guard scope == 0 || embedded == 0 || scope == embedded else { return nil }
                if scope == 0 { scope = embedded }
                bytes[2] = 0
                bytes[3] = 0
            }
            guard let value = numeric(family: AF_INET6, bytes: bytes) else { return nil }
            return (value, scope == 0 ? nil : scope)
        default: return nil
        }
    }
}
