import Darwin
import Foundation
import HideEngine
import Testing

private func addressBytes(_ address: String, embeddedZone: UInt16 = 0) -> Data {
    if address.contains(":") {
        var value = sockaddr_in6()
        value.sin6_len = UInt8(MemoryLayout.size(ofValue: value))
        value.sin6_family = sa_family_t(AF_INET6)
        precondition(inet_pton(AF_INET6, address, &value.sin6_addr) == 1)
        var data = withUnsafeBytes(of: value) { Data($0) }
        if embeddedZone != 0 {
            data[10] = UInt8(embeddedZone >> 8)
            data[11] = UInt8(embeddedZone & 0xff)
        }
        return data
    }
    var value = sockaddr_in()
    value.sin_len = UInt8(MemoryLayout.size(ofValue: value))
    value.sin_family = sa_family_t(AF_INET)
    precondition(inet_pton(AF_INET, address, &value.sin_addr) == 1)
    return withUnsafeBytes(of: value) { Data($0) }
}

private func carrierRecord(_ destination: String, gateway: String, index: UInt16 = 5,
                           flags: Int32 = RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_STATIC | CarrierRoutePin.tags,
                           embeddedZone: UInt16 = 0) -> Data {
    var header = rt_msghdr()
    header.rtm_version = UInt8(RTM_VERSION)
    header.rtm_index = index
    header.rtm_flags = flags
    header.rtm_addrs = RTA_DST | RTA_GATEWAY
    let body = addressBytes(destination) + addressBytes(gateway, embeddedZone: embeddedZone)
    header.rtm_msglen = UInt16(MemoryLayout.size(ofValue: header) + body.count)
    return withUnsafeBytes(of: header) { Data($0) } + body
}

@Test func carrierRouteLookupUsesTheActualPhysicalGateway() throws {
    let report = """
       route to: 192.0.2.14
    destination: default
           mask: default
        gateway: 192.0.2.1
      interface: en0
          flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>
    """
    let pin = try CarrierRoutePin.parseLookup(report, destination: "192.0.2.14", interface: "en0", index: 5)
    #expect(pin.gateway == "192.0.2.1")
    let scoped = report.replacingOccurrences(of: "PRCLONING>", with: "PRCLONING,IFSCOPE,GLOBAL>")
    #expect(try CarrierRoutePin.parseLookup(scoped, destination: "192.0.2.14", interface: "en0", index: 5) == pin)
    #expect(pin.arguments(add: true) == ["-n", "add", "-inet", "-host", "192.0.2.14", "192.0.2.1", "-ifp", "en0", "-static", "-proto1", "-proto2"])
    #expect(throws: SystemHelper.Failure.carrierRouteFailed) {
        try CarrierRoutePin.parseLookup(report.replacingOccurrences(of: "en0", with: "utun4"), destination: "192.0.2.14", interface: "en0", index: 5)
    }
    #expect(throws: SystemHelper.Failure.carrierRouteFailed) {
        try CarrierRoutePin.parseLookup(report.replacingOccurrences(of: "UP,", with: "UP,BLACKHOLE,"), destination: "192.0.2.14", interface: "en0", index: 5)
    }
}

@Test func carrierRouteIPv6LinkLocalGatewayRetainsItsZone() throws {
    let report = """
    destination: default
        gateway: fe80::1%en0
      interface: en0
          flags: <UP,GATEWAY,DONE,STATIC>
    """
    let destination = "2001:db8::14"
    let pin = try CarrierRoutePin.parseLookup(report, destination: destination, interface: "en0", index: 5)
    #expect(pin.gatewayScope == 5)
    #expect(pin.arguments(add: false) == ["-n", "delete", "-inet6", "-host", destination, "fe80::1%en0", "-ifp", "en0", "-static", "-proto1", "-proto2"])
    #expect(throws: SystemHelper.Failure.carrierRouteFailed) {
        try CarrierRoutePin.parseLookup(report.replacingOccurrences(of: "%en0", with: "%en1"), destination: destination, interface: "en0", index: 5)
    }
    let table = carrierRecord(destination, gateway: "fe80::1", embeddedZone: 5)
    let entry = try #require(CarrierRoutePin.exactHosts(table, destinations: [destination]).first)
    #expect(entry.owned(pin))
    let wrong = carrierRecord(destination, gateway: "fe80::1", embeddedZone: 6)
    let other = try #require(CarrierRoutePin.exactHosts(wrong, destinations: [destination]).first)
    #expect(!other.owned(pin))
}

@Test func carrierRouteCanUseOriginalOnLinkGatewayWhenScopedCarrierLookupChanges() throws {
    let destination = "192.0.2.14", gateway = "192.0.2.1"
    let pin = try CarrierRoutePin(destination: destination, interface: "en0", index: 5, gateway: gateway, gatewayScope: nil)
    let direct = TransportRoute.Lookup(route: .init(interface: "en0", index: 5), flags: RTF_UP | RTF_IFSCOPE)
    try pin.verifyNextHop { host, index in
        #expect(index == 5)
        if host == destination { throw TransportRoute.Failure.unavailable }
        #expect(host == gateway)
        return direct
    }
    #expect(throws: SystemHelper.Failure.carrierNextHopFailed) {
        try pin.verifyNextHop { _, _ in
            .init(route: .init(interface: "utun7", index: 7), flags: RTF_UP)
        }
    }
    #expect(throws: SystemHelper.Failure.carrierNextHopFailed) {
        try pin.verifyNextHop { _, _ in
            .init(route: direct.route, flags: RTF_UP | RTF_GATEWAY)
        }
    }
}

@Test func carrierRouteRecoveryOnlyRemovesAnExactTaggedRoute() throws {
    let destination = "192.0.2.14"
    let gateway = "192.0.2.1"
    let pin = try CarrierRoutePin(destination: destination, interface: "en0", index: 5, gateway: gateway, gatewayScope: nil)
    let own = carrierRecord(destination, gateway: gateway)
    let borrow = carrierRecord(destination, gateway: gateway, flags: RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_STATIC)
    let unrelated = carrierRecord(destination, gateway: "192.0.2.2", flags: RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_STATIC)
    let foreignTagged = carrierRecord(destination, gateway: gateway, index: 6)
    let scoped = carrierRecord(destination, gateway: gateway, flags: RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_IFSCOPE)
    let broad = carrierRecord(destination, gateway: gateway, flags: RTF_UP | RTF_GATEWAY)
    func hosts(_ table: Data) throws -> [CarrierRoutePin.Record] { try CarrierRoutePin.exactHosts(table, destinations: [destination]) }
    #expect(try pin.requiresRemoval(hosts(own + scoped + broad)))
    #expect(try !pin.requiresRemoval(hosts(scoped + broad + unrelated)))
    #expect(try hosts(borrow)[0].matches(pin))
    #expect(try !hosts(borrow)[0].owned(pin))
    #expect(throws: SystemHelper.Failure.recoveryRequired) { try pin.requiresRemoval(hosts(borrow)) }
    #expect(throws: SystemHelper.Failure.recoveryRequired) { try pin.requiresRemoval(hosts(foreignTagged)) }
    #expect(throws: SystemHelper.Failure.recoveryRequired) { try pin.requiresRemoval(hosts(own + unrelated)) }
    #expect(throws: TransportRoute.Failure.unavailable) { try hosts(own.dropLast()) }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_SYSTEM_ROUTE"] != nil))
func carrierRouteParserAcceptsTheLiveKernelTable() throws {
    let data = try SystemRoutes.readTable()
    _ = try CarrierRoutePin.exactHosts(data, destinations: ["192.0.2.14", "2001:db8::14"])
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_SYSTEM_ROUTE"] != nil))
func carrierRouteParserAcceptsThePhysicalScopedLookup() throws {
    let index = if_nametoindex("en0")
    guard index > 0 else { return }
    let command = Process()
    let output = Pipe()
    command.executableURL = URL(fileURLWithPath: "/sbin/route")
    command.arguments = ["-n", "get", "-inet", "-ifscope", "en0", "192.0.2.14"]
    command.standardOutput = output
    command.standardError = FileHandle.nullDevice
    try command.run()
    command.waitUntilExit()
    guard command.terminationStatus == 0 else { return }
    let report = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    let pin = try CarrierRoutePin.parseLookup(report, destination: "192.0.2.14", interface: "en0", index: index)
    #expect(pin.index == index)
    let binary = try TransportRoute.lookupNow("192.0.2.14", scope: index)
    let scoped = try CarrierRoutePin.fromLookup(binary, destination: pin.destination, interface: pin.interface, index: index)
    #expect(scoped == pin)
    if let gateway = pin.gateway {
        let nextHop = try TransportRoute.lookupNow(gateway, scope: index)
        #expect(nextHop.route.index == index)
        #expect(nextHop.flags & RTF_GATEWAY == 0)
    }
}
