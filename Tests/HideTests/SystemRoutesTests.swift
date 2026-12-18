import Darwin
import Foundation
import HideEngine
import Testing

private func record(_ family: Int32, high: Bool, index: UInt16 = 17,
                    flags: Int32 = RTF_UP, mask: UInt8 = 128) -> Data {
    var header = rt_msghdr()
    header.rtm_index = index
    header.rtm_flags = flags
    header.rtm_version = UInt8(RTM_VERSION)
    header.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK
    let start = family == AF_INET ? 4 : 8
    let size = family == AF_INET ? 16 : 28
    var body = Data(count: size + 4 + start + 4)
    body[0] = UInt8(size)
    body[1] = UInt8(family)
    body[start] = high ? 128 : 0
    body[size] = 4
    body[size + 4] = UInt8(start + 1)
    body[size + 4 + start] = mask
    header.rtm_msglen = UInt16(MemoryLayout.size(ofValue: header) + body.count)
    return withUnsafeBytes(of: header) { Data($0) } + body
}

@Test func splitRoutesRequireAllFourOwnedPrefixes() throws {
    var data = Data()
    for family in [AF_INET, AF_INET6] {
        for high in [false, true] {
            if !data.isEmpty {
                let partial = try SystemRoutes.parse(data)
                #expect(partial.warning != nil)
                #expect(throws: TransportRoute.Failure.changed) { try partial.verify(index: 17) }
            }
            data += record(family, high: high)
        }
    }
    let complete = try SystemRoutes.parse(data)
    try complete.verify(index: 17)
    #expect(throws: TransportRoute.Failure.changed) { try complete.verify(index: 18) }
    let ambiguous = try SystemRoutes.parse(data + record(AF_INET6, high: true, index: 18))
    #expect(throws: TransportRoute.Failure.changed) { try ambiguous.verify(index: 17) }
    #expect(throws: TransportRoute.Failure.unavailable) { try SystemRoutes.parse(data.dropLast()) }
    #expect(throws: TransportRoute.Failure.unavailable) { try SystemRoutes.parse(Data(count: 128)) }
}

@Test func splitRoutesExcludeScopedAndMoreSpecificEntries() throws {
    let data = record(AF_INET, high: false, flags: RTF_UP | RTF_IFSCOPE)
        + record(AF_INET6, high: true, mask: 192)
    #expect(try SystemRoutes.parse(data).warning == nil)
}

@Test func splitRoutesReadKernelTableWithoutChanges() throws {
    let routes = try SystemRoutes.read()
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/usr/sbin/netstat")
    task.arguments = ["-rn"]
    let pipe = Pipe()
    task.standardOutput = pipe
    try task.run()
    let report = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    task.waitUntilExit()
    try #require(task.terminationStatus == 0)
    let defaults = report.split(separator: "\n").compactMap { line -> UInt32? in
        let fields = line.split(whereSeparator: { $0.isWhitespace })
        guard fields.count >= 4, fields[0] == "default", !fields[2].contains("I"),
              fields[3].hasPrefix("utun") else { return nil }
        return if_nametoindex(String(fields[3]))
    }
    #expect(routes.tunnelDefaults == Set(defaults))
}

@Test func splitRoutesStopOnLostGuardOrCompetingRoute() throws {
    for conflict in [true, false] {
        for step in 0...5 {
            var count = 0
            var data = record(AF_INET, high: false, mask: 192)
            do {
                try SystemRoutes.install(index: 17, name: "utun7", snapshot: {
                    if conflict && count == step {
                        return try SystemRoutes.parse(data + record(AF_INET6, high: true, index: 99))
                    }
                    return try SystemRoutes.parse(data)
                }, requireGuard: {
                    if !conflict && count == step { throw TransportRoute.Failure.unavailable }
                }, add: { arguments in
                    let family = count < 2 ? AF_INET : AF_INET6
                    #expect(arguments == ["-n", "add", count < 2 ? "-inet" : "-inet6", "-net",
                                          SystemRoutes.prefixes[count], "-interface", "utun7"])
                    data += record(family, high: count % 2 == 1)
                    count += 1
                })
                #expect(step == 5)
            } catch let failure as TransportRoute.Failure {
                #expect(step < 5)
                #expect(failure == (conflict ? .changed : .unavailable))
            }
            #expect(count == min(step, 4))
        }
    }
}
