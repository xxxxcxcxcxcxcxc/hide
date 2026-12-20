import Darwin
import Foundation

/// OS-level observations, independent of the core's connection counters.
package struct SystemPathObservation: Sendable {
    package struct Counters: Equatable, Sendable {
        package let received: UInt64
        package let sent: UInt64

        package init(received: UInt64, sent: UInt64) {
            self.received = received
            self.sent = sent
        }
    }

    package let ipv4: Bool?
    package let ipv6: Bool?
    package let resolver: Bool?
    package let counters: Counters?
    package let time: Date

    package init(ipv4: Bool?, ipv6: Bool?, resolver: Bool?, counters: Counters?, time: Date) {
        self.ipv4 = ipv4
        self.ipv6 = ipv6
        self.resolver = resolver
        self.counters = counters
        self.time = time
    }

    package static func read(index: UInt32) async -> Self {
        async let v4 = matches(["1.1.1.1", "192.0.2.1"], index: index)
        async let v6 = matches(["2001:db8::1", "8000::1"], index: index)
        async let dns = resolverMatches(index: index)
        let counters = await Task.detached { try? interfaceCounters(index: index) }.value
        return await .init(ipv4: v4, ipv6: v6, resolver: dns, counters: counters, time: .now)
    }

    private static func matches(_ addresses: [String], index: UInt32) async -> Bool? {
        do {
            for address in addresses {
                guard try await TransportRoute.lookup(address).index == index else { return false }
            }
            return true
        } catch { return nil }
    }

    private static func resolverMatches(index: UInt32) async -> Bool? {
        guard let route = await matches([SystemDNSPolicy.address], index: index) else { return nil }
        guard route else { return false }
        guard let local = try? await TransportRoute.lookup(SystemDNSPolicy.loopbackAddress) else { return nil }
        guard local.interface == "lo0" else { return false }
        return await Task.detached { () -> Bool? in
            let process = Process()
            let output = Pipe()
            process.executableURL = URL(fileURLWithPath: "/usr/sbin/scutil")
            process.arguments = ["--dns"]
            process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = output
            process.standardError = FileHandle.nullDevice
            do {
                try process.run()
                try output.fileHandleForWriting.close()
                let reader = Task.detached { output.fileHandleForReading.readDataToEndOfFile() }
                let deadline = ContinuousClock.now.advanced(by: .seconds(2))
                while process.isRunning && ContinuousClock.now < deadline {
                    try await Task.sleep(for: .milliseconds(25))
                }
                if process.isRunning {
                    kill(process.processIdentifier, SIGKILL)
                    process.waitUntilExit()
                    _ = await reader.value
                    return nil
                }
                let data = await reader.value
                guard process.terminationStatus == 0, data.count <= 1_048_576,
                      let report = String(data: data, encoding: .utf8) else { return nil }
                return SystemDNSPolicy.hasLoopbackDefault(report)
            } catch { return nil }
        }.value
    }

    private static func interfaceCounters(index: UInt32) throws -> Counters? {
        guard index > 0, index <= UInt32(Int32.max) else { return nil }
        var mib = [CTL_NET, PF_ROUTE, 0, AF_UNSPEC, NET_RT_IFLIST2, Int32(index)]
        for _ in 0..<3 {
            var size = 0
            guard sysctl(&mib, 6, nil, &size, nil, 0) == 0, (4...1_048_576).contains(size) else { return nil }
            var data = Data(count: size)
            let result = data.withUnsafeMutableBytes { sysctl(&mib, 6, $0.baseAddress, &size, nil, 0) }
            if result == -1 && errno == ENOMEM { continue }
            guard result == 0, size > 0, size <= data.count else { return nil }
            data.count = size
            return parseCounters(data, index: index)
        }
        return nil
    }

    package static func parseCounters(_ data: Data, index: UInt32) -> Counters? {
        guard data.startIndex == 0 else { return nil }
        var offset = 0
        while offset < data.count {
            guard data.count - offset >= 4 else { return nil }
            let length = data.withUnsafeBytes { Int($0.loadUnaligned(fromByteOffset: offset, as: UInt16.self)) }
            guard length >= 4, length <= data.count - offset else { return nil }
            if data[offset + 2] == UInt8(RTM_VERSION), data[offset + 3] == UInt8(RTM_IFINFO2) {
                guard length >= MemoryLayout<if_msghdr2>.size else { return nil }
                let message = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: if_msghdr2.self) }
                if UInt32(message.ifm_index) == index {
                    return .init(received: message.ifm_data.ifi_ibytes, sent: message.ifm_data.ifi_obytes)
                }
            }
            offset += length
        }
        return nil
    }
}
