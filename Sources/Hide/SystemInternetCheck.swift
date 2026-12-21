import Darwin
import Foundation
import HideEngine

/// Bounded, ordinary OS connections made only while the guarded tunnel owns their route.
struct SystemInternetCheck: Codable, Equatable, Sendable {
    enum Result: String, Codable, Sendable { case passed, failed, skipped }

    struct FilterCounters: Codable, Equatable, Sendable {
        let carrierSent: UInt64?
        let carrierReceived: UInt64?
        let tunnelSent: UInt64?
        let blockedSent: UInt64?

        func delta(from before: Self) -> Self {
            func difference(_ end: UInt64?, _ start: UInt64?) -> UInt64? {
                guard let end, let start, end >= start else { return nil }
                return end - start
            }
            return .init(carrierSent: difference(carrierSent, before.carrierSent),
                carrierReceived: difference(carrierReceived, before.carrierReceived),
                tunnelSent: difference(tunnelSent, before.tunnelSent), blockedSent: difference(blockedSent, before.blockedSent))
        }

        static func parse(_ report: String) -> Self? {
            guard let blocked = PacketFilterPolicy.outboundPackets(report, label: "hide-system-block") else { return nil }
            func sum(outbound: Bool) -> UInt64? {
                let direction = outbound ? "out" : "in"
                let values = (0..<2).compactMap { PacketFilterPolicy.labeledPackets(report,
                    label: "hide-carrier-\($0)-\(direction)", outbound: outbound) }
                guard !values.isEmpty else { return nil }
                return values.reduce(0) { accumulated, value in
                    let (sum, overflow) = accumulated.addingReportingOverflow(value)
                    return overflow ? UInt64.max : sum
                }
            }
            return .init(carrierSent: sum(outbound: true), carrierReceived: sum(outbound: false),
                tunnelSent: PacketFilterPolicy.outboundPackets(report, label: "hide-tunnel-pass"), blockedSent: blocked)
        }
    }

    let numericHTTPS: Result
    let tunnelDNS: Result
    let loopbackDNS: Result
    let systemDNS: Result
    let ordinaryHTTPS: Result
    let filterDelta: FilterCounters?
    let time: Date

    static func run(index: UInt32, resolver: String, endpoint: URL,
                    active: @escaping @Sendable () async -> Bool) async -> Self {
        func owns(_ address: String) async -> Bool {
            await ownsRoute(address, index: index, active: active)
        }
        let before = await filterCounters(active: active)

        var numeric = Result.skipped
        if let configured = try? ProtectedDNS(address: resolver, outbound: Route.tor.rawValue),
           let query = try? ServerDNS(host: "example.com", type: .a, resolver: configured),
           let host = numericHost(query.url), await owns(host) {
            let data = await curl(url: query.url, dns: true, active: active)
            numeric = data.flatMap { try? query.addresses($0) }?.isEmpty == false ? .passed : .failed
        }

        var tunnelDNS = Result.skipped
        if await owns(SystemDNSPolicy.address) {
            // dig validates the response transaction. A successful answer is independent of the OS cache.
            let data = await command("/usr/bin/dig", ["@" + SystemDNSPolicy.address, "example.com", "A",
                "+time=2", "+tries=1", "+noall", "+answer"], active: active)
            tunnelDNS = data?.isEmpty == false ? .passed : .failed
        }

        var systemDNS = Result.skipped
        var loopbackDNS = Result.skipped
        var https = Result.skipped
        let resolverReady = await owns(SystemDNSPolicy.address) ?
            await SystemPathObservation.read(index: index).resolver == true : false
        if resolverReady {
            let reply = await command("/usr/bin/dig", ["@" + SystemDNSPolicy.loopbackAddress,
                "-p", String(SystemDNSPolicy.loopbackPort), "example.com", "A",
                "+time=2", "+tries=1", "+noall", "+answer"], active: active)
            loopbackDNS = reply?.isEmpty == false ? .passed : .failed
        }
        if let parts = URLComponents(url: endpoint, resolvingAgainstBaseURL: false), let host = parts.host,
           (try? VPNReachability.validate(endpoint)) != nil, resolverReady, await owns(SystemDNSPolicy.address) {
            let addresses: [String]
            if let numeric = numericHost(endpoint) {
                addresses = [numeric]
            } else {
                let data = await command("/usr/bin/dscacheutil", ["-q", "host", "-a", "name", host], active: active)
                addresses = data.flatMap { String(data: $0, encoding: .utf8) }.map(systemAddresses) ?? []
                systemDNS = addresses.isEmpty ? .failed : .passed
            }
            for address in addresses.prefix(4) {
                guard await owns(address) else { continue }
                let pinned = numericHost(endpoint) == nil ? "\(host):\(parts.port ?? 443):\(address.contains(":") ? "[\(address)]" : address)" : nil
                let body = await curl(url: endpoint, dns: false, pinned: pinned, active: active)
                if body == Data("204".utf8) {
                    https = .passed
                    break
                }
                https = .failed
            }
        }
        let after = await filterCounters(active: active)
        let delta = before.flatMap { initial in after?.delta(from: initial) }
        return .init(numericHTTPS: numeric, tunnelDNS: tunnelDNS, loopbackDNS: loopbackDNS, systemDNS: systemDNS,
                     ordinaryHTTPS: https, filterDelta: delta, time: .now)
    }

    private static func ownsRoute(_ address: String, index: UInt32,
                                  active: @escaping @Sendable () async -> Bool) async -> Bool {
        guard !Task.isCancelled, await active(),
              (try? SystemRoutes.read().verify(index: index)) != nil,
              let route = try? await TransportRoute.lookup(address), route.index == index,
              route.interface.hasPrefix("utun"), await active() else { return false }
        return true
    }

    /// Each site is checked independently through the active system profile,
    /// with ordinary DNS and a route-checked numeric TLS destination.
    static func checkEgress(index: UInt32, active: @escaping @Sendable () async -> Bool) async -> [EgressObservation] {
        guard await ownsRoute(SystemDNSPolicy.address, index: index, active: active),
              await SystemPathObservation.read(index: index).resolver == true else { return [] }
        return (try? await EgressProbe.observe { target in
            guard await ownsRoute(SystemDNSPolicy.address, index: index, active: active),
                  let parts = URLComponents(url: target.url, resolvingAgainstBaseURL: false), let host = parts.host else {
                throw TransportRoute.Failure.unavailable
            }
            let data = await command("/usr/bin/dscacheutil", ["-q", "host", "-a", "name", host], active: active)
            let addresses = data.flatMap { String(data: $0, encoding: .utf8) }.map(systemAddresses) ?? []
            // Try one answer from each family rather than serially testing a large DNS list.
            let candidates = [addresses.first(where: { !$0.contains(":") }),
                              addresses.first(where: { $0.contains(":") })].compactMap { $0 }
            for address in candidates {
                guard await ownsRoute(address, index: index, active: active) else { continue }
                let pinned = "\(host):\(parts.port ?? 443):\(address.contains(":") ? "[\(address)]" : address)"
                if let reply = await curl(url: target.url, dns: false, body: true, pinned: pinned, active: active),
                   EgressTarget.address(from: reply) != nil { return reply }
            }
            throw TransportRoute.Failure.unavailable
        }) ?? []
    }

    private static func filterCounters(active: @escaping @Sendable () async -> Bool) async -> FilterCounters? {
        let data = await command("/usr/bin/sudo", ["-n", "/sbin/pfctl", "-a", "com.apple/000-hide.system", "-s", "labels"], active: active)
        return data.flatMap { String(data: $0, encoding: .utf8) }.flatMap(FilterCounters.parse)
    }

    private static func numericHost(_ url: URL) -> String? {
        guard let host = URLComponents(url: url, resolvingAgainstBaseURL: false)?.host?
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]")), TransportRoute.isNumeric(host) else { return nil }
        return host
    }

    static func systemAddresses(_ report: String) -> [String] {
        report.split(whereSeparator: \.isNewline).compactMap { line in
            let fields = line.split(separator: ":", maxSplits: 1)
            guard fields.count == 2, ["ip_address", "ipv6_address"].contains(String(fields[0]).trimmingCharacters(in: .whitespaces)) else { return nil }
            let address = fields[1].trimmingCharacters(in: .whitespaces)
            return TransportRoute.isNumeric(address) ? address : nil
        }
    }

    private static func curl(url: URL, dns: Bool, body: Bool = false, pinned: String? = nil,
                             active: @escaping @Sendable () async -> Bool) async -> Data? {
        func quote(_ text: String) -> String {
            "\"" + text.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
        }
        var config = """
        url = \(quote(url.absoluteString))
        noproxy = "*"
        proto = "=https"
        globoff
        max-time = "5"
        connect-timeout = "3"
        max-filesize = "65535"
        silent
        fail
        """
        if dns { config += "\nheader = \"Accept: application/dns-message\"" }
        else if body { config += "\nwrite-out = \"\\n%{http_code}\"" }
        else { config += "\noutput = \"/dev/null\"\nwrite-out = \"%{http_code}\"" }
        if let pinned { config += "\nresolve = " + quote(pinned) }
        // The resolver and endpoint can include private query parameters. Keep URLs out of argv and logs.
        let response = await command("/usr/bin/curl", ["-q", "--config", "-"], input: Data(config.utf8), active: active)
        guard body else { return response }
        let success = Data("\n200".utf8)
        guard let response, response.suffix(success.count) == success else { return nil }
        return Data(response.dropLast(success.count))
    }

    private static func command(_ executable: String, _ arguments: [String], input: Data? = nil,
                                active: @escaping @Sendable () async -> Bool) async -> Data? {
        guard !Task.isCancelled, await active() else { return nil }
        let process = Process()
        let output = Pipe()
        let settings = Pipe()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]
        process.standardInput = input == nil ? FileHandle.nullDevice : settings
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            defer {
                if process.isRunning { kill(process.processIdentifier, SIGKILL); process.waitUntilExit() }
            }
            try output.fileHandleForWriting.close()
            let reader = Task.detached { output.fileHandleForReading.readDataToEndOfFile() }
            if let input { try settings.fileHandleForWriting.write(contentsOf: input); try settings.fileHandleForWriting.close() }
            let deadline = ContinuousClock.now.advanced(by: .seconds(7))
            while process.isRunning && ContinuousClock.now < deadline {
                guard !Task.isCancelled, await active() else { return nil }
                try await Task.sleep(for: .milliseconds(50))
            }
            guard !process.isRunning, !Task.isCancelled, await active() else { return nil }
            let data = await reader.value
            return process.terminationStatus == 0 && data.count <= 65_535 ? data : nil
        } catch { return nil }
    }
}

/// A single redacted on-device diagnostic retained after the app closes.
struct SessionObservationFile: Codable {
    let time: Date
    let routeIPv4: Bool?
    let routeIPv6: Bool?
    let resolver: Bool?
    let tunnelReceived: UInt64?
    let tunnelSent: UInt64?
    let coreDownload: UInt64?
    let coreUpload: UInt64?
    let internet: SystemInternetCheck?
    let failure: String?
    let egressSites: [String: Bool]?

    func save() {
        guard let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first else { return }
        let directory = caches.appendingPathComponent("org.hideclient.preview", isDirectory: true)
        let file = directory.appendingPathComponent("last-tunnel-check.json")
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            try encoder.encode(self).write(to: file, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        } catch { /* Diagnostics never interrupt the guarded session. */ }
    }
}
