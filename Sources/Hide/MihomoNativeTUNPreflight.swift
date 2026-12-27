import Darwin
import HideEngine
import Foundation

/// Generates the initial blocking configuration for native TUN and checks it without installing routes.
struct MihomoNativeTUNPreflight {
    static func configuration(vpn: MihomoVPNConfiguration? = nil, protectedDNS: ProtectedDNS? = nil,
                              tunnel: TunnelSettings = .init(), torPort: UInt16? = nil, torRoute: Route = .torOverVPN) throws -> Data {
        var result: [String: Any] = [
            "mode": "rule",
            "allow-lan": false,
            "ipv6": true,
            "dns": ["enable": false, "fake-ip-range": "198.18.25.1/16"],
            "tun": [
                "enable": true,
                "stack": tunnel.stack.rawValue.lowercased(),
                "auto-route": true,
                "auto-detect-interface": false,
                "dns-mode": "disabled",
                "mtu": tunnel.mtu.rawValue,
                "inet6-address": ["fd7d:25ca:3510:90::1/126"],
                "route-address": SystemRoutes.prefixes
            ],
            "rules": ["MATCH,REJECT"]
        ]
        if tunnel.auditEnabled {
            guard tunnel.stack == .gvisor, [.medium, .minimum].contains(tunnel.mtu) else {
                throw MihomoPreflightError.configurationRejected
            }
            result["sniffer"] = ["enable": false]
        }
        if let vpn {
            guard let rendered = try JSONSerialization.jsonObject(with: vpn.encode()) as? [String: Any],
                  let rules = rendered["rules"] as? [String],
                  rules.last == "MATCH,REJECT", rules.allSatisfy({ !$0.contains(",DIRECT") }),
                  var proxies = rendered["proxies"] as? [[String: Any]] else {
                throw MihomoPreflightError.configurationRejected
            }
            let splitTor = vpn.geoRoutes?.usesTor == true
            if let torPort {
                guard torPort >= 1024, (vpn.geoRoutes == nil || (splitTor && torRoute == .torOverVPN)),
                      [.tor, .torOverVPN].contains(torRoute),
                      protectedDNS?.outbound == torRoute.rawValue else {
                    throw MihomoPreflightError.configurationRejected
                }
                let tor = torRoute.rawValue
                proxies.append(["name": tor, "type": "socks5", "server": "127.0.0.1",
                                "port": Int(torPort), "udp": false])
                result["rules"] = splitTor ? rules : rules.map { $0.hasPrefix("NETWORK,tcp,") ? "NETWORK,tcp," + tor : $0 }
            } else {
                guard !splitTor else { throw MihomoPreflightError.configurationRejected }
                result["rules"] = rules
            }
            result["proxies"] = proxies
            result["rule-providers"] = rendered["rule-providers"]
            result["proxy-groups"] = rendered["proxy-groups"]
            if let dns = protectedDNS {
                let groups = rendered["proxy-groups"] as? [[String: Any]] ?? []
                guard (proxies + groups).contains(where: { $0["name"] as? String == dns.outbound }) else {
                    throw MihomoPreflightError.configurationRejected
                }
                result["dns"] = dns.configuration
            }
        } else if protectedDNS != nil || torPort != nil {
            throw MihomoPreflightError.configurationRejected
        }
        return try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    /// The caller can cancel verification. The checker always runs against a private executable copy.
    static func validate(binary: URL, vpn: MihomoVPNConfiguration? = nil, protectedDNS: ProtectedDNS? = nil,
                              tunnel: TunnelSettings = .init(), torPort: UInt16? = nil, torRoute: Route = .torOverVPN) async throws {
        try Task.checkCancellation()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("Hide-Mihomo-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let data = try configuration(vpn: vpn, protectedDNS: protectedDNS, tunnel: tunnel, torPort: torPort, torRoute: torRoute)
        let path = directory.appendingPathComponent("profile").path
        let fd = open(path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw MihomoPreflightError.configurationRejected }
        let input = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? input.close() }
        guard unlink(path) == 0 else { throw MihomoPreflightError.configurationRejected }
        try input.write(contentsOf: data)
        try input.seek(toOffset: 0)
        try Task.checkCancellation()
        try await check(workerURL, ["--check-profile", binary.path], in: directory, input: input)
    }

    static var workerURL: URL {
        let bundle = Bundle(for: WorkerLifetime.self)
        if bundle.bundleURL.pathExtension == "xctest" {
            return bundle.bundleURL.deletingLastPathComponent().appendingPathComponent("HideTUNWorker")
        }
        return Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/HideTUNWorker")
    }

    static func validateProfile(binary: URL, vpn: MihomoVPNConfiguration?, dns: ProtectedDNS?,
                                tunnel: TunnelSettings,
                                startPreparedProfile: Bool = false,
                                verifyPreparedDNS: Bool = false,
                                lookup: (String) async throws -> TransportRoute = TransportRoute.lookup) async throws -> FilterCheck {
        func checkLifecycle() async throws {
            try await check(workerURL, ["--verify-local-handoff", binary.path],
                            in: FileManager.default.temporaryDirectory, timeout: .seconds(12))
        }
        guard let vpn else {
            try await validate(binary: binary, protectedDNS: dns, tunnel: tunnel)
            try await checkLifecycle()
            return try await validateFilter(vpn: nil)
        }
        return try await vpn.withObservedRoutes(lookup: lookup) { bound in
            try await validate(binary: binary, vpn: bound, protectedDNS: dns, tunnel: tunnel)
            let filter = try await validateFilter(vpn: bound)
            if startPreparedProfile, case .numeric(let uplink) = filter, tunnel.stack == .gvisor {
                let request = try TunnelRequest(uplink: uplink, mtu: tunnel.mtu.rawValue,
                                                endpoints: bound.filterEndpoints())
                // Only a guarded system session should start the recurring health checks.
                var startup = bound
                var startupDNS = dns
                if bound.fallback != nil {
                    startup.fallback = nil
                    if let dns {
                        let primary = bound.candidates.route(for: .tcp, verified: bound.verified)
                        startupDNS = try ProtectedDNS(address: dns.address, outbound: primary.outbound)
                    }
                }
                let data = try configuration(vpn: startup, protectedDNS: startupDNS, tunnel: tunnel)
                if verifyPreparedDNS, startupDNS != nil {
                    // Probe the same resolver IP and native input packet used by the real system profile.
                    // The primary carrier was already validated; the recurring fallback probes start only under the guard.
                    let target = try UDPEchoTarget(host: SystemDNSPolicy.address, port: 53, mode: .dns)
                    do {
                        guard try await UDPReachability.packetExchange(engine: binary, profile: data, target: target) else {
                            throw VPNProfileCheck.Failure.preparedDNSUnavailable
                        }
                    } catch {
                        try Task.checkCancellation()
                        throw VPNProfileCheck.Failure.preparedDNSUnavailable
                    }
                }
                try await NativePacketEngine.runProfile(worker: workerURL, binary: binary, profile: data,
                                                        request: request, system: false) { _ in false }
            } else {
                try await checkLifecycle()
            }
            return filter
        }
    }

    enum FilterCheck: Equatable {
        case blocked, numeric(String), hostname

        var description: String {
            switch self {
            case .blocked: "PF accepted the blocking rules."
            case .numeric(let name): "PF accepted all three rule sets using \(name) and a sample tunnel."
            case .hostname: "PF checked blocking only. Server names need a verified IP address."
            }
        }
    }

    static func validateFilter(vpn: MihomoVPNConfiguration?) async throws -> FilterCheck {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("Hide-PF-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("anchor.conf")
        func validatePhase(_ phase: PacketFilterPolicy.Phase, endpoints: Set<PacketFilterPolicy.Endpoint>) async throws {
            try Task.checkCancellation()
            let rules = try PacketFilterPolicy.render(phase, uplink: vpn?.transportInterface ?? "", uid: geteuid(), endpoints: endpoints)
            try Data(rules.utf8).write(to: file)
            try await check(URL(fileURLWithPath: "/sbin/pfctl"),
                            ["-n", "-a", "org.hideclient.check", "-f", file.path], in: directory)
        }
        try await validatePhase(.blocked, endpoints: [])
        guard let vpn else { return .blocked }
        let endpoints: Set<PacketFilterPolicy.Endpoint>
        do { endpoints = try vpn.filterEndpoints() }
        catch PacketFilterPolicy.Failure.requiresNumericAddress { return .hostname }
        guard let uplink = vpn.transportInterface else { throw TransportRoute.Failure.unavailable }
        try await validatePhase(.starting, endpoints: endpoints)
        try await validatePhase(.connected(tunnel: uplink == "utun999" ? "utun998" : "utun999"), endpoints: endpoints)
        return .numeric(uplink)
    }

    private static func check(_ executable: URL, _ arguments: [String], in directory: URL,
                              input: FileHandle? = nil, timeout: Duration = .seconds(5)) async throws {
        let worker = WorkerLifetime()
        try await worker.start(executable: executable, arguments: arguments,
                               directory: directory, output: .nullDevice, input: input ?? .nullDevice)
        do {
            let clock = ContinuousClock()
            let deadline = clock.now.advanced(by: timeout)
            while await worker.isRunning {
                if clock.now >= deadline { throw MihomoPreflightError.timedOut }
                try await clock.sleep(for: .milliseconds(50))
            }
            try Task.checkCancellation()
            if input != nil, await worker.terminationStatus == EX_DATAERR {
                throw MihomoPreflightError.unverifiedBinary
            }
            guard await worker.terminationStatus == 0 else { throw MihomoPreflightError.configurationRejected }
            try await worker.stop()
        } catch {
            try await worker.stop()
            throw error
        }
    }
}
