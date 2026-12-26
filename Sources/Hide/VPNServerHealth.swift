import Foundation
import HideEngine

/// Fresh, in-memory evidence from isolated VPN probes. No probe permits system traffic.
enum VPNServerHealth {
    struct Request: Sendable {
        let node: ImportedNode
        let tcp: Bool
        let udp: Bool
    }

    struct TCPResult: Sendable, Equatable {
        let milliseconds: Int
        let regionalReplies: Int
    }

    struct Check: Sendable {
        let request: Request
        let node: ImportedNode
        let route: TransportRoute?
        let tcp: TCPResult?
        let udpMilliseconds: Int?

        var id: UUID { node.id }
        var reachable: Bool { tcp != nil || udpMilliseconds != nil }
    }

    /// Request only the protocols a profile can use; an explicit list check supplies
    /// all candidates with Auto preferences to exercise both supported transports.
    static func requests(candidates: VPNCandidates, policy: Policy, splitIDs: Set<UUID> = []) -> [Request] {
        candidates.nodes.compactMap { node in
            let tcp = policy.tcp != .tor && (candidates.preferences.tcp == nil || candidates.preferences.tcp == node.id || splitIDs.contains(node.id))
            let udp = policy.udp && node.supportsUDP && (candidates.preferences.udp == nil || candidates.preferences.udp == node.id || splitIDs.contains(node.id))
            return tcp || udp ? Request(node: node, tcp: tcp, udp: udp) : nil
        }
    }

    /// Limit processes and sockets even for very large subscriptions. Publish
    /// results as each independent candidate completes and retain stable input order.
    static func collect(_ requests: [Request], limit: Int = 4,
                        isRunning: @escaping @Sendable () async -> Bool = { true },
                        progress: @escaping @Sendable (Check, Int, Int) async -> Void = { _, _, _ in },
                        check: @escaping @Sendable (Request) async throws -> Check) async throws -> [Check] {
        try await withThrowingTaskGroup(of: (Int, Check).self) { group in
            var completed: [(Int, Check)] = []
            var next = 0
            func schedule() {
                guard next < requests.count else { return }
                let index = next
                let request = requests[next]
                next += 1
                group.addTask {
                    try Task.checkCancellation()
                    guard await isRunning() else { throw CancellationError() }
                    return (index, try await check(request))
                }
            }
            for _ in 0..<min(max(1, limit), requests.count) { schedule() }
            while let result = try await group.next() {
                try Task.checkCancellation()
                guard await isRunning() else { throw CancellationError() }
                completed.append(result)
                await progress(result.1, completed.count, requests.count)
                schedule()
            }
            return completed.sorted { $0.0 < $1.0 }.map(\.1)
        }
    }

    static func scan(candidates: VPNCandidates, policy: Policy, engine: URL, resolver: CustomDNS,
                     endpoint: URL, target: UDPEchoTarget?, tunnel: TunnelSettings, allowBootstrap: Bool,
                     splitIDs: Set<UUID> = [], isRunning: @escaping @Sendable () async -> Bool = { true },
                     progress: @escaping @Sendable (Check, Int, Int) async -> Void = { _, _, _ in }) async throws -> [Check] {
        try candidates.validate(policy, resolver: resolver, allowNamedSelection: allowBootstrap)
        guard ProtectedDNS.supports(resolver.address) else { throw VPNProfileCheck.Failure.invalidDNS }
        try VPNReachability.validate(endpoint)
        let requested = requests(candidates: candidates, policy: policy, splitIDs: splitIDs)
        if requested.contains(where: \.udp), target == nil { throw VPNProfileCheck.Failure.noUDP }
        return try await collect(requested, isRunning: isRunning, progress: progress) { request in
            var node = request.node
            let route: TransportRoute
            do {
                if !TransportRoute.isNumeric(node.server) {
                    let address = try await ServerDNS.resolveForConnection(host: node.server, resolver: resolver,
                        candidates: candidates, engine: engine, allowBootstrap: allowBootstrap)
                    node = try node.pinningServer(to: address)
                }
                route = try await TransportRoute.lookup(node.server)
                guard PacketFilterPolicy.supportsUplink(route.interface) else { throw TransportRoute.Failure.unavailable }
            } catch {
                try propagateFatal(error)
                return Check(request: request, node: node, route: nil, tcp: nil, udpMilliseconds: nil)
            }
            try Task.checkCancellation()
            guard await isRunning() else { throw CancellationError() }
            var tcp: TCPResult?
            var udp: Int?
            if request.tcp {
                do {
                    tcp = try await checkTCP(node: node, route: route, engine: engine, resolver: resolver, endpoint: endpoint)
                } catch { try propagateFatal(error) }
            }
            try Task.checkCancellation()
            guard await isRunning() else { throw CancellationError() }
            if request.udp, let target {
                do {
                    let started = ContinuousClock.now
                    if try await UDPReachability.verifyPacket(node: node, engine: engine, target: target, route: route, tunnel: tunnel) {
                        udp = milliseconds(since: started)
                    }
                } catch { try propagateFatal(error) }
            }
            try Task.checkCancellation()
            guard await isRunning() else { throw CancellationError() }
            guard try await TransportRoute.lookup(node.server) == route else { throw TransportRoute.Failure.changed }
            return Check(request: request, node: node, route: route, tcp: tcp, udpMilliseconds: udp)
        }
    }

    private static func propagateFatal(_ error: Error) throws {
        try Task.checkCancellation()
        if error is CancellationError { throw error }
        if case TransportRoute.Failure.changed = error { throw error }
        if case MihomoPreflightError.unverifiedBinary = error { throw error }
    }

    private static func milliseconds(since started: ContinuousClock.Instant) -> Int {
        let elapsed = started.duration(to: .now).components
        return max(1, Int(elapsed.seconds) * 1_000 + Int(elapsed.attoseconds / 1_000_000_000_000_000))
    }

    private static func checkTCP(node: ImportedNode, route: TransportRoute, engine: URL,
                                 resolver: CustomDNS, endpoint: URL) async throws -> TCPResult? {
        let protected = try ProtectedDNS(address: resolver.address, outbound: VPNSelection.server(node).outbound)
        let runtime = try MihomoTorUpstreamRuntime(probeNode: node, port: LocalListenerPort.reserve(), route: route, probeDNS: protected)
        try await runtime.launch(binary: engine)
        do {
            let started = ContinuousClock.now
            let passed = try await VPNReachability.request(endpoint: endpoint, port: runtime.port,
                username: runtime.username, password: runtime.password, resolver: protected, isRunning: { await runtime.isRunning })
            let duration = milliseconds(since: started)
            guard passed else { try await runtime.stop(); return nil }
            // One Russian and one international witness. Reuse the same protected
            // SOCKS path; slow or unreachable witnesses do not invalidate HTTPS.
            let witnesses = [EgressTarget.all[0], EgressTarget.all[2]]
            let replies = try await EgressProbe.observe(targets: witnesses) { target in
                try await withThrowingTaskGroup(of: Data?.self) { group in
                    group.addTask { try await SubscriptionDownload.request(url: target.url, port: runtime.port,
                        username: runtime.username, password: runtime.password, isRunning: { await runtime.isRunning }) }
                    group.addTask { try await Task.sleep(for: .seconds(4)); return nil }
                    defer { group.cancelAll() }
                    guard let next = try await group.next(), let data = next else { throw VPNReachabilityError.upstreamStopped }
                    return data
                }
            }
            try await runtime.stop()
            return TCPResult(milliseconds: duration, regionalReplies: replies.filter { $0.address != nil }.count)
        } catch {
            try await runtime.stop()
            throw error
        }
    }

    static func rankedTCP(_ checks: [Check]) -> [Check] {
        // Stable input order resolves exact score ties. A successful regional
        // check is extra evidence; an unavailable witness never disqualifies TCP.
        checks.enumerated().filter { $0.element.tcp != nil }.sorted { a, b in
            let x = a.element.tcp!, y = b.element.tcp!
            if x.regionalReplies != y.regionalReplies { return x.regionalReplies > y.regionalReplies }
            if x.milliseconds != y.milliseconds { return x.milliseconds < y.milliseconds }
            return a.offset < b.offset
        }.map(\.element)
    }

    static func rankedUDP(_ checks: [Check]) -> [Check] {
        checks.enumerated().filter { $0.element.udpMilliseconds != nil }.sorted { a, b in
            let x = a.element.udpMilliseconds!, y = b.element.udpMilliseconds!
            return x == y ? a.offset < b.offset : x < y
        }.map(\.element)
    }
}
