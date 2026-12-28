import Foundation
import Darwin
import HideEngine

/// Fresh, in-memory evidence from isolated VPN probes. No probe permits system traffic.
enum VPNServerHealth {
    struct Request: Sendable {
        let node: ImportedNode
        let tcp: Bool
        let udp: Bool
    }

    /// A completed list scan is evidence for ranking only. The selected
    /// packet routes and current next hops are verified separately.
    struct Recent: Sendable {
        let checks: [Check]
        let engine: URL
        let resolver: CustomDNS
        let settings: ServerScanSettings
        var completed = ContinuousClock.now

        func matches(_ request: Request, now: ContinuousClock.Instant = .now) -> Check? {
            guard completed.duration(to: now) < .seconds(120),
                  let check = checks.first(where: { $0.id == request.node.id }),
                  check.request.node == request.node,
                  !request.tcp || check.request.tcp, !request.udp || check.request.udp else { return nil }
            return check
        }
    }

    struct Probe: Sendable {
        let request: Request
        let node: ImportedNode
        let route: TransportRoute
        let port: UInt16
    }

    struct TCPResult: Sendable, Equatable {
        let milliseconds: Int
        let regionalReplies: Int
        var exits: [EgressObservation] = []
    }

    enum PreparationFailure: String, Sendable {
        case hostname = "Gateway DNS failed"
        case route = "No usable network route"
    }

    struct Check: Sendable {
        let request: Request
        let node: ImportedNode
        let route: TransportRoute?
        let tcp: TCPResult?
        let udpMilliseconds: Int?
        var timedOut = false
        var preparationTime: Duration = .zero
        var preparationFailure: PreparationFailure?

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

    /// Start every eligible probe in parallel mode. Publish
    /// results as each independent candidate completes and retain stable input order.
    static func collect(_ requests: [Request], limit: Int, timeout: Duration?,
                        preparationTimes: [UUID: Duration] = [:],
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
                    guard let timeout else { return (index, try await check(request)) }
                    let remaining = timeout - (preparationTimes[request.node.id] ?? .zero)
                    return (index, try await timedCheck(request, timeout: remaining, check: check))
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

    /// A slow server must never delay the other results.
    private static func timedCheck(_ request: Request, timeout: Duration,
                                   check: @escaping @Sendable (Request) async throws -> Check) async throws -> Check {
        let deadline = ContinuousClock.now.advanced(by: timeout)
        let expired = Check(request: request, node: request.node, route: nil, tcp: nil, udpMilliseconds: nil, timedOut: true)
        guard timeout > .zero else { return expired }
        // A task group waits for every cancelled child at scope exit. Deliver
        // one result even if the losing child is still unwinding a system call.
        let (stream, continuation) = AsyncThrowingStream<Check, Error>.makeStream()
        let work = Task {
            do {
                try Task.checkCancellation()
                continuation.yield(try await check(request))
            } catch { continuation.finish(throwing: error) }
        }
        let timer = Task {
            do { try await ContinuousClock().sleep(until: deadline) }
            catch { return }
            continuation.yield(expired)
        }
        defer {
            continuation.finish()
            work.cancel()
            timer.cancel()
        }
        var iterator = stream.makeAsyncIterator()
        guard let result = try await iterator.next() else { throw CancellationError() }
        try Task.checkCancellation()
        return ContinuousClock.now < deadline ? result : expired
    }

    enum ScanFailure: Error { case insufficientDescriptors }

    // Finder launches can inherit a 256-file soft limit. Each concurrent
    // witness uses three pipes, in addition to the SOCKS and UDP sockets.
    private static func prepareDescriptors(for count: Int, parallel: Bool) throws {
        var limits = rlimit()
        guard getrlimit(RLIMIT_NOFILE, &limits) == 0 else { throw ScanFailure.insufficientDescriptors }
        let needed = rlim_t(128 + count + 17 * (parallel ? count : 1))
        guard limits.rlim_cur < needed else { return }
        guard limits.rlim_max >= needed else { throw ScanFailure.insufficientDescriptors }
        limits.rlim_cur = needed
        guard setrlimit(RLIMIT_NOFILE, &limits) == 0 else { throw ScanFailure.insufficientDescriptors }
    }

    static func scan(candidates: VPNCandidates, policy: Policy, engine: URL, resolver: CustomDNS,
                     endpoint: URL, target: UDPEchoTarget?, settings: ServerScanSettings, allowBootstrap: Bool,
                     splitIDs: Set<UUID> = [], recent: Recent? = nil, isRunning: @escaping @Sendable () async -> Bool = { true },
                     progress: @escaping @Sendable (Check, Int, Int) async -> Void = { _, _, _ in }) async throws -> [Check] {
        try candidates.validate(policy, resolver: resolver, allowNamedSelection: allowBootstrap)
        guard ProtectedDNS.supports(resolver.address) else { throw VPNProfileCheck.Failure.invalidDNS }
        try VPNReachability.validate(endpoint)
        let all = requests(candidates: candidates, policy: policy, splitIDs: splitIDs)
        if all.contains(where: \.udp), target == nil { throw VPNProfileCheck.Failure.noUDP }
        guard Set(all.map(\.node.id)).count == all.count else { throw VPNProfileCheck.Failure.duplicateServer }
        let counter = Progress(total: all.count, report: progress)
        var reused = [UUID: Check]()
        if let recent, recent.engine == engine, recent.resolver == resolver, recent.settings == settings,
           endpoint == VPNReachability.carrierHealthEndpoint, allowBootstrap,
           !policy.udp || target == ProfileCheckInputs.standard.echo {
            for request in all {
                try Task.checkCancellation()
                guard await isRunning() else { throw CancellationError() }
                guard let check = recent.matches(request) else { continue }
                if let route = check.route, (try? await TransportRoute.lookup(check.node.server)) != route { continue }
                reused[check.id] = check
            }
            // A UDP-only success must not suppress a new TCP attempt (or
            // vice versa). Always retry a failed pinned or split route.
            let hasTCP = all.contains { $0.tcp && reused[$0.node.id]?.tcp != nil }
            let hasUDP = all.contains { $0.udp && reused[$0.node.id]?.udpMilliseconds != nil }
            for request in all {
                let id = request.node.id
                guard let check = reused[id] else { continue }
                let split = splitIDs.contains(id)
                if (request.tcp && check.tcp == nil && (!hasTCP || split || candidates.preferences.tcp == id)) ||
                    (request.udp && check.udpMilliseconds == nil && (!hasUDP || split || candidates.preferences.udp == id)) {
                    reused[id] = nil
                }
            }
        }
        let requested = all.filter { reused[$0.node.id] == nil }
        for request in all {
            if let check = reused[request.node.id] { await counter.record(check) }
        }
        if requested.isEmpty { return all.compactMap { reused[$0.node.id] } }
        // A single subscription can still run together. Bound simultaneous
        // listeners across multiple subscriptions to the previous engine budget.
        let batchSize = min(requested.count, MihomoImport.maxEntries)
        try prepareDescriptors(for: batchSize, parallel: settings.mode == .parallel)

        @Sendable func run(_ group: [Request]) async throws -> [Check] {
            try await scanGroup(group, candidates: candidates, engine: engine, resolver: resolver,
                endpoint: endpoint, target: target, settings: settings, allowBootstrap: allowBootstrap,
                isRunning: isRunning, progress: counter)
        }

        for start in stride(from: 0, to: requested.count, by: batchSize) {
            try Task.checkCancellation()
            guard await isRunning() else { throw CancellationError() }
            let batch = Array(requested[start..<min(start + batchSize, requested.count)])
            let numeric = batch.filter { TransportRoute.isNumeric($0.node.server) }
            let named = batch.filter { !TransportRoute.isNumeric($0.node.server) }
            // A slow hostname must not hold back servers with known addresses.
            let checks: [Check]
            if settings.mode == .parallel, !numeric.isEmpty, !named.isEmpty {
                async let direct = run(numeric)
                async let resolved = run(named)
                checks = try await direct + resolved
            } else {
                checks = try await run(batch)
            }
            for check in checks { reused[check.id] = check }
        }
        return all.compactMap { reused[$0.node.id] }
    }

    private actor Progress {
        let total: Int
        let report: @Sendable (Check, Int, Int) async -> Void
        var count = 0

        init(total: Int, report: @escaping @Sendable (Check, Int, Int) async -> Void) {
            self.total = total
            self.report = report
        }

        func record(_ check: Check) async {
            count += 1
            await report(check, count, total)
        }
    }

    private static func scanGroup(_ requested: [Request], candidates: VPNCandidates, engine: URL,
                                  resolver: CustomDNS, endpoint: URL, target: UDPEchoTarget?,
                                  settings: ServerScanSettings, allowBootstrap: Bool,
                                  isRunning: @escaping @Sendable () async -> Bool, progress: Progress) async throws -> [Check] {
        let needsDNS = requested.contains { !TransportRoute.isNumeric($0.node.server) }
        let bootstrap = needsDNS ? try await ServerDNS.startBootstrap(candidates: candidates, engine: engine) : nil
        // A subscription often contains many ports and transports at one host.
        // Resolve that gateway once, then test every node with its own options.
        var seen = Set<String>()
        let gateways = requested.filter { seen.insert($0.node.server.lowercased()).inserted }
        let resolved: [Check]
        do {
            resolved = try await collect(gateways, limit: settings.concurrency, timeout: settings.timeout ?? .seconds(60),
                                         isRunning: isRunning) { request in
                let start = ContinuousClock.now
                var node = request.node
                do {
                    if !TransportRoute.isNumeric(node.server) {
                        let address = try await ServerDNS.resolveForConnection(host: node.server, resolver: resolver,
                            candidates: candidates, engine: engine, allowBootstrap: allowBootstrap, bootstrap: bootstrap)
                        node = try node.pinningServer(to: address)
                    }
                    let route = try await TransportRoute.lookup(node.server)
                    guard PacketFilterPolicy.supportsUplink(route.interface) else { throw TransportRoute.Failure.unavailable }
                    return Check(request: request, node: node, route: route, tcp: nil, udpMilliseconds: nil,
                                 preparationTime: start.duration(to: .now))
                } catch {
                    try propagateFatal(error)
                    let failure: PreparationFailure = TransportRoute.isNumeric(node.server) ? .route : .hostname
                    return Check(request: request, node: node, route: nil, tcp: nil, udpMilliseconds: nil,
                                 preparationFailure: failure)
                }
            }
        } catch {
            try await bootstrap?.runtime.stop()
            throw error
        }
        try await bootstrap?.runtime.stop()
        let addresses = Dictionary(uniqueKeysWithValues: resolved.map { ($0.request.node.server.lowercased(), $0) })
        let prepared = try requested.map { request -> Check in
            guard let gateway = addresses[request.node.server.lowercased()] else { throw TransportRoute.Failure.unavailable }
            var node = request.node
            if gateway.route != nil, !TransportRoute.isNumeric(node.server) {
                node = try node.pinningServer(to: gateway.node.server)
            }
            return Check(request: request, node: node, route: gateway.route, tcp: nil, udpMilliseconds: nil,
                         timedOut: gateway.timedOut, preparationTime: gateway.preparationTime,
                         preparationFailure: gateway.preparationFailure)
        }
        var usedPorts = Set<UInt16>()
        let probes = try prepared.compactMap { check -> Probe? in
            guard let route = check.route else { return nil }
            return Probe(request: check.request, node: check.node, route: route, port: try LocalListenerPort.scanPort(used: &usedPorts))
        }
        let byID = Dictionary(uniqueKeysWithValues: probes.map { ($0.node.id, $0) })
        let initial = Dictionary(uniqueKeysWithValues: prepared.map { ($0.id, $0) })
        let runtime = try probes.isEmpty ? nil : MihomoTorUpstreamRuntime(scan: probes, target: target)
        try await runtime?.launch(binary: engine)
        do {
            let results = try await collect(requested, limit: settings.concurrency, timeout: settings.timeout ?? .seconds(60),
                                            preparationTimes: initial.mapValues(\.preparationTime),
                                            isRunning: isRunning, progress: { check, _, _ in await progress.record(check) }) { request in
                guard let runtime, let probe = byID[request.node.id] else {
                    guard let failed = initial[request.node.id] else { throw VPNProfileCheck.Failure.noTCP }
                    return failed
                }
                let budget = (settings.timeout ?? .seconds(60)) - (initial[request.node.id]?.preparationTime ?? .zero)
                let sampleUntil = ContinuousClock.now.advanced(by: budget - .milliseconds(500))
                async let tcp = checkTCP(probe, runtime: runtime, resolver: resolver, endpoint: endpoint, sampleUntil: sampleUntil)
                async let udp = checkUDP(probe, runtime: runtime, target: target)
                let result = try await Check(request: request, node: probe.node, route: probe.route, tcp: tcp, udpMilliseconds: udp)
                guard await runtime.isRunning else { throw MihomoTorUpstreamError.processExited }
                guard try await TransportRoute.lookup(probe.node.server) == probe.route else { throw TransportRoute.Failure.changed }
                return result
            }
            try await runtime?.stop()
            return results
        } catch {
            try await runtime?.stop()
            throw error
        }
    }

    private static func checkUDP(_ probe: Probe, runtime: MihomoTorUpstreamRuntime, target: UDPEchoTarget?) async throws -> Int? {
        guard probe.request.udp, let target else { return nil }
        let started = ContinuousClock.now
        do {
            let datagram = try await runtime.scanDatagramSocket()
            let passed = try await UDPReachability.probe(proxy: probe.port, username: runtime.username,
                                                         password: runtime.password, target: target, datagram: datagram)
            return passed ? milliseconds(since: started) : nil
        } catch {
            try propagateFatal(error)
            return nil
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

    private static func checkTCP(_ probe: Probe, runtime: MihomoTorUpstreamRuntime,
                                 resolver: CustomDNS, endpoint: URL, sampleUntil: ContinuousClock.Instant) async throws -> TCPResult? {
        guard probe.request.tcp else { return nil }
        let protected = try ProtectedDNS(address: resolver.address, outbound: VPNSelection.server(probe.node).outbound)
        do {
            let started = ContinuousClock.now
            let passed = try await VPNReachability.request(endpoint: endpoint, port: probe.port,
                username: runtime.username, password: runtime.password, resolver: protected, isRunning: { await runtime.isRunning })
            let duration = milliseconds(since: started)
            guard passed else { return nil }
            let replies = try await EgressProbe.regional { target in
                let remaining = ContinuousClock.now.duration(to: sampleUntil)
                guard remaining > .zero else { throw VPNReachabilityError.upstreamStopped }
                return try await withThrowingTaskGroup(of: Data?.self) { group in
                    group.addTask { try await SubscriptionDownload.request(url: target.url, port: probe.port,
                        username: runtime.username, password: runtime.password, resolver: protected,
                        isRunning: { await runtime.isRunning }) }
                    group.addTask { try await Task.sleep(for: min(remaining, .seconds(4))); return nil }
                    defer { group.cancelAll() }
                    guard let next = try await group.next(), let data = next else { throw VPNReachabilityError.upstreamStopped }
                    return data
                }
            }
            return TCPResult(milliseconds: duration, regionalReplies: replies.filter { $0.address != nil }.count, exits: replies)
        } catch {
            try propagateFatal(error)
            return nil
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
