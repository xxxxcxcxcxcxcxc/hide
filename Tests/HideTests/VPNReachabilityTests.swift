import HideEngine
import Darwin
import Foundation
import Testing
@testable import Hide

@Test func udpProbeConfigurationDoesNotEnableTCPFallback() async throws {
    let node = ImportedNode(name: "UDP fixture", kind: .hysteria2, server: "127.0.0.1", port: 12345,
                            options: ["password": .text("fixture")])
    let runtime = try MihomoTorUpstreamRuntime(probeNode: node, port: 19001, udpProbe: UDPEchoTarget(host: "192.0.2.1", port: 12345))
    let bytes = try await runtime.configuration()
    let config = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
    let rules = try #require(config["rules"] as? [String])
    #expect(rules == ["AND,((NETWORK,udp),(DST-PORT,12345),(IP-CIDR,192.0.2.1/32,no-resolve)),\(VPNSelection.server(node).outbound)", "MATCH,REJECT"])
    let listeners = try #require(config["listeners"] as? [[String: Any]])
    #expect(listeners.first?["udp"] as? Bool == true)
}

@Test func controlledHTTPSRequestThroughSOCKS() async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: directory) }
    let certificate = directory.appendingPathComponent("cert.pem")
    let key = directory.appendingPathComponent("key.pem")
    let openssl = Process()
    openssl.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
    openssl.arguments = ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1,DNS:vpn.test,DNS:v6.test",
                         "-keyout", key.path, "-out", certificate.path]
    openssl.standardOutput = FileHandle.nullDevice
    openssl.standardError = FileHandle.nullDevice
    try openssl.run()
    openssl.waitUntilExit()
    try #require(openssl.terminationStatus == 0)

    let script = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("Fixtures/reachability_proxy.py")
    let fixture = Process()
    let stdin = Pipe()
    let stdout = Pipe()
    fixture.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
    let socketDirectory = URL(fileURLWithPath: "/private/tmp/Hide-Tor-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: socketDirectory, withIntermediateDirectories: false,
                                            attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: socketDirectory) }
    let socket = socketDirectory.appendingPathComponent("socks")
    fixture.arguments = ["-B", script.path, certificate.path, key.path, socket.path]
    fixture.standardInput = stdin
    fixture.standardOutput = stdout
    fixture.standardError = FileHandle.nullDevice
    try fixture.run()
    defer {
        try? stdin.fileHandleForWriting.close()
        if fixture.isRunning { fixture.terminate(); fixture.waitUntilExit() }
    }
    var line = Data()
    while let byte = try stdout.fileHandleForReading.read(upToCount: 1), !byte.isEmpty, byte != Data([10]) {
        line.append(byte)
    }
    let ports = String(decoding: line, as: UTF8.self).split(separator: " ").compactMap { UInt16($0) }
    try #require(ports.count == 2)
    let ok = try #require(URL(string: "https://localhost:\(ports[1])/ok"))
    let redirect = try #require(URL(string: "https://localhost:\(ports[1])/redirect"))
    #expect(try await VPNReachability.request(endpoint: ok, port: ports[0], username: "test", password: "secret",
                                               certificateAuthority: certificate, isRunning: { true }))
    #expect(try await !VPNReachability.request(endpoint: redirect, port: ports[0], username: "test", password: "secret",
                                                certificateAuthority: certificate, isRunning: { true }))
    #expect(try await !VPNReachability.request(endpoint: ok, port: ports[0], username: "test", password: "wrong",
                                                certificateAuthority: certificate, isRunning: { true }))

    let proxyPort = ports[0], targetPort = ports[1]
    let witnesses = ["egress-a", "egress-b", "egress-malformed", "egress-redirect"].map { path in
        EgressTarget(url: URL(string: "https://localhost:\(targetPort)/\(path)")!, region: "Fixture")
    }
    let exits = try await EgressProbe.observe(targets: witnesses) { target in
        try await SubscriptionDownload.request(url: target.url, port: proxyPort, username: "test", password: "secret",
                                               certificateAuthority: certificate, isRunning: { true })
    }
    #expect(exits.map(\.target) == witnesses)
    #expect(exits.map(\.address) == ["8.8.8.8", "2001:4860:4860::8888", nil, nil])
    let denied = try await EgressProbe.observe(targets: witnesses) { target in
        try await SubscriptionDownload.request(url: target.url, port: proxyPort, username: "test", password: "wrong",
                                               certificateAuthority: certificate, isRunning: { true })
    }
    #expect(denied.allSatisfy { $0.address == nil })

    let resolver = try ProtectedDNS(address: "https://127.0.0.1:\(ports[1])/dns-query",
                                    outbound: "Hide-node-" + UUID().uuidString)
    for kind in [ServerDNS.Record.a, .aaaa] {
        let query = try ServerDNS(host: "vpn.test", type: kind, resolver: resolver)
        let answer = try await SubscriptionDownload.request(
            url: query.url, port: ports[0], username: "test", password: "secret",
            certificateAuthority: certificate, dnsMessage: true, isRunning: { true })
        #expect(try query.addresses(answer) == [kind == .a ? "192.0.2.9" : "2001:db8::9"])
    }

    // The proxy rejects vpn.test by name. TLS rejects the documentation IP by address.
    let named = try #require(URL(string: "https://vpn.test:\(ports[1])/ok"))
    #expect(try await VPNReachability.throughTor(named, socket: socket,
        certificateAuthority: certificate, isRunning: { true }))
    if ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil {
        let speedURL = named.deletingLastPathComponent().appendingPathComponent("speed")
        let start = ContinuousClock.now
        let denied = named.deletingLastPathComponent().appendingPathComponent("speed-denied")
        let sample = try await VPNReachability.torDownload(socket: socket, endpoints: [denied, speedURL],
            certificateAuthority: certificate, isRunning: { true })
        #expect(sample.host == "vpn.test")
        #expect(start.duration(to: .now) >= .seconds(9.9))
        #expect(sample.mbps > 0)
        #expect(sample.bytes > 0 && sample.seconds >= 9.9)
    }
    await #expect(throws: VPNReachabilityError.upstreamStopped) {
        try await VPNReachability.throughTor(named, socket: socket, isRunning: { false })
    }
    #expect(try await VPNReachability.request(endpoint: named, port: ports[0], username: "test", password: "secret",
        certificateAuthority: certificate, resolver: resolver, isRunning: { true }))
    if ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil {
        var profile = ConnectionProfile()
        profile.policy = Preset.hybrid.policy
        let plan = TorProfileCheck(profile: profile, bridges: [], tor: URL(fileURLWithPath: "/unused"), endpoint: named)
        let node = ImportedNode(name: "UDP fixture", kind: .hysteria2, server: "192.0.2.14", port: 443, options: [:])
        let result = try await plan.checkTraffic(entry: "Local fixture", candidates: .init(nodes: [node]),
                                                 running: { fixture.isRunning }) {
            try await VPNReachability.throughTor(named, socket: socket, certificateAuthority: certificate,
                                                 isRunning: { fixture.isRunning })
        } udp: { _ in
            try await exerciseUDP(stack: .gvisor)
            return true
        }
        #expect(result.entry == "Local fixture")
        #expect(result.udp == node.name)
    }
    let v6only = try #require(URL(string: "https://v6.test:\(ports[1])/ok"))
    #expect(try await VPNReachability.request(endpoint: v6only, port: ports[0], username: "test", password: "secret",
        certificateAuthority: certificate, resolver: resolver, isRunning: { true }))
    let namedSubscription = try #require(URL(string: "https://vpn.test:\(ports[1])/subscription"))
    let protected = try await SubscriptionDownload.request(url: namedSubscription, port: ports[0],
        username: "test", password: "secret", certificateAuthority: certificate, resolver: resolver, isRunning: { true })
    #expect(try MihomoImport.decode(protected).nodes.count == 1)
    // localhost would succeed if a failed DoH lookup silently retried the original hostname.
    await #expect(throws: SubscriptionDownloadError.failed) {
        try await VPNReachability.request(endpoint: ok, port: ports[0], username: "test", password: "secret",
            certificateAuthority: certificate, resolver: resolver, isRunning: { true })
    }
    let subscription = try #require(URL(string: "https://localhost:\(ports[1])/subscription"))
    await #expect(throws: SubscriptionDownloadError.failed) {
        try await SubscriptionDownload.request(url: subscription, port: ports[0], username: "test", password: "secret",
            certificateAuthority: certificate, resolver: resolver, isRunning: { true })
    }
    let data = try await SubscriptionDownload.request(
        url: subscription, port: ports[0], username: "test", password: "secret",
        certificateAuthority: certificate, isRunning: { true }
    )
    #expect(try MihomoImport.decode(data).nodes.count == 1)
    await #expect(throws: SubscriptionDownloadError.failed) {
        try await SubscriptionDownload.request(url: redirect, port: ports[0], username: "test", password: "secret",
                                               certificateAuthority: certificate, isRunning: { true })
    }
    let opaque = try #require(URL(string: "https://vpn.test:\(ports[1])/OpaqueAb12Cd34"))
    let opaqueResponse = try await SubscriptionDownload.requestResponse(
        url: opaque, port: ports[0], username: "test", password: "secret", certificateAuthority: certificate,
        resolver: resolver, subscription: true, isRunning: { true })
    #expect(try SubscriptionDownload.decode(opaqueResponse.data).nodes.first?.kind == .hysteria2)
    #expect(opaqueResponse.usage?.remaining == 70)
    #expect(opaqueResponse.usage?.expiresAt == Date(timeIntervalSince1970: 2_000_000_000))
    #expect(opaqueResponse.providerRouting?.rules.flatMap(\.entries) == ["blocked.example", "+.work.example"])
    let bound = try #require(URL(string: "https://vpn.test:\(ports[1])/device-bound"))
    let device = try SubscriptionDevice(identifier: String(repeating: "a", count: 32))
    let boundData = try await SubscriptionDownload.request(
        url: bound, port: ports[0], username: "test", password: "secret", certificateAuthority: certificate,
        resolver: resolver, subscription: true, device: device, isRunning: { true })
    #expect(try SubscriptionDownload.decode(boundData).nodes.count == 1)
    let unavailable = try #require(URL(string: "https://localhost:\(ports[1])/unavailable"))
    await #expect(throws: SubscriptionDownloadError.httpStatus(502)) {
        try await SubscriptionDownload.request(url: unavailable, port: ports[0], username: "test", password: "secret",
            certificateAuthority: certificate, subscription: true, isRunning: { true })
    }
    let loop = try #require(URL(string: "https://localhost:\(ports[1])/RedirectLoop"))
    await #expect(throws: SubscriptionDownloadError.failed) {
        try await SubscriptionDownload.request(url: loop, port: ports[0], username: "test", password: "secret",
            certificateAuthority: certificate, subscription: true, isRunning: { true })
    }
    let first = ImportedNode(name: "First", kind: .vless, server: "192.0.2.1", port: 443, options: [:])
    let second = ImportedNode(name: "Second", kind: .vless, server: "192.0.2.2", port: 443, options: [:])
    let pool = VPNCandidates(nodes: [first, second])
    var tried: [UUID] = []
    let fallback = try await pool.firstSuccess(for: .tcp, selected: nil) { node -> Data? in
        tried.append(node.id)
        return try await SubscriptionDownload.request(
            url: subscription, port: ports[0], username: "test",
            password: node.id == first.id ? "wrong" : "secret",
            certificateAuthority: certificate, isRunning: { true })
    }
    #expect(tried == [first.id, second.id])
    #expect(fallback?.node.id == second.id)
    #expect(fallback?.value == data)
    let bulkURL = subscription.deletingLastPathComponent().appendingPathComponent("bulk-subscription")
    let bulk = try await SubscriptionDownload.request(
        url: bulkURL, port: ports[0], username: "test", password: "secret",
        certificateAuthority: certificate, subscription: true, isRunning: { true })
    #expect(bulk.count > 3 * 1024 * 1024)
    #expect(try SubscriptionDownload.decode(bulk).nodes.first?.name == "sample")
    let large = try #require(URL(string: "https://localhost:\(ports[1])/large"))
    await #expect(throws: SubscriptionDownloadError.tooLarge) {
        try await SubscriptionDownload.request(url: large, port: ports[0], username: "test", password: "secret",
                                               certificateAuthority: certificate, isRunning: { true })
    }
}

@Test @MainActor func subscriptionDeviceKeepsItsRegisteredIdentifier() throws {
    let domain = "org.hideclient.tests.subscription." + UUID().uuidString
    let defaults = try #require(UserDefaults(suiteName: domain))
    defer { defaults.removePersistentDomain(forName: domain) }
    let existing = String(repeating: "a", count: 32)
    defaults.set(existing, forKey: "subscriptionDeviceID")
    #expect(try SubscriptionDevice.current(defaults: defaults).identifier == existing)
    #expect(try SubscriptionDevice.current(defaults: defaults).identifier == existing)
}

@Test func opaqueSubscriptionRedirectsRequireSafeHTTPSDestinations() throws {
    let url = try SubscriptionDownload.validatedURL("https://short.example/AbCd14EfGh")
    #expect(try SubscriptionDownload.redirectTarget("/another-token", from: url).absoluteString == "https://short.example/another-token")
    #expect(try SubscriptionDownload.redirectTarget("https://provider.example/sub?token=sample", from: url).host == "provider.example")
    let device = try SubscriptionDevice(identifier: String(repeating: "a", count: 32))
    #expect(throws: SubscriptionDownloadError.deviceRedirect) {
        try SubscriptionDownload.redirectTarget("https://provider.example/sub", from: url, device: device)
    }
    for unsafe in ["http://provider.example/sub", "https://user:pass@provider.example/sub", "https://127.0.0.1/sub", "https://router.local/sub"] {
        #expect(throws: SubscriptionDownloadError.invalidURL) {
            try SubscriptionDownload.redirectTarget(unsafe, from: url)
        }
    }
}

@Test func subscriptionURLRequiresHTTPSWithoutCredentialsOrFragments() throws {
    let url = try SubscriptionDownload.validatedURL("  https://provider.example/config?token=sample  ")
    #expect(url.absoluteString == "https://provider.example/config?token=sample")
    for invalid in ["http://provider.example/", "https://user:pass@provider.example/",
                    "https://provider.example/#fragment", "https://", "https://provider.example/\nheader"] {
        #expect(throws: SubscriptionDownloadError.invalidURL) {
            try SubscriptionDownload.validatedURL(invalid)
        }
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil))
func udpProbeThroughPinnedMihomo() async throws {
    try await exerciseUDP(stack: nil)
    try await exerciseUDP(stack: nil, dropFirst: true)
    try await exerciseUDP(stack: .gvisor)
    try await exerciseUDP(stack: .gvisor, dropFirst: true)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil))
func udpIPv6ThroughPinnedMihomo() async throws {
    try await exerciseUDP(stack: nil, ipv6: true)
    try await exerciseUDP(stack: .gvisor, dropFirst: true, ipv6: true)
}

private func exerciseUDP(stack: TunnelSettings.Stack?, dropFirst: Bool = false, ipv6: Bool = false, dns: Bool = false, dnsPort: Bool = false) async throws {
    let binary = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"])
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: directory) }
    let engine = try PinnedMihomo.stage(binary: URL(fileURLWithPath: binary), in: directory)
    let fixture = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("Fixtures/udp_socks_probe.py")
    let child = Process()
    let output = Pipe()
    child.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
    child.arguments = ["-B", fixture.path] + (dropFirst ? ["--drop-first"] : []) + (ipv6 ? ["--ipv6"] : []) + (dns ? ["--dns"] : []) + (dnsPort ? ["--dns-port"] : [])
    child.standardOutput = output
    try child.run()
    defer { if child.isRunning { child.terminate(); child.waitUntilExit() } }
    var line = Data()
    while let b = try output.fileHandleForReading.read(upToCount: 1), !b.isEmpty, b != Data([10]) { line.append(b) }
    let port = try #require(UInt16(String(decoding: line, as: UTF8.self)))
    let target = try UDPEchoTarget(host: ipv6 ? "2001:db8::1" : "192.0.2.1", port: dnsPort ? 53 : 12345, mode: dns ? .dns : .echo)
    let node = ImportedNode(name: "Fixture", kind: .hysteria2, server: "127.0.0.1", port: Int(port), options: [:])
    let runtime = try MihomoTorUpstreamRuntime(probeNode: node, port: LocalListenerPort.reserve(), udpProbe: target)
    let data = try await runtime.configuration()
    var config = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    config["proxies"] = [["name": VPNSelection.server(node).outbound, "type": "socks5",
                          "server": "127.0.0.1", "port": Int(port), "udp": true,
                          "username": "test", "password": "secret"]]
    if let stack {
        let base = try MihomoNativeTUNPreflight.configuration(tunnel: .init(stack: stack))
        var profile = try #require(JSONSerialization.jsonObject(with: base) as? [String: Any])
        profile["proxies"] = config["proxies"]
        profile["rules"] = config["rules"]
        let data = try JSONSerialization.data(withJSONObject: profile)
        let passed = try await UDPReachability.packetExchange(engine: engine, profile: data, target: target)
        try #require(passed, "Native packet stack \(stack.rawValue), dropped first \(dropFirst)")
        return
    }
    let file = directory.appendingPathComponent("config.json")
    try JSONSerialization.data(withJSONObject: config, options: .withoutEscapingSlashes).write(to: file)
    let worker = WorkerLifetime()
    try await worker.start(executable: engine, arguments: ["-d", directory.path, "-f", file.path],
                           directory: directory, output: .nullDevice)
    do {
        let deadline = ContinuousClock.now.advanced(by: .seconds(4))
        while true {
            try #require(await worker.isRunning)
            do {
                let passed = try await UDPReachability.probe(proxy: runtime.port, username: runtime.username,
                    password: runtime.password, target: target)
                #expect(passed)
                break
            } catch where ContinuousClock.now < deadline {
                try await Task.sleep(for: .milliseconds(100))
            }
        }
        try await worker.stop()
    } catch {
        try await worker.stop()
        throw error
    }
}

@Test func udpProbeCancelsWhileWaitingForSOCKS() async throws {
    let socketFD = socket(AF_INET, SOCK_STREAM, 0)
    try #require(socketFD >= 0)
    defer { close(socketFD) }
    let port = try LocalListenerPort.bindLoopback(socketFD)
    try #require(listen(socketFD, 1) == 0)
    let task = Task {
        try await UDPReachability.probe(proxy: port, username: "test", password: "secret",
            target: UDPEchoTarget(host: "127.0.0.1", port: 12345))
    }
    defer { task.cancel() }
    var listener = pollfd(fd: socketFD, events: Int16(POLLIN), revents: 0)
    // Let the child task reach connect even when other integration tests
    // occupy the cooperative thread pool.
    let deadline = ContinuousClock.now.advanced(by: .milliseconds(1500))
    while poll(&listener, 1, 0) == 0 && ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(10))
    }
    try #require(listener.revents & Int16(POLLIN) != 0)
    task.cancel()
    await #expect(throws: CancellationError.self) { try await task.value }
}

@Test func orderedChecksRespectTransportManualSelectionAndLimit() async throws {
    let nodes = (1...5).map { index in
        ImportedNode(name: "Fixture", kind: .vless, server: "192.0.2.\(index)", port: 443,
                     options: ["udp": .flag(index > 1)])
    }
    let pool = VPNCandidates(nodes: nodes)
    #expect(pool.attempts(for: .udp, selected: nil) == Array(nodes[1...3]))
    #expect(pool.attempts(for: .udp, selected: nodes[0].id).isEmpty)
    #expect(pool.attempts(for: .tcp, selected: UUID()).isEmpty)
    #expect(pool.attempts(for: .tcp, selected: nodes[4].id) == [nodes[4]])
    var tried: [UUID] = []
    let exhausted = try await pool.firstSuccess(for: .tcp, selected: nil) { node -> Bool? in
        tried.append(node.id)
        return nil
    }
    #expect(exhausted == nil)
    #expect(tried == nodes.prefix(3).map(\.id))
    tried = []
    let winner = try await pool.firstSuccess(for: .udp, selected: nil) { node -> Bool? in
        tried.append(node.id)
        if node.id == nodes[1].id { throw UDPProbeError.failed }
        return true
    }
    #expect(winner?.node.id == nodes[2].id)
    #expect(tried == [nodes[1].id, nodes[2].id])
}

@Test func fallbackStopsOnInvalidContentCleanupFailureOrCancellation() async throws {
    let node = ImportedNode(name: "Fixture", kind: .vless, server: "192.0.2.1", port: 443, options: [:])
    let pool = VPNCandidates(nodes: [node, node])
    for failure: any Error in [SubscriptionDownloadError.tooLarge, SubscriptionDownloadError.failed,
                               MihomoTorUpstreamError.cleanupFailed, CancellationError()] {
        var count = 0
        do {
            _ = try await pool.firstSuccess(for: .tcp, selected: nil) { _ -> Bool? in
                count += 1
                throw failure
            }
            Issue.record("Unexpected fallback after a terminal error")
        } catch {
            #expect(count == 1)
        }
    }
}

@Test func cancelledCheckCannotPublishLateSuccess() async throws {
    let node = ImportedNode(name: "Fixture", kind: .vless, server: "192.0.2.1", port: 443, options: [:])
    let task = Task {
        try await VPNCandidates(nodes: [node]).firstSuccess(for: .tcp, selected: nil) { _ -> Bool? in
            withUnsafeCurrentTask { $0?.cancel() }
            return true
        }
    }
    await #expect(throws: CancellationError.self) { try await task.value }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil))
func nativePacketEngineRejectsStreamSocketAndHonorsCancellation() async throws {
    let path = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"])
    let engine = URL(fileURLWithPath: path)
    let target = try UDPEchoTarget(host: "192.0.2.1", port: 12345)
    let profile = try MihomoNativeTUNPreflight.configuration()
    let task = Task {
        try await UDPReachability.packetExchange(engine: engine, profile: profile, target: target)
    }
    try await Task.sleep(for: .milliseconds(150))
    task.cancel()
    await #expect(throws: CancellationError.self) { try await task.value }
    var pair: [Int32] = [-1, -1]
    try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
    defer { close(pair[0]); close(pair[1]) }
    #expect(throws: MihomoPreflightError.configurationRejected) {
        try NativePacketEngine(binary: engine, profile: profile, packetSocket: pair[1])
    }
}

@Test func trafficSnapshotAggregatesOnlyTransportAndRoute() throws {
    let outbound = "Hide-node-8FA00ACF-56A2-42D2-8E90-27720BE0F052"
    let data = Data("""
    {"downloadTotal":128,"uploadTotal":64,"connections":[
      {"metadata":{"network":"tcp","host":"private.example"},"chains":["\(outbound)","Hide-Fallback"]},
      {"metadata":{"network":"udp","host":"private.example"},"chains":["\(outbound)"]},
      {"metadata":{"network":"tcp"},"chains":["Hide-Tor"]},
      {"metadata":{"network":"unknown"},"chains":["unexpected"]}]}
    """.utf8)
    let snapshot = try TrafficSnapshot.decode(data)
    #expect(snapshot.download == 128 && snapshot.upload == 64)
    let vpn = try #require(snapshot.routes.first { $0.outbound == outbound })
    #expect(vpn.tcp == 1 && vpn.udp == 1)
    #expect(snapshot.routes.first { $0.outbound == "Hide-Tor" }?.tcp == 1)
    #expect(snapshot.routes.first { $0.outbound == "Unclassified" }?.other == 1)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil))
func nativePacketEngineExposesPrivateTelemetrySocket() async throws {
    let path = try #require(ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"])
    var pair: [Int32] = [-1, -1]
    try #require(socketpair(AF_UNIX, SOCK_DGRAM, 0, &pair) == 0)
    defer { close(pair[0]); close(pair[1]) }
    let engine = try NativePacketEngine(binary: URL(fileURLWithPath: path),
        profile: MihomoNativeTUNPreflight.configuration(), packetSocket: pair[1], telemetry: true)
    let socket = try #require(engine.controller)
    do {
        var snapshot: TrafficSnapshot?
        for _ in 0..<20 {
            snapshot = await TrafficSnapshot.read(socket: socket)
            if snapshot != nil { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        let result = try #require(snapshot)
        #expect(result.download == 0 && result.upload == 0 && result.routes.isEmpty)
        try await engine.stop()
    } catch {
        try await engine.stop()
        throw error
    }
}


@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_PINNED_MIHOMO"] != nil))
func udpDNSProbeThroughPinnedMihomo() async throws {
    try await exerciseUDP(stack: nil, dns: true)
    try await exerciseUDP(stack: .gvisor, dns: true)
    try await exerciseUDP(stack: .gvisor, ipv6: true, dns: true)
    try await exerciseUDP(stack: .gvisor, dns: true, dnsPort: true)
    try await exerciseUDP(stack: .gvisor, ipv6: true, dns: true, dnsPort: true)
}
