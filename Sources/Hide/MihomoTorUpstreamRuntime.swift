import HideEngine
import AppKit
import Darwin
import Foundation

/// A private SOCKS listener for a Tor entry or an isolated set of VPN checks.
actor MihomoTorUpstreamRuntime {
    nonisolated let port: UInt16
    nonisolated let username = UUID().uuidString
    nonisolated let password = UUID().uuidString
    private let node: ImportedNode?
    private let bridge: PacketFilterPolicy.Endpoint?
    private let directTor: Bool
    private let route: TransportRoute?
    private let udpProbe: UDPEchoTarget?
    private let probeDNS: ProtectedDNS?
    private let scan: [VPNServerHealth.Probe]
    private var session: Session?
    private var scanSockets: [FileHandle] = []

    // Mihomo can retain UDP associations by source address after SOCKS closes.
    // Keep each source port bound until the shared process has stopped.
    func scanDatagramSocket() throws -> FileHandle {
        guard !scan.isEmpty, session != nil else { throw UDPProbeError.failed }
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw UDPProbeError.failed }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        try LocalListenerPort.bindScanClient(fd)
        scanSockets.append(handle)
        return handle
    }

    private struct Session {
        let process: Process
        let directory: URL
        let controller: URL?
        var quitObserver: QuitObserver?
    }

    // NotificationCenter registration and removal are thread-safe. The token
    // stays private and is released with the scan session, even on failure.
    private final class QuitObserver: @unchecked Sendable {
        private let token: NSObjectProtocol
        init(process: Process, directory: URL) {
            token = NotificationCenter.default.addObserver(
                forName: NSApplication.willTerminateNotification, object: nil, queue: nil
            ) { _ in
                if process.isRunning { _ = kill(process.processIdentifier, SIGKILL) }
                try? FileManager.default.removeItem(at: directory)
            }
        }
        deinit { NotificationCenter.default.removeObserver(token) }
    }

    init(port: UInt16, candidates: VPNCandidates, verified: VerifiedVPNTransports) throws {
        guard port >= 1024 else { throw MihomoTorUpstreamError.invalidPort }
        guard case .server(let node) = candidates.route(for: .tcp, verified: verified) else {
            throw MihomoTorUpstreamError.noVerifiedVPN
        }
        self.port = port
        self.node = node
        self.bridge = nil
        self.directTor = false
        self.route = nil
        self.udpProbe = nil
        self.probeDNS = nil
        scan = []
    }

    /// The probe listener never implies a verified or system-protected connection.
    init(probeNode: ImportedNode, port: UInt16, udpProbe: UDPEchoTarget? = nil, route: TransportRoute? = nil,
         probeDNS: ProtectedDNS? = nil) throws {
        guard port >= 1024 else { throw MihomoTorUpstreamError.invalidPort }
        guard udpProbe == nil || probeNode.supportsUDP else { throw MihomoTorUpstreamError.noVerifiedVPN }
        guard probeDNS == nil || (udpProbe == nil && TransportRoute.isNumeric(probeNode.server) &&
              probeDNS?.outbound == VPNSelection.server(probeNode).outbound) else {
            throw MihomoTorUpstreamError.noVerifiedVPN
        }
        self.port = port
        node = probeNode
        bridge = nil
        directTor = false
        self.route = route
        self.udpProbe = udpProbe
        self.probeDNS = probeDNS
        scan = []
    }

    init(scan: [VPNServerHealth.Probe], target: UDPEchoTarget?) throws {
        guard let first = scan.first, Set(scan.map(\.port)).count == scan.count,
              Set(scan.map(\.node.id)).count == scan.count,
              scan.allSatisfy({ TransportRoute.isNumeric($0.node.server) && $0.port >= 1024 &&
                  (!$0.request.udp || ($0.node.supportsUDP && target != nil)) }) else {
            throw MihomoTorUpstreamError.noVerifiedVPN
        }
        self.scan = scan
        port = first.port
        node = nil
        bridge = nil
        directTor = false
        route = nil
        udpProbe = target
        probeDNS = nil
    }

    /// A direct Tor carrier may connect only to one saved numeric bridge.
    init(bridge: PacketFilterPolicy.Endpoint, port: UInt16, route: TransportRoute) throws {
        guard port >= 1024, bridge.carrier == .tcp, route.interface.hasPrefix("en") else {
            throw MihomoTorUpstreamError.invalidPort
        }
        self.port = port
        self.bridge = bridge
        self.directTor = false
        self.node = nil
        self.route = route
        self.udpProbe = nil
        self.probeDNS = nil
        scan = []
    }

    /// The private Tor entry may bootstrap before protection begins. The
    /// running system guard will permit only observed, verified entry relays.
    init(directTorPort port: UInt16, route: TransportRoute) throws {
        guard port >= 1024, route.interface.hasPrefix("en") else { throw MihomoTorUpstreamError.invalidPort }
        self.port = port
        self.node = nil
        self.bridge = nil
        self.directTor = true
        self.route = route
        self.udpProbe = nil
        self.probeDNS = nil
        scan = []
    }

    func observedRelayEndpoints() async -> Set<PacketFilterPolicy.Endpoint> {
        guard directTor, let socket = session?.controller,
              let data = await TrafficSnapshot.connectionData(socket: socket) else { return [] }
        return Self.relayEndpoints(from: data)
    }

    static func relayEndpoints(from data: Data) -> Set<PacketFilterPolicy.Endpoint> {
        guard let report = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let connections = report["connections"] as? [[String: Any]] else { return [] }
        return Set(connections.compactMap { item -> PacketFilterPolicy.Endpoint? in
            guard let chains = item["chains"] as? [String], chains.contains("Hide-Tor-Carrier"),
                  let meta = item["metadata"] as? [String: Any], meta["network"] as? String == "tcp",
                  let host = meta["destinationIP"] as? String,
                  let port = (meta["destinationPort"] as? String).flatMap(Int.init) ?? meta["destinationPort"] as? Int,
                  TransportRoute.isNumeric(host) else { return nil }
            return try? .init(address: host, port: port, carrier: .tcp)
        })
    }

    deinit {
        if let session { try? Self.cleanUp(session) }
    }

    var isRunning: Bool { session?.process.isRunning == true }

    func configuration(controller: URL? = nil) throws -> Data {
        if !scan.isEmpty { return try scanConfiguration() }
        let name: String
        var proxy: [String: Any]
        let rules: [String]
        if let node {
            name = VPNSelection.server(node).outbound
            proxy = node.config(named: name)
            rules = udpProbe.map { target in
                ["AND,((NETWORK,udp),(DST-PORT,\(target.port)),(\(target.rule),no-resolve)),\(name)", "MATCH,REJECT"]
            } ?? ["NETWORK,tcp,\(name)", "MATCH,REJECT"]
        } else if let bridge {
            name = "Hide-Bridge"
            proxy = ["name": name, "type": "direct", "udp": false]
            let cidr = bridge.address.contains(":") ? "IP-CIDR6,\(bridge.address)/128" : "IP-CIDR,\(bridge.address)/32"
            rules = ["AND,((NETWORK,tcp),(DST-PORT,\(bridge.port)),(\(cidr),no-resolve)),\(name)", "MATCH,REJECT"]
        } else if directTor {
            name = "Hide-Tor-Carrier"
            proxy = ["name": name, "type": "direct", "udp": false]
            rules = ["NETWORK,tcp,\(name)", "MATCH,REJECT"]
        } else {
            throw MihomoTorUpstreamError.noVerifiedVPN
        }
        if let route { proxy["interface-name"] = route.interface }
        var profile: [String: Any] = [
            "mode": "rule",
            "allow-lan": false,
            "listeners": [[
                "name": "Hide-Tor-Entry", "type": "socks", "listen": "127.0.0.1",
                "port": Int(port), "udp": udpProbe != nil, "users": [["username": username, "password": password]]
            ]],
            "log-level": "silent",
            "proxies": [proxy],
            "rules": rules
        ]
        if let controller { profile["external-controller-unix"] = controller.path }
        if let probeDNS { profile["dns"] = probeDNS.configuration }
        return try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    private func scanConfiguration() throws -> Data {
        var listeners = [[String: Any]]()
        var proxies = [[String: Any]]()
        var rules = [String]()
        for probe in scan {
            let name = VPNSelection.server(probe.node).outbound
            let listener = "Probe-" + probe.node.id.uuidString
            var proxy = probe.node.config(named: name)
            proxy["interface-name"] = probe.route.interface
            proxies.append(proxy)
            listeners.append([
                "name": listener, "type": "socks", "listen": "127.0.0.1", "port": Int(probe.port),
                "udp": probe.request.udp, "users": [["username": username, "password": password]]
            ])
            if probe.request.tcp {
                rules.append("AND,((IN-NAME,\(listener)),(NETWORK,tcp)),\(name)")
            }
            if probe.request.udp, let target = udpProbe {
                rules.append("AND,((IN-NAME,\(listener)),(NETWORK,udp),(DST-PORT,\(target.port)),(\(target.rule),no-resolve)),\(name)")
            }
        }
        rules.append("MATCH,REJECT")
        let config: [String: Any] = ["mode": "rule", "allow-lan": false, "log-level": "silent",
                                     "listeners": listeners, "proxies": proxies, "rules": rules]
        return try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    func launch(binary: URL) async throws {
        guard session == nil else { throw MihomoTorUpstreamError.alreadyRunning }
        try Task.checkCancellation()
        let base = directTor ? URL(fileURLWithPath: "/private/tmp") : FileManager.default.temporaryDirectory
        let directory = base.appendingPathComponent("Hide-Mihomo-Tor-" + UUID().uuidString)
        let controller = directTor ? directory.appendingPathComponent("control.sock") : nil
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        let process = Process()
        do {
            let executable = try PinnedMihomo.stage(binary: binary, in: directory)
            let config = directory.appendingPathComponent("config.json")
            try configuration(controller: controller).write(to: config)
            process.executableURL = executable
            process.arguments = ["-d", directory.path, "-f", config.path]
            process.environment = ["PATH": "/usr/bin:/bin"]
            process.currentDirectoryURL = directory
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            try Task.checkCancellation()
            try process.run()
        } catch {
            try? FileManager.default.removeItem(at: directory)
            throw error
        }

        session = Session(process: process, directory: directory, controller: controller)
        if !scan.isEmpty {
            session?.quitObserver = QuitObserver(process: process, directory: directory)
        }
        do {
            try await waitForListener(process: process)
        } catch {
            if session?.process === process { try stop() }
            throw error
        }
    }

    func stop() throws {
        guard let session else { return }
        try Self.cleanUp(session)
        self.session = nil
        scanSockets.removeAll()
    }

    private func waitForListener(process: Process) async throws {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: .seconds(5))
        let expected = Set(scan.map { "n127.0.0.1:\($0.port)" })
        while clock.now < deadline {
            try Task.checkCancellation()
            guard session?.process === process, process.isRunning else { throw MihomoTorUpstreamError.processExited }
            // Check ownership, not just whether some other local process bound the port.
            let inspector = Process()
            inspector.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
            inspector.arguments = ["-nP", "-a", "-p", "\(process.processIdentifier)",
                                   expected.isEmpty ? "-iTCP@127.0.0.1:\(port)" : "-iTCP@127.0.0.1", "-sTCP:LISTEN", "-Fn"]
            inspector.standardInput = FileHandle.nullDevice
            // A large subscription can exceed the capacity of an unread pipe.
            guard let directory = session?.directory else { throw MihomoTorUpstreamError.processExited }
            let reportURL = directory.appendingPathComponent("listeners")
            try Data().write(to: reportURL)
            let output = try FileHandle(forWritingTo: reportURL)
            defer { try? output.close() }
            inspector.standardOutput = output
            inspector.standardError = FileHandle.nullDevice
            try inspector.run()
            defer {
                if inspector.isRunning {
                    _ = kill(inspector.processIdentifier, SIGKILL)
                }
            }
            while inspector.isRunning {
                try Task.checkCancellation()
                guard clock.now < deadline, session?.process === process, process.isRunning else {
                    throw MihomoTorUpstreamError.listenerUnavailable
                }
                try await clock.sleep(for: .milliseconds(25))
            }
            if inspector.terminationStatus == 0, process.isRunning {
                let report = try String(contentsOf: reportURL, encoding: .utf8)
                if expected.isSubset(of: report.components(separatedBy: "\n")) { return }
            }
            try await clock.sleep(for: .milliseconds(50))
        }
        throw MihomoTorUpstreamError.listenerUnavailable
    }

    private static func cleanUp(_ session: Session) throws {
        let process = session.process
        if process.isRunning {
            if kill(process.processIdentifier, SIGKILL) != 0, errno != ESRCH {
                throw MihomoTorUpstreamError.cleanupFailed
            }
            // Foundation can keep spinning a worker-thread run loop in
            // waitUntilExit after the child is gone. Never wait indefinitely.
            let deadline = ContinuousClock.now.advanced(by: .seconds(2))
            while process.isRunning && ContinuousClock.now < deadline { usleep(10_000) }
            guard !process.isRunning else { throw MihomoTorUpstreamError.cleanupFailed }
        }
        try FileManager.default.removeItem(at: session.directory)
    }
}

enum MihomoTorUpstreamError: Error, Equatable {
    case invalidPort
    case noVerifiedVPN
    case alreadyRunning
    case processExited
    case listenerUnavailable
    case cleanupFailed
}
