import Darwin
import Foundation

/// Owns one unprivileged Tor process and its private files. The caller supplies a trusted binary.
actor TorDirectRuntime {
    private struct Session {
        let process: Process
        let group: pid_t?
        let directory: URL
        let log: URL
        let socket: URL?
        let control: TorControl?
    }

    private var session: Session?

    deinit {
        if let session { try? Self.cleanUp(session) }
    }

    var socket: URL? { session?.socket }
    var control: TorControl? { session?.control }
    var isRunning: Bool { session?.process.isRunning == true }

    static func runOfflineCheck(binary: URL, upstream: TorSOCKSUpstream? = nil) async throws {
        let runtime = TorDirectRuntime()
        let configuration = TorClientConfiguration(
            bridgePolicy: .off, savedBridges: [], bundledBridges: [], transportExecutable: nil
        )
        try Task.checkCancellation()
        try await runtime.launch(binary: binary, configuration: configuration, upstream: upstream,
                                 listener: false, networkEnabled: false)
        do {
            try await runtime.waitForNotice(
                "[notice] DisableNetwork is set. Tor will not make or accept non-control network connections.",
                timeout: .seconds(3),
                timeoutError: .offlineStartupTimedOut
            )
        } catch {
            try await runtime.stop()
            throw error
        }
        try await runtime.stop()
    }

    static func startBridgeSession(binary: URL, saved: [TorBridge], bundled: [TorBridge],
                                   attemptTimeout: Duration,
                                   networkEnabled: Bool = true) async throws
        -> (runtime: TorDirectRuntime, bridge: TorBridge) {
        try await startBridgeSession(binary: binary, saved: saved, bundled: bundled, upstream: nil,
                                     attemptTimeout: attemptTimeout, networkEnabled: networkEnabled)
    }

    static func startBridgeSessionThroughVPN(binary: URL, saved: [TorBridge], bundled: [TorBridge],
                                             upstream: TorSOCKSUpstream, attemptTimeout: Duration, networkEnabled: Bool = true) async throws
        -> (runtime: TorDirectRuntime, bridge: TorBridge) {
        try await startBridgeSession(binary: binary, saved: saved, bundled: bundled, upstream: upstream,
                                     attemptTimeout: attemptTimeout, networkEnabled: networkEnabled)
    }

    private static func startBridgeSession(binary: URL, saved: [TorBridge], bundled: [TorBridge],
                                           upstream: TorSOCKSUpstream?, attemptTimeout: Duration, networkEnabled: Bool) async throws
        -> (runtime: TorDirectRuntime, bridge: TorBridge) {
        let candidates = try TorBridgeCandidates(saved: saved, bundled: bundled, managedTransportsAvailable: false)
        let runtime = TorDirectRuntime()
        do {
            let bridge = try await candidates.firstBootstrapped { bridge in
                let config = TorClientConfiguration(bridgePolicy: .manual, savedBridges: [bridge],
                                                    bundledBridges: [], transportExecutable: nil)
                try await runtime.launch(binary: binary, configuration: config, upstream: upstream, listener: true,
                                         networkEnabled: networkEnabled)
                do {
                    try await runtime.waitForBootstrap(timeout: attemptTimeout)
                    return true
                } catch TorRuntimeError.bootstrapTimedOut {
                    return false
                } catch TorRuntimeError.processExited {
                    return false
                }
            }
            return (runtime, bridge)
        } catch {
            try await runtime.stop()
            throw error
        }
    }

    func launch(binary: URL, configuration: TorClientConfiguration, listener: Bool,
                networkEnabled: Bool = true) throws {
        try launch(binary: binary, configuration: configuration, upstream: nil, listener: listener,
                   networkEnabled: networkEnabled)
    }

    func launchThroughVPN(binary: URL, configuration: TorClientConfiguration, upstream: TorSOCKSUpstream,
                          listener: Bool, networkEnabled: Bool = true, packetPort: UInt16? = nil) throws {
        try launch(binary: binary, configuration: configuration, upstream: upstream, listener: listener,
                   networkEnabled: networkEnabled, packetPort: packetPort)
    }

    private func launch(binary: URL, configuration: TorClientConfiguration, upstream: TorSOCKSUpstream?,
                        listener: Bool, networkEnabled: Bool, packetPort: UInt16? = nil) throws {
        try Task.checkCancellation()
        if let packetPort {
            guard upstream != nil, listener, packetPort >= 1024, packetPort != upstream?.port else {
                throw TorConfigurationError.proxyLoop
            }
        }
        guard session == nil else { throw TorRuntimeError.alreadyRunning }
        guard binary.isFileURL, FileManager.default.isExecutableFile(atPath: binary.path) else {
            throw TorRuntimeError.invalidBinary
        }

        let directory = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("Hide-Tor-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        do {
            let torrc = directory.appendingPathComponent("torrc")
            let socket = listener ? directory.appendingPathComponent("socks") : nil
            var runtimeConfig = configuration
            var pluginPath: URL?
            if let plugin = configuration.transportExecutable {
                guard plugin == Self.preferredObfs4(tor: binary) || plugin == Self.preferredWebTunnel(tor: binary) else {
                    throw TorRuntimeError.managedTransportRequiresSupervisor
                }
                let link = directory.appendingPathComponent("transport")
                try FileManager.default.createSymbolicLink(at: link, withDestinationURL: plugin)
                pluginPath = link
                runtimeConfig = .init(bridgePolicy: configuration.bridgePolicy, savedBridges: configuration.savedBridges,
                                      bundledBridges: configuration.bundledBridges, transportExecutable: link,
                                      bundledTransport: configuration.bundledTransport)
            }
            let config = try runtimeConfig.render(dataDirectory: directory.appendingPathComponent("data"),
                                                  socksPort: 0, upstream: upstream, socket: socket)
            let plugins = config.split(separator: "\n").filter { $0.hasPrefix("ClientTransportPlugin ") }
            let managed = !plugins.isEmpty
            if managed {
                guard let pluginPath, plugins.count == 1,
                      let names = plugins.first?.split(separator: " "), names.count == 4,
                      names[2] == "exec", names[3] == pluginPath.path,
                      Set(names[1].split(separator: ",")).isSubset(of: ["obfs4", "webtunnel", "meek_lite", "snowflake"]),
                      names[1] == "obfs4" ||
                        configuration.transportExecutable == Self.preferredWebTunnel(tor: binary)
                else { throw TorRuntimeError.managedTransportRequiresSupervisor }
            }
            let packetListener = packetPort.map { "SocksPort 127.0.0.1:\($0)\n" } ?? ""
            let control = listener ? TorControl(socket: directory.appendingPathComponent("control"),
                                                cookie: directory.appendingPathComponent("control.cookie")) : nil
            let controlSettings = control.map {
                "ControlSocket \($0.socket.path)\nCookieAuthentication 1\nCookieAuthFile \($0.cookie.path)\n"
            } ?? ""
            try (config + packetListener + controlSettings + "ControlPort 0\nSafeLogging 1\nLog notice stdout\n")
                .write(to: torrc, atomically: true, encoding: .utf8)
            let log = directory.appendingPathComponent("tor.log")
            try Data().write(to: log)
            let output = try FileHandle(forWritingTo: log)
            defer { try? output.close() }

            let process = Process()
            process.executableURL = binary
            process.arguments = ["--defaults-torrc", "/dev/null", "-f", torrc.path,
                                 "--__OwningControllerProcess", String(getpid())]
            if !networkEnabled { process.arguments?.append(contentsOf: ["--DisableNetwork", "1"]) }
            process.environment = ["HOME": directory.path, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
            process.currentDirectoryURL = directory
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = output
            process.standardError = output
            try process.run()
            let pid = process.processIdentifier
            if managed && (pid <= 1 || getpgid(pid) != pid || pid == getpgrp()) {
                if process.isRunning { process.terminate() }
                throw TorRuntimeError.managedTransportRequiresSupervisor
            }
            session = Session(process: process, group: managed ? pid : nil, directory: directory, log: log, socket: socket, control: control)
        } catch {
            try? FileManager.default.removeItem(at: directory)
            throw error
        }
    }

    /// Bootstrap is a circuit readiness signal. The tunnel owner still has to verify actual egress.
    func waitForBootstrap(timeout: Duration, progress: (@Sendable (Int) async -> Void)? = nil) async throws {
        guard let session, session.socket != nil else { throw TorRuntimeError.bootstrapUnavailable }
        do {
            try await waitForNotice("[notice] Bootstrapped 100% (done): Done", timeout: timeout,
                                    timeoutError: .bootstrapTimedOut, progress: progress)
        } catch {
            if self.session?.process === session.process { try stop() }
            throw error
        }
    }

    nonisolated static func bootstrapPercent(_ text: String) -> Int? {
        for line in text.split(separator: "\n").reversed() {
            guard let marker = line.range(of: "[notice] Bootstrapped "),
                  let end = line[marker.upperBound...].firstIndex(of: "%"),
                  let percent = Int(line[marker.upperBound..<end]), (0...100).contains(percent) else { continue }
            return percent
        }
        return nil
    }

    private func waitForNotice(_ notice: String, timeout: Duration, timeoutError: TorRuntimeError,
                               progress: (@Sendable (Int) async -> Void)? = nil) async throws {
        guard let session else { throw TorRuntimeError.processExited }
        let clock = ContinuousClock()
        var deadline = clock.now.advanced(by: timeout)
        let latest = deadline.advanced(by: .seconds(30))
        let output = try FileHandle(forReadingFrom: session.log)
        defer { try? output.close() }
        var offset: UInt64 = 0
        var lastPercent = -1
        while clock.now < deadline {
            try Task.checkCancellation()
            guard self.session?.process === session.process, session.process.isRunning else {
                throw TorRuntimeError.processExited
            }
            let end = try output.seekToEnd()
            if end > offset {
                // Keep enough overlap for a notice split between two writes.
                let overlap = UInt64(notice.utf8.count)
                try output.seek(toOffset: offset > overlap ? offset - overlap : 0)
                let tail = try output.read(upToCount: 65_536) ?? Data()
                let text = String(decoding: tail, as: UTF8.self)
                if timeoutError == .bootstrapTimedOut, let percent = Self.bootstrapPercent(text), percent > lastPercent {
                    lastPercent = percent
                    if percent >= 50, timeout >= .seconds(30) {
                        deadline = min(latest, max(deadline, clock.now.advanced(by: .seconds(20))))
                    }
                    await progress?(percent)
                }
                if text.contains(notice) { return }
                offset = try output.offset()
            }
            try await clock.sleep(until: min(deadline, clock.now.advanced(by: .milliseconds(100))))
        }
        throw timeoutError
    }

    func stop() throws {
        guard let session else { return }
        try Self.cleanUp(session)
        self.session = nil
    }

    private static func cleanUp(_ session: Session) throws {
        let process = session.process
        if let group = session.group {
            guard group > 1, group != getpgrp() else { throw TorRuntimeError.cleanupFailed }
            if kill(-group, SIGTERM) != 0 && errno != ESRCH { throw TorRuntimeError.cleanupFailed }
        } else if process.isRunning { process.terminate() }
        func alive() -> Bool {
            if process.isRunning { return true }
            guard let group = session.group else { return false }
            return kill(-group, 0) == 0 || errno != ESRCH
        }
        let clock = ContinuousClock()
        let gracefulDeadline = clock.now.advanced(by: .seconds(1))
        while alive(), clock.now < gracefulDeadline { usleep(20_000) }
        if alive() {
            let destination = session.group.map { -$0 } ?? process.processIdentifier
            if kill(destination, SIGKILL) != 0, errno != ESRCH {
                throw TorRuntimeError.cleanupFailed
            }
            let killDeadline = clock.now.advanced(by: .seconds(1))
            while alive(), clock.now < killDeadline { usleep(20_000) }
        }
        guard !alive() else { throw TorRuntimeError.cleanupFailed }
        try FileManager.default.removeItem(at: session.directory)
    }
}

enum TorRuntimeError: Error, Equatable {
    case alreadyRunning
    case invalidBinary
    case managedTransportRequiresSupervisor
    case bootstrapUnavailable
    case processExited
    case bootstrapTimedOut
    case offlineStartupTimedOut
    case cleanupFailed
}

extension TorDirectRuntime {
    static var embeddedAvailable: Bool {
        bundled("tor/tor") != nil && bundled("tor/pluggable_transports/lyrebird") != nil
    }

    static func preferredTor() -> URL? {
        bundled("tor/tor") ?? homebrew("tor")
    }

    static func preferredObfs4(tor: URL? = nil) -> URL? {
        preferredWebTunnel(tor: tor) ?? homebrew("obfs4proxy")
    }

    static func preferredWebTunnel(tor: URL? = nil) -> URL? {
        if let bundled = bundled("tor/pluggable_transports/lyrebird") { return bundled }
        // A trusted Tor Expert Bundle can also be exercised as a unit by tests.
        if let tor, tor.lastPathComponent == "tor", tor.deletingLastPathComponent().lastPathComponent == "tor" {
            let plugin = tor.deletingLastPathComponent().appendingPathComponent("pluggable_transports/lyrebird")
            if FileManager.default.isExecutableFile(atPath: plugin.path) { return plugin }
        }
        return nil
    }

    private static func bundled(_ relativePath: String) -> URL? {
        guard let root = Bundle.main.resourceURL?.appendingPathComponent("Engines/Tor") else { return nil }
        let path = root.appendingPathComponent(relativePath)
        return FileManager.default.isExecutableFile(atPath: path.path) ? path : nil
    }

    private static func homebrew(_ name: String) -> URL? {
        for prefix in ["/opt/homebrew", "/usr/local"] {
            let binary = URL(fileURLWithPath: prefix + "/bin/" + name).resolvingSymlinksInPath()
            if binary.path.hasPrefix(prefix + "/Cellar/" + name + "/"),
               binary.lastPathComponent == name,
               FileManager.default.isExecutableFile(atPath: binary.path) {
                return binary
            }
        }
        return nil
    }
}
