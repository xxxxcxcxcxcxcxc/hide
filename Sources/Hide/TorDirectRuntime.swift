import Darwin
import Foundation

/// Owns one unprivileged Tor process and its private files. The caller supplies a trusted binary.
actor TorDirectRuntime {
    private struct Session {
        let process: Process
        let directory: URL
        let log: URL
        let socksPort: UInt16
    }

    private var session: Session?

    deinit {
        if let session { try? Self.cleanUp(session) }
    }

    var isRunning: Bool { session?.process.isRunning == true }

    static func startBridgeSession(binary: URL, saved: [TorBridge], bundled: [TorBridge],
                                   socksPort: UInt16, attemptTimeout: Duration,
                                   networkEnabled: Bool = true) async throws
        -> (runtime: TorDirectRuntime, bridge: TorBridge) {
        guard socksPort != 0 else { throw TorRuntimeError.bootstrapUnavailable }
        let candidates = try TorBridgeCandidates(saved: saved, bundled: bundled, managedTransportsAvailable: false)
        let runtime = TorDirectRuntime()
        do {
            let bridge = try await candidates.firstBootstrapped { bridge in
                let config = TorClientConfiguration(bridgePolicy: .manual, savedBridges: [bridge],
                                                    bundledBridges: [], transportExecutable: nil)
                try await runtime.launch(binary: binary, configuration: config, socksPort: socksPort,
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

    func launch(binary: URL, configuration: TorClientConfiguration, socksPort: UInt16,
                networkEnabled: Bool = true) throws {
        guard session == nil else { throw TorRuntimeError.alreadyRunning }
        guard binary.isFileURL, FileManager.default.isExecutableFile(atPath: binary.path) else {
            throw TorRuntimeError.invalidBinary
        }

        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("Hide-Tor-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        do {
            let torrc = directory.appendingPathComponent("torrc")
            let config = try configuration.render(dataDirectory: directory.appendingPathComponent("data"),
                                                  socksPort: socksPort)
            // This process owner can guarantee cleanup of Tor itself. Managed transports have
            // child processes and need a launcher that can own their entire process group.
            guard !config.split(separator: "\n").contains(where: { $0.hasPrefix("ClientTransportPlugin ") }) else {
                throw TorRuntimeError.managedTransportRequiresSupervisor
            }
            try (config + "SafeLogging 1\nLog notice stdout\n").write(to: torrc, atomically: true, encoding: .utf8)
            let log = directory.appendingPathComponent("tor.log")
            try Data().write(to: log)
            let output = try FileHandle(forWritingTo: log)
            defer { try? output.close() }

            let process = Process()
            process.executableURL = binary
            process.arguments = ["--defaults-torrc", "/dev/null", "-f", torrc.path]
            if !networkEnabled { process.arguments?.append(contentsOf: ["--DisableNetwork", "1"]) }
            process.currentDirectoryURL = directory
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = output
            process.standardError = output
            try process.run()
            session = Session(process: process, directory: directory, log: log, socksPort: socksPort)
        } catch {
            try? FileManager.default.removeItem(at: directory)
            throw error
        }
    }

    /// Bootstrap is a circuit readiness signal. The tunnel owner still has to verify actual egress.
    func waitForBootstrap(timeout: Duration) async throws {
        guard let session, session.socksPort != 0 else { throw TorRuntimeError.bootstrapUnavailable }
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: timeout)
        do {
            while clock.now < deadline {
                try Task.checkCancellation()
                guard self.session?.process === session.process, session.process.isRunning else {
                    throw TorRuntimeError.processExited
                }
                let output = try FileHandle(forReadingFrom: session.log)
                defer { try? output.close() }
                let end = try output.seekToEnd()
                try output.seek(toOffset: end > 65_536 ? end - 65_536 : 0)
                let tail = try output.read(upToCount: 65_536) ?? Data()
                if String(decoding: tail, as: UTF8.self).contains("[notice] Bootstrapped 100% (done): Done") {
                    return
                }
                try await clock.sleep(until: min(deadline, clock.now.advanced(by: .milliseconds(100))))
            }
            throw TorRuntimeError.bootstrapTimedOut
        } catch {
            if self.session?.process === session.process { try stop() }
            throw error
        }
    }

    func stop() throws {
        guard let session else { return }
        try Self.cleanUp(session)
        self.session = nil
    }

    private static func cleanUp(_ session: Session) throws {
        let process = session.process
        if process.isRunning { process.terminate() }
        let clock = ContinuousClock()
        let gracefulDeadline = clock.now.advanced(by: .seconds(1))
        while process.isRunning, clock.now < gracefulDeadline { usleep(20_000) }
        if process.isRunning {
            if kill(process.processIdentifier, SIGKILL) != 0, errno != ESRCH {
                throw TorRuntimeError.cleanupFailed
            }
            let killDeadline = clock.now.advanced(by: .seconds(1))
            while process.isRunning, clock.now < killDeadline { usleep(20_000) }
        }
        guard !process.isRunning else { throw TorRuntimeError.cleanupFailed }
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
    case cleanupFailed
}
