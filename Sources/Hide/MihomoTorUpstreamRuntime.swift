import Darwin
import Foundation

/// A temporary SOCKS listener used only for the Tor entry connection.
actor MihomoTorUpstreamRuntime {
    nonisolated let port: UInt16
    nonisolated let username = UUID().uuidString
    nonisolated let password = UUID().uuidString
    private let node: ImportedNode
    private var session: Session?

    private struct Session {
        let process: Process
        let directory: URL
        let log: URL
    }

    init(port: UInt16, candidates: VPNCandidates, verified: VerifiedVPNTransports) throws {
        guard port >= 1024 else { throw MihomoTorUpstreamError.invalidPort }
        guard case .server(let node) = candidates.route(for: .tcp, verified: verified) else {
            throw MihomoTorUpstreamError.noVerifiedVPN
        }
        self.port = port
        self.node = node
    }

    /// The probe listener never implies a verified or system-protected connection.
    init(probeNode: ImportedNode, port: UInt16) throws {
        guard port >= 1024 else { throw MihomoTorUpstreamError.invalidPort }
        self.port = port
        node = probeNode
    }

    deinit {
        if let session { try? Self.cleanUp(session) }
    }

    var isRunning: Bool { session?.process.isRunning == true }

    func configuration() throws -> Data {
        let name = VPNSelection.server(node).outbound
        return try JSONSerialization.data(withJSONObject: [
            "mode": "rule",
            "allow-lan": false,
            "listeners": [[
                "name": "Hide-Tor-Entry", "type": "socks", "listen": "127.0.0.1",
                "port": Int(port), "udp": false, "users": [["username": username, "password": password]]
            ]],
            "log-level": "info",
            "proxies": [node.config(named: name)],
            "rules": ["NETWORK,tcp,\(name)", "MATCH,REJECT"]
        ], options: [.sortedKeys, .withoutEscapingSlashes])
    }

    func launch(binary: URL) async throws {
        guard session == nil else { throw MihomoTorUpstreamError.alreadyRunning }
        try Task.checkCancellation()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("Hide-Mihomo-Tor-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        let process = Process()
        let log = directory.appendingPathComponent("engine.log")
        do {
            let executable = try PinnedMihomo.stage(binary: binary, in: directory)
            let config = directory.appendingPathComponent("config.json")
            try configuration().write(to: config)
            try Data().write(to: log)
            let output = try FileHandle(forWritingTo: log)
            defer { try? output.close() }
            process.executableURL = executable
            process.arguments = ["-d", directory.path, "-f", config.path]
            process.environment = ["PATH": "/usr/bin:/bin"]
            process.currentDirectoryURL = directory
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = output
            process.standardError = output
            try Task.checkCancellation()
            try process.run()
        } catch {
            try? FileManager.default.removeItem(at: directory)
            throw error
        }

        session = Session(process: process, directory: directory, log: log)
        do {
            try await waitForListener(process: process, log: log)
        } catch {
            if session?.process === process { try stop() }
            throw error
        }
    }

    func stop() throws {
        guard let session else { return }
        try Self.cleanUp(session)
        self.session = nil
    }

    private func waitForListener(process: Process, log: URL) async throws {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: .seconds(5))
        while clock.now < deadline {
            try Task.checkCancellation()
            guard session?.process === process, process.isRunning else { throw MihomoTorUpstreamError.processExited }
            let handle = try FileHandle(forReadingFrom: log)
            let data: Data
            do {
                defer { try? handle.close() }
                data = try handle.read(upToCount: 65_536) ?? Data()
            }
            if String(decoding: data, as: UTF8.self).split(separator: "\n").contains(where: {
                $0.contains("Hide-Tor-Entry") && $0.contains("127.0.0.1:\(port)\"") && $0.contains("listening")
            }) {
                return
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
            process.waitUntilExit()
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
