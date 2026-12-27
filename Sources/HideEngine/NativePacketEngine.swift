import Darwin
import Foundation

/// Runs the pinned core as the current user. Interface setup, routes and OS DNS
/// belong to the interface owner, never to this process.
package final class NativePacketEngine {
    private let directory: URL
    package let controller: URL?
    private var pid: pid_t = 0

    package init(binary: URL, profile: Data, packetSocket: Int32, lifetime: FileHandle? = nil,
                 labDiagnostics: Bool = false, telemetry: Bool = false, systemDNS: Bool = false) throws {
        var type: Int32 = 0
        var size = socklen_t(MemoryLayout<Int32>.size)
        guard geteuid() != 0, packetSocket >= 3,
              getsockopt(packetSocket, SOL_SOCKET, SO_TYPE, &type, &size) == 0, type == SOCK_DGRAM else {
            throw MihomoPreflightError.configurationRejected
        }
        let base = telemetry ? URL(fileURLWithPath: "/private/tmp") : FileManager.default.temporaryDirectory
        directory = base.appendingPathComponent("Hide-Packets-" + UUID().uuidString)
        controller = telemetry ? directory.appendingPathComponent("control.sock") : nil
        let data = try Self.configuration(profile: profile, labDiagnostics: labDiagnostics, controller: controller,
                                          systemDNS: systemDNS)
        if systemDNS { try Self.checkDNSPortAvailable() }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        do {
            let core = try PinnedMihomo.stage(binary: binary, in: directory)
            let file = directory.appendingPathComponent("config.json")
            try data.write(to: file)
            try Task.checkCancellation()
            pid = try Self.spawn(core: core, file: file, socket: packetSocket, lifetime: lifetime, diagnostics: labDiagnostics)
        } catch {
            try? FileManager.default.removeItem(at: directory)
            throw error
        }
    }

    /// Both the syntax checker and the packet reader consume this representation.
    package static func configuration(profile: Data, labDiagnostics: Bool = false, controller: URL? = nil,
                                      systemDNS: Bool = false) throws -> Data {
        guard var config = try JSONSerialization.jsonObject(with: profile) as? [String: Any],
              var tun = config["tun"] as? [String: Any], tun["enable"] as? Bool == true,
              let rules = config["rules"] as? [String], rules.last == "MATCH,REJECT",
              !rules.contains(where: { $0.uppercased().contains("DIRECT") }) else {
            throw MihomoPreflightError.configurationRejected
        }
        tun["file-descriptor"] = 3
        tun["auto-route"] = false
        tun["auto-detect-interface"] = false
        tun["dns-mode"] = "disabled"
        if var dns = config["dns"] as? [String: Any], dns["enable"] as? Bool == true {
            tun["dns-hijack"] = ["any:53", "tcp://any:53"]
            if systemDNS {
                dns["listen"] = SystemDNSPolicy.listener
                config["dns"] = dns
            }
        } else {
            guard !systemDNS else { throw MihomoPreflightError.configurationRejected }
            // Mihomo defaults to hijacking UDP/53 when the field is omitted.
            tun["dns-hijack"] = [String]()
        }
        tun["recvmsgx"] = false
        tun["sendmsgx"] = false
        tun.removeValue(forKey: "route-address")
        config["tun"] = tun
        config["log-level"] = labDiagnostics ? "info" : "silent"
        if let controller { config["external-controller-unix"] = controller.path }
        return try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    private static func withDNSAddress<T>(_ operation: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(SystemDNSPolicy.loopbackPort).bigEndian
        address.sin_addr.s_addr = UInt32(INADDR_LOOPBACK).bigEndian
        let length = socklen_t(address.sin_len)
        return withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { operation($0, length) }
        }
    }

    private static func checkDNSPortAvailable() throws {
        for kind in [SOCK_STREAM, SOCK_DGRAM] {
            let fd = socket(AF_INET, kind, 0)
            guard fd >= 0 else { throw MihomoPreflightError.systemDNSUnavailable }
            defer { close(fd) }
            if kind == SOCK_STREAM {
                var reuse: Int32 = 1
                guard setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, 4) == 0 else {
                    throw MihomoPreflightError.systemDNSUnavailable
                }
            }
            guard withDNSAddress({ bind(fd, $0, $1) }) == 0 else {
                throw MihomoPreflightError.systemDNSUnavailable
            }
        }
    }

    private func waitForDNSListener() async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        while running && ContinuousClock.now < deadline {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { throw MihomoPreflightError.systemDNSUnavailable }
            guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
                close(fd)
                throw MihomoPreflightError.systemDNSUnavailable
            }
            var connected = Self.withDNSAddress { connect(fd, $0, $1) } == 0
            if !connected && errno == EINPROGRESS {
                var event = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                var error: Int32 = -1
                var size = socklen_t(MemoryLayout<Int32>.size)
                connected = poll(&event, 1, 100) == 1 &&
                    getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == 0
            }
            close(fd)
            if connected { return }
            try await Task.sleep(for: .milliseconds(50))
        }
        throw MihomoPreflightError.systemDNSUnavailable
    }

    private static func spawn(core: URL, file: URL, socket: Int32, lifetime: FileHandle?, diagnostics: Bool) throws -> pid_t {
        func check(_ code: Int32) throws {
            if code != 0 { throw MihomoPreflightError.configurationRejected }
        }
        var actions: posix_spawn_file_actions_t?
        var attributes: posix_spawnattr_t?
        try check(posix_spawn_file_actions_init(&actions))
        defer { posix_spawn_file_actions_destroy(&actions) }
        try check(posix_spawnattr_init(&attributes))
        defer { posix_spawnattr_destroy(&attributes) }
        try check(posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)))
        for fd in 0...2 {
            if diagnostics && fd != STDIN_FILENO {
                try check(posix_spawn_file_actions_addinherit_np(&actions, Int32(fd)))
                continue
            }
            try check(posix_spawn_file_actions_addopen(&actions, Int32(fd), "/dev/null", O_RDWR, 0))
        }
        // SCM_RIGHTS can return 3 itself. A self-dup may leave FD_CLOEXEC
        // set on Darwin. Duplicate away from both reserved destinations.
        let source = fcntl(socket, F_DUPFD_CLOEXEC, 5)
        guard source >= 5 else { throw MihomoPreflightError.configurationRejected }
        defer { close(source) }
        try check(posix_spawn_file_actions_adddup2(&actions, source, 3))
        if let lifetime {
            let fd = lifetime.fileDescriptor
            var info = stat()
            guard fd > 3, fd != socket, fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFIFO else {
                throw MihomoPreflightError.configurationRejected
            }
            // fd 4 has no payload. Its last writer disappears with the engine.
            if fd == 4 {
                try check(posix_spawn_file_actions_addinherit_np(&actions, fd))
            } else {
                try check(posix_spawn_file_actions_adddup2(&actions, fd, 4))
            }
        }
        let home = file.deletingLastPathComponent().path
        let arguments = [core.path, "-d", home, "-f", file.path]
        var environment = ["PATH=/usr/bin:/bin", "HOME=" + home]
        if diagnostics { environment.append("SKIP_SYSTEM_IPV6_CHECK=1") }
        let args = arguments.map { $0.withCString { strdup($0) } }
        let env = environment.map { $0.withCString { strdup($0) } }
        defer { (args + env).forEach { free($0) } }
        guard !args.contains(nil), !env.contains(nil) else { throw MihomoPreflightError.configurationRejected }
        var child: pid_t = 0
        try check(posix_spawn(&child, core.path, &actions, &attributes, args + [nil], env + [nil]))
        return child
    }

    package func waitForReader(fd: Int32) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while true {
            let current = fcntl(fd, F_GETFL)
            guard current >= 0, running, ContinuousClock.now < deadline else {
                throw MihomoPreflightError.timedOut
            }
            if current & O_NONBLOCK != 0 { break }
            try await Task.sleep(for: .milliseconds(20))
        }
    }

    package var processIdentifier: pid_t { pid }

    package var running: Bool {
        guard pid > 0 else { return false }
        let result = waitpid(pid, nil, WNOHANG)
        if result == pid || (result < 0 && errno == ECHILD) { pid = 0 }
        return pid > 0
    }

    package func stop() async throws {
        if running {
            kill(pid, SIGTERM)
            let deadline = ContinuousClock.now.advanced(by: .seconds(2))
            while running && ContinuousClock.now < deadline {
                await Task.detached { try? await Task.sleep(for: .milliseconds(20)) }.value
            }
        }
        reap()
        try FileManager.default.removeItem(at: directory)
    }

    private func reap() {
        guard running else { return }
        kill(pid, SIGKILL)
        while waitpid(pid, nil, 0) < 0 && errno == EINTR {}
        pid = 0
    }

    deinit {
        reap()
        try? FileManager.default.removeItem(at: directory)
    }
}

extension NativePacketEngine {
    /// A descriptor from the guard and the engine lifetime pipe share one
    /// session. Keep credentials in the ordinary user process.
    package static func runProfile(worker: URL, binary: URL, profile: Data? = nil, request: TunnelRequest,
                                   system: Bool, holdOnStop: Bool = false,
                                   prepare: (@Sendable () async throws -> Data)? = nil, observe: (@Sendable (TrafficSnapshot?) async -> Void)? = nil,
                                   keepRunning: @Sendable (Int32) async throws -> Bool) async throws {
        try Task.checkCancellation()
        guard request.staged == (prepare != nil), (profile == nil) == request.staged else {
            throw EngineLease.Failure.invalidRequest
        }
        let lease: EngineLease
        if system { lease = try await EngineLease.openSystem(worker: worker, request: request) }
        else { lease = try EngineLease(worker: worker, request: request) }
        let bytes: Data
        if let prepare {
            do {
                try lease.beginPreparation()
                bytes = try await prepare()
                try Task.checkCancellation()
                try lease.finishPreparation()
            } catch {
                try lease.abortPreparation()
                throw error
            }
        } else if let profile {
            bytes = profile
        } else { throw EngineLease.Failure.invalidRequest }
        let socket = try lease.receiveInterface()
        defer { try? socket.close() }
        let core = try NativePacketEngine(binary: binary, profile: bytes, packetSocket: socket.fileDescriptor,
                                          lifetime: lease.lifetime.fileHandleForWriting, telemetry: system && observe != nil,
                                          systemDNS: system)
        do {
            try lease.lifetime.fileHandleForWriting.close()
            let index = PacketHandoff.index(socket)
            try await core.waitForReader(fd: socket.fileDescriptor)
            if system { try await core.waitForDNSListener() }
            try socket.close()
            try lease.activate()
            var nextReport = ContinuousClock.now
            while true {
                try Task.checkCancellation()
                try lease.check()
                guard core.running else { throw EngineLease.Failure.lostClient }
                if system {
                    guard index > 0 else { throw EngineLease.Failure.lostClient }
                    try SystemRoutes.read().verify(index: UInt32(index))
                }
                guard try await keepRunning(index) else { break }
                if let observe, let controller = core.controller, ContinuousClock.now >= nextReport {
                    await observe(TrafficSnapshot.read(socket: controller))
                    nextReport = ContinuousClock.now.advanced(by: .seconds(2))
                }
                try await Task.sleep(for: .milliseconds(300))
            }
            try await lease.disconnect(hold: holdOnStop) { try await core.stop() }
        } catch {
            if core.running { try await core.stop() }
            throw error
        }
        try Task.checkCancellation()
    }
}
