import Darwin
import Foundation
import HideEngine

// The caller owns the write end of stdin. EOF or any byte ends the lease.
enum WorkerFailure: Error { case invalidRequest, lostClient, engineExited, unverifiedProfileEngine }

nonisolated(unsafe) private var stopping: sig_atomic_t = 0

// Keep the engine owner alive long enough to clean up even if the public
// worker is killed. Only this process holds the write end of the second lease.
func relayLease(_ args: [String]) throws {
    guard let executable = Bundle.main.executableURL else { throw WorkerFailure.invalidRequest }
    let lease = Pipe()
    let owner = Process()
    owner.executableURL = executable
    owner.arguments = ["--lease-owner"] + args
    owner.standardInput = lease
    owner.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
    try owner.run()
    var client = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
    while stopping == 0 && owner.isRunning {
        if poll(&client, 1, 100) != 0 { break }
    }
    try lease.fileHandleForWriting.close()
    owner.waitUntilExit()
    guard owner.terminationReason == .exit, owner.terminationStatus == 0 else {
        throw WorkerFailure.engineExited
    }
}

func supervise() async throws {
    var args = Array(CommandLine.arguments.dropFirst())
    let ownsEngine = args.first == "--lease-owner"
    if ownsEngine { args.removeFirst() }
    let offline = args.first == "--offline"
    let profile = args.first == "--check-profile"
    let check = profile || args.first == "--check"
    if profile && (ownsEngine || args.count != 2) { throw WorkerFailure.invalidRequest }
    let lab = args.first == "--run-lab"
    guard geteuid() != 0, args.count >= 2, offline || check || lab else { throw WorkerFailure.invalidRequest }
    let engine = URL(fileURLWithPath: args[1])
    var scope: PacketScope?
    if args.count > 2 {
        guard check || lab else { throw WorkerFailure.invalidRequest }
        if Array(args.dropFirst(2)) != ["--interface-only"] {
            scope = try PacketScope(Array(args.dropFirst(2)))
        }
    } else if lab { throw WorkerFailure.invalidRequest }
    if !check {
        var metadata = stat()
        guard fstat(STDIN_FILENO, &metadata) == 0, metadata.st_mode & S_IFMT == S_IFIFO else {
            throw WorkerFailure.invalidRequest
        }
    }
    signal(SIGTERM) { _ in stopping = 1 }
    signal(SIGINT) { _ in stopping = 1 }
    signal(SIGHUP) { _ in stopping = 1 }
    signal(SIGPIPE, SIG_IGN)
    umask(0o077)
    if !check && !ownsEngine { return try relayLease(args) }
    var settings: [String: Any] = [
        "mode": "rule", "log-level": "silent", "ipv6": true, "allow-lan": false,
        "dns": ["enable": false, "fake-ip-range": "198.18.25.1/16"],
        "tun": ["enable": true, "auto-route": false, "auto-detect-interface": false,
                "file-descriptor": 3, "recvmsgx": false, "sendmsgx": false,
                "dns-mode": "disabled", "stack": "gvisor", "mtu": 1380,
                "inet6-address": ["fd7d:25ca:3510:90::1/126"]],
        "rules": ["MATCH,REJECT"]
    ]
    scope?.apply(to: &settings)
    let data = try JSONSerialization.data(withJSONObject: settings, options: .withoutEscapingSlashes)
    var client = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
    guard stopping == 0, check || poll(&client, 1, 0) == 0 else { throw WorkerFailure.lostClient }

    if !check {
        guard let worker = Bundle.main.executableURL else { throw WorkerFailure.invalidRequest }
        var phase = "interface handoff"
        var ready = false
        defer {
            if lab && !ready {
                FileHandle.standardError.write(Data(("Worker: lab startup stopped at " + phase + ".\n").utf8))
            }
        }
        let socket = try offline ? PacketHandoff.request(fixtureWorker: worker)
            : PacketHandoff.request(labTargets: scope.map { [$0.v4, $0.v6] } ?? [])
        defer { try? socket.close() }
        let lease = try offline ? EngineLease(worker: worker) : nil
        phase = "pinned engine start"
        let core = try NativePacketEngine(binary: engine, profile: data, packetSocket: socket.fileDescriptor,
                                          lifetime: lease?.lifetime.fileHandleForWriting, labDiagnostics: scope != nil)
        try lease?.lifetime.fileHandleForWriting.close()
        phase = "packet reader readiness"
        try await core.waitForReader(fd: socket.fileDescriptor)
        let index = PacketHandoff.index(socket)
        try socket.close()
        phase = "verification of both host routes"
        if let scope {
            try await TransportRoute.verifyTunnel(index: index, ipv4: scope.v4, ipv6: scope.v6)
            guard core.running else { throw WorkerFailure.engineExited }
        }
        try lease?.activate()
        if offline { print("child \(core.processIdentifier)") }
        else { print("Hide packet reader ready \(index)") }
        fflush(stdout)
        ready = true
        let deadline = ContinuousClock.now.advanced(by: .seconds(35))
        var nextRouteCheck = ContinuousClock.now.advanced(by: .milliseconds(500))
        while stopping == 0 && ContinuousClock.now < deadline {
            guard core.running else {
                try lease?.block(engineExited: true)
                throw WorkerFailure.engineExited
            }
            try lease?.check()
            if poll(&client, 1, 100) != 0 { break }
            if let scope, ContinuousClock.now >= nextRouteCheck {
                try await TransportRoute.verifyTunnel(index: index, ipv4: scope.v4, ipv6: scope.v6)
                nextRouteCheck = ContinuousClock.now.advanced(by: .milliseconds(500))
            }
        }
        try lease?.block(engineExited: false)
        try await core.stop()
        return
    }

    let directory = URL(fileURLWithPath: "/private/var/tmp/hide-worker-" + UUID().uuidString)
    let files = FileManager.default
    try files.createDirectory(at: directory, withIntermediateDirectories: false,
                              attributes: [.posixPermissions: 0o700])
    defer { try? files.removeItem(at: directory) }
    let input = profile ? try ProfileInput.read() : nil
    let executable: URL
    do { executable = try PinnedMihomo.stage(binary: engine, in: directory) }
    catch MihomoPreflightError.unverifiedBinary where profile { throw WorkerFailure.unverifiedProfileEngine }
    let config = directory.appendingPathComponent("config.json")
    try (input ?? data).write(to: config)
    let child = Process()
    child.executableURL = executable
    child.currentDirectoryURL = directory
    child.arguments = ["-t", "-d", directory.path, "-f", config.path]
    let environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": directory.path]
    child.environment = environment
    child.standardInput = FileHandle.nullDevice
    child.standardOutput = FileHandle.nullDevice
    child.standardError = FileHandle.nullDevice
    try child.run()
    defer {
        if child.isRunning {
            child.terminate()
            let deadline = ContinuousClock.now.advanced(by: .seconds(2))
            while child.isRunning && ContinuousClock.now < deadline { usleep(20_000) }
            if child.isRunning { _ = kill(child.processIdentifier, SIGKILL) }
        }
        child.waitUntilExit()
    }
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    while child.isRunning && stopping == 0 && ContinuousClock.now < deadline { usleep(20_000) }
    guard !child.isRunning, child.terminationStatus == 0 else { throw WorkerFailure.engineExited }
    if scope != nil { try FileHandle.standardOutput.write(contentsOf: data) }
}

do {
    switch Array(CommandLine.arguments.dropFirst()) {
    case let args where args.count == 3 && ["--guard-lab", "--check-guard"].contains(args[0]):
        try await LabGuard(targets: Array(args.dropFirst()), offline: args[0] == "--check-guard").run()
    case ["--check-system-host"]:
        guard geteuid() != 0 else { throw WorkerFailure.invalidRequest }
        if let warning = try SystemRoutes.read().warning {
            FileHandle.standardError.write(Data((warning + " System launch stopped.\n").utf8))
            exit(1)
        }
    case ["--system-profile-guard"]: try SystemAuthorization.run(.profile)
    case let args where args.count == 3 && args[0] == "--gui-profile-guard":
        guard let uid = uid_t(args[1]) else { throw SystemHelper.Failure.unauthorized }
        try SystemAuthorizationChannel.attachAsRoot(path: args[2], uid: uid)
        try SystemAuthorization.run(.profile, invokingUID: uid)
    case let args where args.count == 2 && args[0] == "--gui-recover-system":
        guard let uid = uid_t(args[1]) else { throw SystemHelper.Failure.unauthorized }
        try SystemAuthorization.run(.recover, invokingUID: uid)
    case ["--recover-system"]: try SystemAuthorization.run(.recover)
    case ["--diagnose-system"]: try SystemAuthorization.run(.diagnose)
    case ["--offline-profile-guard"]: try SystemAnchor.serveProfile(uid: geteuid(), offline: true)
    case ["--offline-engine-guard"]: try SystemAnchor.offlineEngineGuard()
    case ["--check-system-guard"]: try SystemAnchor.check()
    case ["--lend-utun"]: try PacketHandoff.sendNewTunnel()
    case ["--lend-fixture"]: try PacketHandoff.sendFixture()
    case let args where args.count == 2 && ["--verify-handoff", "--verify-local-handoff"].contains(args[0]):
        try await checkHandoff(binary: URL(fileURLWithPath: args[1]), offline: args[0] == "--verify-local-handoff")
    case let args where args.first == "--lend-lab": try LabInterface.lend(Array(args.dropFirst()))
    default: try await supervise()
    }
} catch is TransportRoute.Failure {
    FileHandle.standardError.write(Data("Worker: cannot verify both lab routes on the leased interface.\n".utf8))
    exit(1)
} catch let failure as SystemHelper.Failure {
    FileHandle.standardError.write(Data("Worker: \(failure.message)\n".utf8))
    exit(failure.rawValue)
} catch is SystemGuard.Failure {
    if ["--system-profile-guard", "--gui-profile-guard"].contains(CommandLine.arguments.dropFirst().first ?? "") {
        let failure = SystemHelper.Failure.firewallRuleVerificationFailed
        FileHandle.standardError.write(Data("Worker: \(failure.message)\n".utf8))
        exit(failure.rawValue)
    }
    exit(1)
} catch WorkerFailure.unverifiedProfileEngine {
    exit(EX_DATAERR)
} catch {
    FileHandle.standardError.write(Data("Hide worker rejected the request or could not run the pinned engine.\n".utf8))
    exit(1)
}
