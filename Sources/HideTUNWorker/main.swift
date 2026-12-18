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

func supervise() throws {
    var args = Array(CommandLine.arguments.dropFirst())
    let ownsEngine = args.first == "--lease-owner"
    if ownsEngine { args.removeFirst() }
    let offline = args.first == "--offline"
    let profile = args.first == "--check-profile"
    let check = profile || args.first == "--check"
    if profile && (ownsEngine || args.count != 2) { throw WorkerFailure.invalidRequest }
    let engine: URL
    var scope: PacketScope?
    var skipIPv6Check = false
    if offline || check {
        guard geteuid() != 0, args.count >= 2 else { throw WorkerFailure.invalidRequest }
        engine = URL(fileURLWithPath: args[1])
        if args.count > 2 {
            guard check else { throw WorkerFailure.invalidRequest }
            scope = try PacketScope(Array(args.dropFirst(2)))
        }
    } else {
        guard geteuid() == 0 else { throw WorkerFailure.invalidRequest }
        skipIPv6Check = args.last == "--skip-system-ipv6-check"
        let request = skipIPv6Check ? Array(args.dropLast()) : args
        if request != ["--interface-only"] { scope = try PacketScope(request) }
        engine = URL(fileURLWithPath: "/Library/PrivilegedHelperTools/org.hideclient.lab/mihomo")
    }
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
    var settings: [String: Any] = [
        "mode": "rule", "log-level": "silent", "ipv6": true, "allow-lan": false,
        "dns": ["enable": false, "fake-ip-range": "198.18.25.1/16"],
        "tun": ["enable": !offline, "auto-route": false, "auto-detect-interface": false,
                "dns-mode": "disabled", "stack": "gvisor", "mtu": 1380,
                "inet6-address": ["fd7d:25ca:3510:90::1/126"]],
        "rules": ["MATCH,REJECT"]
    ]
    try scope?.apply(to: &settings)
    let data = try input ?? JSONSerialization.data(withJSONObject: settings, options: .withoutEscapingSlashes)
    try data.write(to: config)
    if !check { try scope?.checkRoutes() }
    var client = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
    guard stopping == 0, check || poll(&client, 1, 0) == 0 else { throw WorkerFailure.lostClient }

    let child = Process()
    child.executableURL = executable
    child.currentDirectoryURL = directory
    child.arguments = (check ? ["-t"] : []) + ["-d", directory.path, "-f", config.path]
    var environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": directory.path]
    if skipIPv6Check { environment["SKIP_SYSTEM_IPV6_CHECK"] = "1" }
    child.environment = environment
    child.standardInput = FileHandle.nullDevice
    child.standardOutput = scope != nil && !check ? FileHandle.standardOutput : FileHandle.nullDevice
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
    if check {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while child.isRunning && stopping == 0 && ContinuousClock.now < deadline { usleep(20_000) }
        guard !child.isRunning, child.terminationStatus == 0 else { throw WorkerFailure.engineExited }
        if scope != nil { try FileHandle.standardOutput.write(contentsOf: data) }
        return
    }
    if offline { print("child \(child.processIdentifier)"); fflush(stdout) }
    let deadline = ContinuousClock.now.advanced(by: .seconds(35))
    while stopping == 0 && ContinuousClock.now < deadline {
        guard child.isRunning else { throw WorkerFailure.engineExited }
        if poll(&client, 1, 100) != 0 { return }
    }
}

do {
    switch Array(CommandLine.arguments.dropFirst()) {
    case ["--lend-utun"]: try PacketHandoff.sendNewTunnel()
    case ["--lend-fixture"]: try PacketHandoff.sendFixture()
    case let args where args.count == 2 && ["--verify-handoff", "--verify-local-handoff"].contains(args[0]):
        try await checkHandoff(binary: URL(fileURLWithPath: args[1]), offline: args[0] == "--verify-local-handoff")
    default: try supervise()
    }
} catch WorkerFailure.unverifiedProfileEngine {
    exit(EX_DATAERR)
} catch {
    FileHandle.standardError.write(Data("Hide worker rejected the request or could not run the pinned engine.\n".utf8))
    exit(1)
}
