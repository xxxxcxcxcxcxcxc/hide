import Darwin
import Foundation
import HideEngine

/// No routes or interface addresses. Only an unprivileged process handles
/// the binary or starts the packet engine.
func checkHandoff(binary: URL, offline: Bool) async throws {
    guard geteuid() != 0, let worker = Bundle.main.executableURL else { throw WorkerFailure.invalidRequest }
    let socket = try PacketHandoff.request(fixtureWorker: offline ? worker : nil)
    defer { try? socket.close() }
    let fd = socket.fileDescriptor
    let index = PacketHandoff.index(socket)
    if offline {
        var byte: UInt8 = 0
        guard recv(fd, &byte, 1, MSG_DONTWAIT) == 1, byte == 42 else { throw WorkerFailure.invalidRequest }
    } else {
        guard index > 0 else { throw WorkerFailure.invalidRequest }
    }
    let flags = fcntl(fd, F_GETFL)
    guard flags >= 0, flags & O_NONBLOCK == 0 else { throw WorkerFailure.invalidRequest }
    let settings: [String: Any] = [
        "mode": "rule", "allow-lan": false, "ipv6": true,
        "dns": ["enable": false, "fake-ip-range": "198.18.25.1/16"],
        "tun": ["enable": true, "stack": "gvisor", "mtu": 1380],
        "rules": ["MATCH,REJECT"]
    ]
    signal(SIGPIPE, SIG_IGN)
    let lease = try offline ? EngineLease(worker: worker) : nil
    let engine = try NativePacketEngine(binary: binary,
        profile: JSONSerialization.data(withJSONObject: settings), packetSocket: fd,
        lifetime: lease?.lifetime.fileHandleForWriting)
    do {
        try lease?.lifetime.fileHandleForWriting.close()
        try await waitForReader(engine, fd: fd)
        try socket.close()
        try lease?.activate()
        try await Task.sleep(for: .milliseconds(200))
        guard engine.running, offline || interfaceExists(index) else { throw WorkerFailure.engineExited }
        try lease?.check()
    } catch {
        try await engine.stop()
        throw error
    }
    try await engine.stop()
    try lease?.block(engineExited: true)
    if !offline {
        let deadline = ContinuousClock.now.advanced(by: .seconds(4))
        while interfaceExists(index) {
            guard ContinuousClock.now < deadline else { throw WorkerFailure.invalidRequest }
            try await Task.sleep(for: .milliseconds(50))
        }
    }
    print(offline ? "Verified local descriptor handoff to unprivileged Mihomo." :
          "Verified utun handoff and interface removal. No test routes or probes.")
}

private func interfaceExists(_ index: Int32) -> Bool {
    var name = [CChar](repeating: 0, count: Int(IFNAMSIZ))
    return if_indextoname(UInt32(index), &name) != nil
}

func waitForReader(_ engine: NativePacketEngine, fd: Int32) async throws {
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    while true {
        let current = fcntl(fd, F_GETFL)
        guard current >= 0, engine.running, ContinuousClock.now < deadline else {
            throw WorkerFailure.engineExited
        }
        if current & O_NONBLOCK != 0 { break }
        try await Task.sleep(for: .milliseconds(20))
    }
}
