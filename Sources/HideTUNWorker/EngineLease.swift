import Darwin
import Foundation
import HideEngine

/// The engine and its owner hold independent leases. Either closing retires
/// exceptions. The guard never receives a profile, a PID or an engine path.
final class EngineLease {
    let lifetime = Pipe()
    private let channel: FileHandle
    private let guardProcess = Process()

    init(worker: URL) throws {
        var pair: [Int32] = [-1, -1]
        guard geteuid() != 0, socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else {
            throw WorkerFailure.invalidRequest
        }
        channel = FileHandle(fileDescriptor: pair[0], closeOnDealloc: true)
        let peer = FileHandle(fileDescriptor: pair[1], closeOnDealloc: true)
        defer { try? peer.close() }
        guardProcess.executableURL = worker
        guardProcess.arguments = ["--offline-engine-guard"]
        guardProcess.standardInput = lifetime.fileHandleForReading
        guardProcess.standardOutput = peer
        guardProcess.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        try guardProcess.run()
        try lifetime.fileHandleForReading.close()
        try Self.expect(1, on: channel.fileDescriptor)
    }

    static func expect(_ value: UInt8, on fd: Int32) throws {
        var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        var byte: UInt8 = 0
        guard poll(&event, 1, 6000) == 1, recv(fd, &byte, 1, MSG_DONTWAIT) == 1,
              byte == value else { throw WorkerFailure.lostClient }
    }

    static func notify(_ value: UInt8, on fd: Int32) throws {
        var byte = value
        guard send(fd, &byte, 1, MSG_DONTWAIT) == 1 else { throw WorkerFailure.lostClient }
    }

    func activate() throws {
        try Self.notify(2, on: channel.fileDescriptor)
        try Self.expect(3, on: channel.fileDescriptor)
    }

    func check() throws {
        var event = pollfd(fd: channel.fileDescriptor, events: Int16(POLLIN), revents: 0)
        guard guardProcess.isRunning, poll(&event, 1, 0) == 0 else { throw WorkerFailure.lostClient }
    }

    func block(engineExited: Bool) throws {
        if !engineExited { try Self.notify(4, on: channel.fileDescriptor) }
        try Self.expect(5, on: channel.fileDescriptor)
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        while guardProcess.isRunning && ContinuousClock.now < deadline { usleep(10_000) }
        guard !guardProcess.isRunning, guardProcess.terminationReason == .exit, guardProcess.terminationStatus == 0 else {
            throw WorkerFailure.lostClient
        }
    }

    deinit {
        try? channel.close()
        try? lifetime.fileHandleForWriting.close()
    }
}
