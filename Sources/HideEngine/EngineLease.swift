import Darwin
import Foundation

/// The engine and its owner hold independent leases. Either closing retires
/// exceptions. The guard never receives a profile, a PID or an engine path.
package final class EngineLease {
    package enum Failure: Error { case invalidRequest, lostClient, interfaceUnavailable, activationFailed }
    package let lifetime: Pipe
    private let system: Bool
    private let channel: FileHandle
    private let guardProcess: Process
    private let sharedWorker: Bool

    private init(system: Bool, channel: FileHandle, lifetime: Pipe, guardProcess: Process,
                 sharedWorker: Bool = false) {
        self.system = system
        self.channel = channel
        self.lifetime = lifetime
        self.guardProcess = guardProcess
        self.sharedWorker = sharedWorker
    }

    package convenience init(worker: URL, request: TunnelRequest? = nil, system: Bool = false) throws {
        if system {
            guard let request, request.uplink.hasPrefix("en") else { throw Failure.invalidRequest }
            try SystemHelper.check(worker: worker)
            guard SystemHelper.matches(worker: worker) else { throw SystemHelper.Failure.unavailable }
            try SystemHelper.checkAuthorization()
        }
        let lifetime = Pipe()
        let guardProcess = Process()
        var pair: [Int32] = [-1, -1]
        guard geteuid() != 0, socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else {
            throw Failure.invalidRequest
        }
        let channel = FileHandle(fileDescriptor: pair[0], closeOnDealloc: true)
        let peer = FileHandle(fileDescriptor: pair[1], closeOnDealloc: true)
        defer { try? peer.close() }
        if system {
            guardProcess.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            guardProcess.arguments = ["-n", SystemHelper.path, "--system-profile-guard"]
        } else {
            guardProcess.executableURL = worker
            guardProcess.arguments = [request == nil ? "--offline-engine-guard" : "--offline-profile-guard"]
        }
        guardProcess.standardError = system ? FileHandle.standardError : FileHandle.nullDevice
        guardProcess.standardInput = lifetime.fileHandleForReading
        guardProcess.standardOutput = peer
        guardProcess.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        try guardProcess.run()
        try lifetime.fileHandleForReading.close()
        self.init(system: system, channel: channel, lifetime: lifetime, guardProcess: guardProcess)
        try prepare(request)
    }

    package static func openSystem(worker: URL, request: TunnelRequest) async throws -> EngineLease {
        guard request.uplink.hasPrefix("en") else { throw Failure.invalidRequest }
        try SystemHelper.check(worker: worker)
        if SystemHelper.usesTerminalAuthorization, SystemHelper.matches(worker: worker), (try? SystemHelper.checkAuthorization()) != nil {
            return try EngineLease(worker: worker, request: request, system: true)
        }
        let lifetime = Pipe()
        let (channel, process) = try await SystemHelper.session.request(.profile, worker: worker, lifetime: lifetime)
        let lease = EngineLease(system: true, channel: channel, lifetime: lifetime, guardProcess: process, sharedWorker: true)
        try lease.prepare(request)
        return lease
    }

    private func prepare(_ request: TunnelRequest?) throws {
        var enabled: Int32 = 1
        guard setsockopt(channel.fileDescriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, 4) == 0 else {
            throw Failure.invalidRequest
        }
        if let request {
            do { try request.send(to: channel.fileDescriptor) }
            catch {
                if system { throw startupFailure(.interfaceUnavailable) }
                throw error
            }
        } else {
            try Self.expect(1, on: channel.fileDescriptor)
        }
    }

    package func receiveInterface() throws -> FileHandle {
        do {
            let fd = channel.fileDescriptor
            var pending = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&pending, 1, system ? 40000 : 6000) == 1 else { throw Failure.lostClient }
            // The session worker returns a failure byte instead of a descriptor
            // when setup fails before the tunnel handoff.
            if sharedWorker {
                var value: UInt8 = 0
                if recv(fd, &value, 1, MSG_PEEK | MSG_DONTWAIT) == 1,
                   let failure = SystemHelper.Failure(rawValue: Int32(value)) { throw failure }
            }
            let socket = try PacketHandoff.receive(channel: fd, fixture: !system)
            try Self.expect(1, on: fd)
            return socket
        } catch let failure as SystemHelper.Failure {
            throw failure
        } catch {
            if system { throw startupFailure(.interfaceUnavailable) }
            throw error
        }
    }

    package static func receiveByte(on fd: Int32, timeout: Int32 = 6000) throws -> UInt8 {
        var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        var byte: UInt8 = 0
        guard poll(&event, 1, timeout) == 1, recv(fd, &byte, 1, MSG_DONTWAIT) == 1 else {
            throw Failure.lostClient
        }
        return byte
    }

    package static func expect(_ value: UInt8, on fd: Int32, timeout: Int32 = 6000) throws {
        guard try receiveByte(on: fd, timeout: timeout) == value else { throw Failure.lostClient }
    }

    package func beginPreparation() throws {
        try Self.expect(8, on: channel.fileDescriptor, timeout: 20000)
    }

    package func finishPreparation() throws {
        try Self.notify(9, on: channel.fileDescriptor)
    }

    package func abortPreparation() throws {
        if sharedWorker {
            try? lifetime.fileHandleForWriting.close()
            _ = try Self.receiveByte(on: channel.fileDescriptor, timeout: 5000)
            return
        }
        try? channel.close()
        try? lifetime.fileHandleForWriting.close()
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while guardProcess.isRunning && ContinuousClock.now < deadline { usleep(20_000) }
        guard !guardProcess.isRunning else { throw Failure.lostClient }
    }

    package static func notify(_ value: UInt8, on fd: Int32) throws {
        var byte = value
        guard send(fd, &byte, 1, MSG_DONTWAIT) == 1 else { throw Failure.lostClient }
    }

    package func activate() throws {
        do {
            try Self.notify(2, on: channel.fileDescriptor)
            let reply = try Self.receiveByte(on: channel.fileDescriptor, timeout: system ? 20000 : 6000)
            if sharedWorker, let failure = SystemHelper.Failure(rawValue: Int32(reply)) { throw failure }
            guard reply == 3 else { throw Failure.activationFailed }
        } catch let failure as SystemHelper.Failure {
            throw failure
        } catch {
            if system { throw startupFailure(.activationFailed) }
            throw error
        }
    }

    private func startupFailure(_ fallback: Failure) -> any Error {
        let deadline = ContinuousClock.now.advanced(by: .seconds(1))
        while !sharedWorker && guardProcess.isRunning && ContinuousClock.now < deadline { usleep(10_000) }
        if let status = exitStatus(), let failure = SystemHelper.Failure(rawValue: status) { return failure }
        return fallback
    }

    private func exitStatus() -> Int32? {
        if sharedWorker {
            guard let status = try? Self.receiveByte(on: channel.fileDescriptor, timeout: 2000) else { return nil }
            return Int32(status)
        }
        guard !guardProcess.isRunning, guardProcess.terminationReason == .exit else { return nil }
        return guardProcess.terminationStatus
    }

    package func check() throws {
        var event = pollfd(fd: channel.fileDescriptor, events: Int16(POLLIN), revents: 0)
        guard guardProcess.isRunning, poll(&event, 1, 0) == 0 else { throw Failure.lostClient }
    }

    package func block(engineExited: Bool) throws {
        if !engineExited { try Self.notify(4, on: channel.fileDescriptor) }
        try Self.expect(5, on: channel.fileDescriptor, timeout: system ? 20000 : 6000)
        try waitForExit()
    }

    package func disconnect(hold: Bool = false, stop: () async throws -> Void) async throws {
        let fd = channel.fileDescriptor
        try Self.notify(4, on: fd)
        try Self.expect(5, on: fd, timeout: system ? 20000 : 6000)
        try await stop()
        try Self.notify(hold ? 8 : 6, on: fd)
        try Self.expect(7, on: fd, timeout: system ? 20000 : 6000)
        try waitForExit()
    }

    private func waitForExit() throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        while !sharedWorker && guardProcess.isRunning && ContinuousClock.now < deadline { usleep(10_000) }
        guard exitStatus() == 0 else {
            throw Failure.lostClient
        }
    }

    deinit {
        try? channel.close()
        try? lifetime.fileHandleForWriting.close()
    }
}
