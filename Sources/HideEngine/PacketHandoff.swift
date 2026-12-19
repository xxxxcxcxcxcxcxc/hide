import Darwin
import Foundation
import HideDarwin

package enum PacketHandoff {
    package enum Failure: Error { case invalidChannel, invalidPacketSocket, timeout, senderFailed }

    /// The installed helper creates a new interface only. It never accepts a
    /// profile, interface name or executable path.
    package static func sendNewTunnel(channel: Int32 = STDIN_FILENO, configure: (Int32) throws -> Void = { _ in }) throws {
        let fd = hide_open_utun(channel)
        guard fd >= 0 else { throw Failure.invalidChannel }
        defer { close(fd) }
        try configure(hide_utun_index(fd))
        guard hide_send_packet_fd(channel, fd) == 0 else { throw Failure.senderFailed }
    }

    package static func lendFixture(channel: Int32, marker: Bool = false) throws -> FileHandle {
        var sockets: [Int32] = [-1, -1]
        guard geteuid() != 0, socketpair(AF_UNIX, SOCK_DGRAM, 0, &sockets) == 0 else {
            throw Failure.invalidChannel
        }
        defer { close(sockets[1]) }
        let peer = FileHandle(fileDescriptor: sockets[0], closeOnDealloc: true)
        var byte: UInt8 = 42
        guard !marker || send(sockets[0], &byte, 1, 0) == 1,
              hide_send_packet_fd(channel, sockets[1]) == 0 else { throw Failure.senderFailed }
        return peer
    }

    package static func sendFixture() throws {
        let peer = try lendFixture(channel: STDIN_FILENO, marker: true)
        defer { try? peer.close() }
        var client = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
        guard poll(&client, 1, 3000) > 0 else { throw Failure.timeout }
    }

    package static func receive(channel: Int32, fixture: Bool) throws -> FileHandle {
        let fd = hide_receive_packet_fd(channel)
        guard fd >= 0 else { throw Failure.invalidPacketSocket }
        let socket = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        guard (hide_utun_index(fd) > 0) != fixture else {
            try socket.close()
            throw Failure.invalidPacketSocket
        }
        return socket
    }

    package static func index(_ socket: FileHandle) -> Int32 {
        hide_utun_index(socket.fileDescriptor)
    }

    /// Use the installed helper only after the external launcher authorizes it.
    package static func request(fixtureWorker: URL? = nil, labTargets: [String]? = nil) throws -> FileHandle {
        var pair: [Int32] = [-1, -1]
        guard geteuid() != 0, socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else {
            throw Failure.invalidChannel
        }
        let channel = FileHandle(fileDescriptor: pair[0], closeOnDealloc: true)
        let sender = FileHandle(fileDescriptor: pair[1], closeOnDealloc: true)
        defer { try? channel.close(); try? sender.close() }
        let process = Process()
        process.executableURL = fixtureWorker ?? URL(fileURLWithPath: "/usr/bin/sudo")
        process.arguments = fixtureWorker == nil
            ? ["-n", "/Library/PrivilegedHelperTools/org.hideclient.lab/HideTUNWorker"]
                + (labTargets.map { ["--lend-lab"] + $0 } ?? ["--lend-utun"])
            : ["--lend-fixture"]
        process.standardInput = sender
        process.standardOutput = FileHandle.nullDevice
        process.standardError = labTargets == nil ? FileHandle.nullDevice : FileHandle.standardError
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        try process.run()
        defer { if process.isRunning { process.terminate() } }
        try sender.close()
        var pending = pollfd(fd: pair[0], events: Int16(POLLIN), revents: 0)
        guard poll(&pending, 1, labTargets == nil ? 5000 : 15000) > 0 else { throw Failure.timeout }
        let socket = try receive(channel: pair[0], fixture: fixtureWorker != nil)
        try channel.close()
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        while process.isRunning && ContinuousClock.now < deadline { usleep(10_000) }
        guard !process.isRunning, process.terminationReason == .exit, process.terminationStatus == 0 else {
            try socket.close()
            throw Failure.senderFailed
        }
        return socket
    }
}
