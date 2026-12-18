import Darwin
import Foundation
import HideEngine
import Testing

private func withFixture(_ check: (Int32) throws -> Void) throws {
    let binary = Bundle(for: HandoffMarker.self).bundleURL.deletingLastPathComponent()
        .appendingPathComponent("HideTUNWorker")
    var pair: [Int32] = [-1, -1]
    try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
    defer { close(pair[0]) }
    let sender = FileHandle(fileDescriptor: pair[1], closeOnDealloc: true)
    let worker = Process()
    worker.executableURL = binary
    worker.arguments = ["--lend-fixture"]
    worker.standardInput = sender
    try worker.run()
    defer { if worker.isRunning { worker.terminate() }; worker.waitUntilExit() }
    try sender.close()
    var event = pollfd(fd: pair[0], events: Int16(POLLIN), revents: 0)
    try #require(poll(&event, 1, 2000) == 1)
    try check(pair[0])
}

private final class HandoffMarker {}

@Test func handoffRejectsLocalSocketInLiveMode() throws {
    try withFixture { channel in
        #expect(throws: PacketHandoff.Failure.invalidPacketSocket) {
            try PacketHandoff.receive(channel: channel, fixture: false)
        }
    }
}

@Test func receivedPacketDescriptorIsPrivateAndSingleUse() throws {
    try withFixture { channel in
        let socket = try PacketHandoff.receive(channel: channel, fixture: true)
        defer { try? socket.close() }
        let flags = fcntl(socket.fileDescriptor, F_GETFD)
        #expect(flags >= 0 && flags & FD_CLOEXEC != 0)
        #expect(PacketHandoff.index(socket) < 0)
        #expect(throws: PacketHandoff.Failure.invalidPacketSocket) {
            try PacketHandoff.receive(channel: channel, fixture: true)
        }
    }
}

@Test func handoffRejectsBytesWithoutRights() throws {
    var pair: [Int32] = [-1, -1]
    try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
    defer { close(pair[0]); close(pair[1]) }
    var marker: UInt8 = 1
    try #require(send(pair[1], &marker, 1, 0) == 1)
    #expect(throws: PacketHandoff.Failure.invalidPacketSocket) {
        try PacketHandoff.receive(channel: pair[0], fixture: true)
    }
}
