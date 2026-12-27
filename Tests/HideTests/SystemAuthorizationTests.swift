import Darwin
import Foundation
import HideDarwin
import HideEngine
import Testing

@Test func administratorRendezvousTransfersOnlyTheReadLease() throws {
    let directory = "/private/tmp/Hide-guard-" + UUID().uuidString
    #expect(mkdir(directory, 0o700) == 0)
    let path = directory + "/control.sock"
    defer { _ = unlink(path); _ = rmdir(directory) }
    let listener = hide_listen_guard(path)
    try #require(listener >= 0)
    defer { close(listener) }
    let peer = hide_connect_guard(path)
    try #require(peer >= 0)
    defer { close(peer) }
    let connection = hide_accept_guard(listener, geteuid())
    try #require(connection >= 0)
    defer { close(connection) }
    let lifetime = Pipe()
    #expect(hide_send_pipe_fd(connection, lifetime.fileHandleForWriting.fileDescriptor) == -1)
    #expect(hide_send_pipe_fd(connection, lifetime.fileHandleForReading.fileDescriptor) == 0)
    let received = hide_receive_pipe_fd(peer)
    try #require(received >= 3)
    defer { close(received) }
    try lifetime.fileHandleForReading.close()
    try lifetime.fileHandleForWriting.close()
    var byte: UInt8 = 0
    #expect(read(received, &byte, 1) == 0)
    // A caller cannot receive a second authenticated channel with a different UID.
    let wrong = hide_connect_guard(path)
    try #require(wrong >= 0)
    defer { close(wrong) }
    #expect(hide_accept_guard(listener, geteuid() == 0 ? 1 : 0) == -1)
}

@Test func administratorInstallerUsesBoundedFixedActionsAndValidShellQuoting() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: directory) }
    let worker = directory.appendingPathComponent("worker's \u{24}(sample)")
    try Data("fixture".utf8).write(to: worker)
    let socket = "/private/tmp/Hide-guard-" + UUID().uuidString + "/control.sock"
    let command = try SystemHelper.administratorShell(worker: worker, action: "--gui-session", socket: socket)
    #expect(command.contains("/usr/bin/codesign --verify --strict"))
    #expect(command.contains("worker'\\''s"))
    #expect(command.contains("--gui-session"))
    #expect(throws: SystemHelper.Failure.unauthorized) {
        try SystemHelper.administratorShell(worker: worker, action: "--gui-session")
    }
    #expect(throws: SystemHelper.Failure.unauthorized) {
        try SystemHelper.administratorShell(worker: worker, action: "--gui-diagnose-system", socket: socket)
    }
    #expect(throws: SystemHelper.Failure.unauthorized) {
        try SystemHelper.administratorShell(worker: worker, action: "--arbitrary-command")
    }
    let shell = Process(), input = Pipe()
    shell.executableURL = URL(fileURLWithPath: "/bin/sh")
    shell.arguments = ["-n"]
    shell.standardInput = input
    shell.standardOutput = FileHandle.nullDevice
    shell.standardError = FileHandle.nullDevice
    try shell.run()
    try input.fileHandleForWriting.write(contentsOf: Data(command.utf8))
    try input.fileHandleForWriting.close()
    shell.waitUntilExit()
    #expect(shell.terminationStatus == 0)
}


@Test func oneAuthorizationChannelSupportsIndependentGuardAndRecoveryRequests() throws {
    var pair: [Int32] = [-1, -1]
    try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
    defer { close(pair[0]); close(pair[1]) }
    for action in [SystemAuthorizationChannel.Action.diagnose, .profile, .recover, .profile] {
        let pipe = action == .profile ? Pipe() : nil
        let client = try SystemAuthorizationChannel.request(action, on: pair[0], lifetime: pipe)
        let (received, channel, lease) = try SystemAuthorizationChannel.receive(on: pair[1], uid: geteuid())
        #expect(received == action)
        #expect((lease != nil) == (pipe != nil))
        try EngineLease.notify(0, on: channel.fileDescriptor)
        try EngineLease.expect(0, on: client.fileDescriptor)
        try pipe?.fileHandleForWriting.close()
        if let lease { #expect(try lease.readToEnd() == nil) }
    }
    try EngineLease.notify(255, on: pair[0])
    #expect(throws: SystemHelper.Failure.unauthorized) {
        try SystemAuthorizationChannel.receive(on: pair[1], uid: geteuid())
    }
}
