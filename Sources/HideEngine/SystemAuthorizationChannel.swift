import Darwin
import Foundation
import HideDarwin

/// An administrator-authorized worker connects back to this one private
/// Unix socket. Both peers verify effective UIDs before exchanging a lease.
package final class SystemAuthorizationChannel {
    private static let prefix = "/private/tmp/Hide-guard-"
    private let directory: String
    private let listener: Int32
    package let path: String

    package init() throws {
        directory = Self.prefix + UUID().uuidString
        path = directory + "/control.sock"
        guard geteuid() != 0, mkdir(directory, 0o700) == 0 else { throw SystemHelper.Failure.controlChannelUnavailable }
        listener = hide_listen_guard(path)
        guard listener >= 0 else {
            _ = unlink(path); _ = rmdir(directory)
            throw SystemHelper.Failure.controlChannelUnavailable
        }
    }

    deinit {
        close(listener)
        _ = unlink(path)
        _ = rmdir(directory)
    }

    func accept(command: AdministratorCommand, lifetime: Pipe) async throws -> FileHandle {
        let deadline = ContinuousClock.now.advanced(by: .seconds(180))
        while ContinuousClock.now < deadline {
            try Task.checkCancellation()
            if let status = command.status() {
                if status == -128 { throw SystemHelper.Failure.authorizationCancelled }
                throw SystemHelper.Failure(rawValue: status) ?? .unauthorized
            }
            let fd = hide_accept_guard(listener, 0)
            if fd >= 0 {
                let channel = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                guard hide_send_pipe_fd(fd, lifetime.fileHandleForReading.fileDescriptor) == 0 else {
                    throw SystemHelper.Failure.controlChannelUnavailable
                }
                try lifetime.fileHandleForReading.close()
                return channel
            }
            try await Task.sleep(for: .milliseconds(100))
        }
        throw SystemHelper.Failure.unauthorized
    }

    /// Each operation gets a private response channel. The profile additionally
    /// owns a separate engine lifetime pipe, independent of the app session.
    package enum Action: UInt8 { case diagnose = 1, profile, recover }

    package static func request(_ action: Action, on session: Int32, lifetime: Pipe? = nil) throws -> FileHandle {
        var pair: [Int32] = [-1, -1]
        guard (action == .profile) == (lifetime != nil),
              socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw SystemHelper.Failure.controlChannelUnavailable }
        let channel = FileHandle(fileDescriptor: pair[0], closeOnDealloc: true)
        defer { close(pair[1]) }
        guard fcntl(pair[0], F_SETFD, FD_CLOEXEC) == 0 else { throw SystemHelper.Failure.controlChannelUnavailable }
        try EngineLease.notify(action.rawValue, on: session)
        guard hide_send_guard_fd(session, pair[1]) == 0 else { throw SystemHelper.Failure.controlChannelUnavailable }
        if let lifetime {
            guard hide_send_pipe_fd(session, lifetime.fileHandleForReading.fileDescriptor) == 0 else {
                throw SystemHelper.Failure.controlChannelUnavailable
            }
            try lifetime.fileHandleForReading.close()
        }
        return channel
    }

    package static func receive(on session: Int32, uid: uid_t) throws -> (Action, FileHandle, FileHandle?) {
        guard let action = Action(rawValue: try EngineLease.receiveByte(on: session)) else {
            throw SystemHelper.Failure.unauthorized
        }
        func descriptor(_ receive: (Int32) -> Int32) throws -> FileHandle {
            var event = pollfd(fd: session, events: Int16(POLLIN), revents: 0)
            guard poll(&event, 1, 5000) == 1 else { throw SystemHelper.Failure.controlChannelUnavailable }
            let fd = receive(session)
            guard fd >= 3 else { throw SystemHelper.Failure.controlChannelUnavailable }
            return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        }
        let channel = try descriptor(hide_receive_guard_fd)
        var peer = uid_t.max, group = gid_t.max
        guard getpeereid(channel.fileDescriptor, &peer, &group) == 0, peer == uid else {
            throw SystemHelper.Failure.unauthorized
        }
        let lease = action == .profile ? try descriptor(hide_receive_pipe_fd) : nil
        return (action, channel, lease)
    }

    /// Called only by the installed root worker. It accepts no arbitrary
    /// paths or privileged commands, and reuses the established guard IPC.
    package static func attachAsRoot(path: String, uid: uid_t) throws {
        let suffix = "/control.sock"
        guard geteuid() == 0, uid > 0, uid != uid_t.max, path.hasPrefix(prefix), path.hasSuffix(suffix),
              UUID(uuidString: String(path.dropFirst(prefix.count).dropLast(suffix.count))) != nil else {
            throw SystemHelper.Failure.unauthorized
        }
        let directory = String(path.dropLast(suffix.count))
        var info = stat()
        guard lstat(directory, &info) == 0, info.st_uid == uid, info.st_mode & S_IFMT == S_IFDIR,
              info.st_mode & 0o777 == 0o700,
              lstat(path, &info) == 0, info.st_uid == uid, info.st_mode & S_IFMT == S_IFSOCK,
              info.st_mode & 0o777 == 0o600 else { throw SystemHelper.Failure.controlChannelUnavailable }
        let channel = hide_connect_guard(path)
        guard channel >= 3 else { throw SystemHelper.Failure.controlChannelUnavailable }
        defer { close(channel) }
        var peer = uid_t.max, group = gid_t.max
        guard getpeereid(channel, &peer, &group) == 0, peer == uid else {
            throw SystemHelper.Failure.controlChannelUnavailable
        }
        var pending = pollfd(fd: channel, events: Int16(POLLIN), revents: 0)
        guard poll(&pending, 1, 5000) == 1 else { throw SystemHelper.Failure.controlChannelUnavailable }
        let pipe = hide_receive_pipe_fd(channel)
        guard pipe >= 3 else { throw SystemHelper.Failure.controlChannelUnavailable }
        defer { close(pipe) }
        guard dup2(pipe, STDIN_FILENO) == STDIN_FILENO, dup2(channel, STDOUT_FILENO) == STDOUT_FILENO else {
            throw SystemHelper.Failure.controlChannelUnavailable
        }
    }
}
