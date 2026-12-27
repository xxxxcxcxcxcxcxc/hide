import Darwin
import Foundation
import HideEngine

enum SystemAuthorization {
    typealias Action = SystemAuthorizationChannel.Action

    /// A single app-owned channel, closed on app exit. Each operation still
    /// takes the existing lock and validates the caller and worker installation.
    static func serve(uid: uid_t) throws {
        signal(SIGPIPE, SIG_IGN)
        var events = [pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0),
                      pollfd(fd: STDOUT_FILENO, events: Int16(POLLIN), revents: 0)]
        while true {
            let ready = poll(&events, 2, -1)
            if ready < 0 && errno == EINTR { continue }
            guard ready > 0, events[0].revents == 0, events[1].revents == POLLIN else { return }
            let (action, channel, lease) = try SystemAuthorizationChannel.receive(on: STDOUT_FILENO, uid: uid)
            let status: UInt8
            do {
                try run(action, invokingUID: uid, lease: lease?.fileDescriptor ?? STDIN_FILENO,
                        control: channel.fileDescriptor)
                status = 0
            } catch let failure as SystemHelper.Failure {
                status = UInt8(failure.rawValue)
            } catch is SystemGuard.Failure {
                status = UInt8(SystemHelper.Failure.firewallRuleVerificationFailed.rawValue)
            } catch {
                status = 1
            }
            try? EngineLease.notify(status, on: channel.fileDescriptor)
            try? channel.close()
            try? lease?.close()
        }
    }

    static func run(_ action: Action, invokingUID: uid_t? = nil, lease: Int32 = STDIN_FILENO,
                    control: Int32 = STDOUT_FILENO) throws {
        guard geteuid() == 0, SystemHelper.installed(),
              Bundle.main.executableURL?.path == SystemHelper.path,
              let uid = invokingUID ?? ProcessInfo.processInfo.environment["SUDO_UID"].flatMap(uid_t.init),
              uid > 0, uid != uid_t.max else {
            throw SystemHelper.Failure.unauthorized
        }
        let lock = open(SystemHelper.directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard lock >= 0 else { throw SystemHelper.Failure.unavailable }
        defer { close(lock) }
        guard flock(lock, LOCK_EX | LOCK_NB) == 0 else { throw SystemHelper.Failure.busy }
        switch action {
        case .recover:
            try LabInterface.requireUnusedHideAddresses()
            try SystemDNSLease.restorePersistentIfNeeded()
            try CarrierRouteLease.restorePersistentIfNeeded()
            try SystemAnchor.recover()
        case .diagnose:
            let warning = try SystemRoutes.read().warning
            if let warning, invokingUID == nil { print(warning) }
            try SystemAnchor.diagnose()
            guard warning == nil else { throw SystemHelper.Failure.conflict }
            if invokingUID == nil { print("System routing and PF prerequisites passed. No routes or firewall rules were changed.") }
        case .profile:
            var peer = uid_t.max
            var group = gid_t.max
            guard getpeereid(control, &peer, &group) == 0, peer == uid else {
                throw SystemHelper.Failure.controlChannelUnavailable
            }
            try SystemAnchor.serveProfile(uid: uid, offline: false, lease: lease, control: control)
        }
    }
}
