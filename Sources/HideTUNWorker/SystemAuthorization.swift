import Darwin
import Foundation
import HideEngine

enum SystemAuthorization {
    enum Action { case profile, recover, diagnose }

    static func run(_ action: Action, invokingUID: uid_t? = nil) throws {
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
            if let warning { print(warning) }
            try SystemAnchor.diagnose()
            guard warning == nil else { throw SystemHelper.Failure.conflict }
            print("System routing and PF prerequisites passed. No routes or firewall rules were changed.")
        case .profile:
            var peer = uid_t.max
            var group = gid_t.max
            guard getpeereid(STDOUT_FILENO, &peer, &group) == 0, peer == uid else {
                throw SystemHelper.Failure.controlChannelUnavailable
            }
            try SystemAnchor.serveProfile(uid: uid, offline: false)
        }
    }
}
