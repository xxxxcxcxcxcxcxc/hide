import Darwin
import Foundation
import HideEngine

enum SystemAuthorization {
    static func run(recover: Bool) throws {
        guard geteuid() == 0, SystemHelper.installed(),
              Bundle.main.executableURL?.path == SystemHelper.path,
              let origin = ProcessInfo.processInfo.environment["SUDO_UID"],
              let uid = uid_t(origin), uid > 0, uid != uid_t.max else {
            throw SystemHelper.Failure.unauthorized
        }
        let lock = open(SystemHelper.directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard lock >= 0 else { throw SystemHelper.Failure.unavailable }
        defer { close(lock) }
        guard flock(lock, LOCK_EX | LOCK_NB) == 0 else { throw SystemHelper.Failure.busy }
        if recover {
            try SystemDNSLease.restorePersistentIfNeeded()
            try SystemAnchor.recover()
            return
        }
        var peer = uid_t.max
        var group = gid_t.max
        guard getpeereid(STDOUT_FILENO, &peer, &group) == 0, peer == uid else {
            throw SystemHelper.Failure.unauthorized
        }
        try SystemAnchor.serveProfile(uid: uid, offline: false)
    }
}
