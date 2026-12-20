import Darwin
import Foundation

/// The installed binary is never setuid. Authorization belongs to the
/// administrator's terminal session and cannot be requested over the app IPC.
package enum SystemHelper {
    package static let directory = "/Library/PrivilegedHelperTools/org.hideclient.system"
    package static let path = directory + "/HideTUNWorker"
    package enum Failure: Int32, Error {
        case unavailable = 80, conflict, unauthorized, busy, recoveryRequired
    }

    package static func installed() -> Bool {
        for name in ["/Library/PrivilegedHelperTools", directory, path] {
            var info = stat()
            guard lstat(name, &info) == 0, info.st_uid == 0, info.st_mode & 0o6022 == 0,
                  info.st_mode & S_IFMT == (name == path ? S_IFREG : S_IFDIR) else { return false }
        }
        return true
    }

    package static func check(worker: URL) throws {
        guard geteuid() != 0, installed(),
              FileManager.default.contentsEqual(atPath: path, andPath: worker.path) else {
            throw Failure.unavailable
        }
        guard try SystemRoutes.read().warning == nil else { throw Failure.conflict }
    }

    package static func checkAuthorization() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        process.arguments = ["-n", "-v"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        try process.run()
        process.waitUntilExit()
        guard process.terminationReason == .exit, process.terminationStatus == 0 else { throw Failure.unauthorized }
    }
}
