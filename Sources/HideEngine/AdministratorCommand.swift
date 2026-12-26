import Darwin
import Foundation

/// Standard Additions presents the macOS administrator prompt. The app
/// receives only an exit status, never the administrator's credentials.
final class AdministratorCommand {
    let process = Process()
    private let output = Pipe()
    private var code: Int32?

    init(_ command: String) throws {
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", """
        on run argv
            try
                do shell script (item 1 of argv) with administrator privileges
                return "0"
            on error number errorNumber
                return errorNumber as text
            end try
        end run
        """, command]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()
        try output.fileHandleForWriting.close()
    }

    func status() -> Int32? {
        if let code { return code }
        guard !process.isRunning else { return nil }
        let data = output.fileHandleForReading.readDataToEndOfFile()
        let value = Int32(String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
        code = process.terminationReason == .exit && process.terminationStatus == 0 ? value ?? -1 : -1
        return code
    }

    func wait() async throws {
        defer { if process.isRunning { process.terminate() } }
        let deadline = ContinuousClock.now.advanced(by: .seconds(180))
        while process.isRunning && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(100))
        }
        try Task.checkCancellation()
        guard let status = status() else { throw SystemHelper.Failure.unauthorized }
        if status == -128 { throw SystemHelper.Failure.authorizationCancelled }
        guard status == 0 else { throw SystemHelper.Failure(rawValue: status) ?? .unauthorized }
    }
}
