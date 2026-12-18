import Darwin
import Foundation

/// Owns a child process until shutdown. Callers must validate the executable and arguments.
actor WorkerLifetime {
    private var process: Process?

    deinit {
        if let process, process.isRunning {
            _ = kill(process.processIdentifier, SIGKILL)
            process.waitUntilExit()
        }
    }

    var isRunning: Bool { process?.isRunning == true }
    var terminationStatus: Int32? {
        guard let process, !process.isRunning else { return nil }
        return process.terminationStatus
    }

    func start(executable: URL, arguments: [String], directory: URL, output: FileHandle, input: FileHandle = .nullDevice) throws {
        guard process == nil else { throw WorkerLifetimeError.alreadyStarted }
        let child = Process()
        child.executableURL = executable
        child.arguments = arguments
        child.currentDirectoryURL = directory
        child.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        child.standardInput = input
        child.standardOutput = output
        child.standardError = output
        try child.run()
        process = child
    }

    func stop() async throws {
        guard let child = process else { return }
        if child.isRunning { child.terminate() }
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: .seconds(2))
        while child.isRunning && clock.now < deadline {
            await Self.cleanupPause()
        }
        if child.isRunning {
            guard kill(child.processIdentifier, SIGKILL) == 0 || errno == ESRCH else {
                throw WorkerLifetimeError.cannotStop
            }
            let killDeadline = clock.now.advanced(by: .seconds(2))
            while child.isRunning && clock.now < killDeadline {
                await Self.cleanupPause()
            }
        }
        guard !child.isRunning else { throw WorkerLifetimeError.cannotStop }
        // Another stop can finish while this task is suspended. Never clear a
        // replacement child started after that stop returned.
        if process === child { process = nil }
    }

    private nonisolated static func cleanupPause() async {
        await Task.detached { try? await Task.sleep(for: .milliseconds(25)) }.value
    }
}

enum WorkerLifetimeError: Error {
    case alreadyStarted
    case cannotStop
}
