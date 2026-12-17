import Foundation
import Testing
@testable import Hide

@Test func workerStopsOnRequestAndCanRestart() async throws {
    let worker = WorkerLifetime()
    let directory = FileManager.default.temporaryDirectory
    try await worker.start(executable: URL(fileURLWithPath: "/bin/sleep"), arguments: ["30"],
                           directory: directory, output: .nullDevice)
    #expect(await worker.isRunning)
    await #expect(throws: WorkerLifetimeError.self) {
        try await worker.start(executable: URL(fileURLWithPath: "/bin/sleep"), arguments: ["30"],
                               directory: directory, output: .nullDevice)
    }
    try await worker.stop()
    #expect(await !worker.isRunning)
    try await worker.start(executable: URL(fileURLWithPath: "/bin/sleep"), arguments: ["30"],
                           directory: directory, output: .nullDevice)
    try await worker.stop()
    #expect(await !worker.isRunning)
}
