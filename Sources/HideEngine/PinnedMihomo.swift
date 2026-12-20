import CryptoKit
import Darwin
import Foundation

package enum PinnedMihomo {
    private static let engineDigest = "059cdc6ea7b10b4fdbf61be6541160a833a095f53ba1618aec3363a8c37c0f05"
    private static let maximumEngineBytes = 96 * 1024 * 1024

    package static var bundled: URL? {
        Bundle.main.url(forResource: "mihomo", withExtension: nil, subdirectory: "Engines")
    }

    package static func stage(binary: URL, in directory: URL) throws -> URL {
        guard binary.isFileURL else { throw MihomoPreflightError.unverifiedBinary }
        let descriptor = open(binary.path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0 else { throw MihomoPreflightError.unverifiedBinary }
        let source = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        defer { try? source.close() }
        var metadata = stat()
        guard fstat(descriptor, &metadata) == 0, metadata.st_mode & S_IFMT == S_IFREG,
              metadata.st_size > 0, metadata.st_size <= maximumEngineBytes else {
            throw MihomoPreflightError.unverifiedBinary
        }
        let executableBytes = try source.read(upToCount: maximumEngineBytes + 1) ?? Data()
        guard executableBytes.count <= maximumEngineBytes,
              SHA256.hash(data: executableBytes).map({ String(format: "%02x", $0) }).joined() == engineDigest else {
            throw MihomoPreflightError.unverifiedBinary
        }
        try Task.checkCancellation()

        let executable = directory.appendingPathComponent("mihomo")
        try executableBytes.write(to: executable)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: executable.path)
        return executable
    }
}

package enum MihomoPreflightError: Error, Equatable {
    case unverifiedBinary
    case timedOut
    case configurationRejected
    case systemDNSUnavailable
}
