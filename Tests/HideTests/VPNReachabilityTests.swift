import Foundation
import Testing
@testable import Hide

@Test func controlledHTTPSRequestThroughSOCKS() async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: directory) }
    let certificate = directory.appendingPathComponent("cert.pem")
    let key = directory.appendingPathComponent("key.pem")
    let openssl = Process()
    openssl.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
    openssl.arguments = ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                         "-keyout", key.path, "-out", certificate.path]
    openssl.standardOutput = FileHandle.nullDevice
    openssl.standardError = FileHandle.nullDevice
    try openssl.run()
    openssl.waitUntilExit()
    try #require(openssl.terminationStatus == 0)

    let script = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("Fixtures/reachability_proxy.py")
    let fixture = Process()
    let stdin = Pipe()
    let stdout = Pipe()
    fixture.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
    fixture.arguments = ["-B", script.path, certificate.path, key.path]
    fixture.standardInput = stdin
    fixture.standardOutput = stdout
    fixture.standardError = FileHandle.nullDevice
    try fixture.run()
    defer {
        try? stdin.fileHandleForWriting.close()
        if fixture.isRunning { fixture.terminate(); fixture.waitUntilExit() }
    }
    var line = Data()
    while let byte = try stdout.fileHandleForReading.read(upToCount: 1), !byte.isEmpty, byte != Data([10]) {
        line.append(byte)
    }
    let ports = String(decoding: line, as: UTF8.self).split(separator: " ").compactMap { UInt16($0) }
    try #require(ports.count == 2)
    let ok = try #require(URL(string: "https://localhost:\(ports[1])/ok"))
    let redirect = try #require(URL(string: "https://localhost:\(ports[1])/redirect"))
    #expect(try await VPNReachability.request(endpoint: ok, port: ports[0], username: "test", password: "secret",
                                               certificateAuthority: certificate, isRunning: { true }))
    #expect(try await !VPNReachability.request(endpoint: redirect, port: ports[0], username: "test", password: "secret",
                                                certificateAuthority: certificate, isRunning: { true }))
    #expect(try await !VPNReachability.request(endpoint: ok, port: ports[0], username: "test", password: "wrong",
                                                certificateAuthority: certificate, isRunning: { true }))

    let subscription = try #require(URL(string: "https://localhost:\(ports[1])/subscription"))
    let data = try await SubscriptionDownload.request(
        url: subscription, port: ports[0], username: "test", password: "secret",
        certificateAuthority: certificate, isRunning: { true }
    )
    #expect(try MihomoImport.decode(data).nodes.count == 1)
    await #expect(throws: SubscriptionDownloadError.failed) {
        try await SubscriptionDownload.request(url: redirect, port: ports[0], username: "test", password: "secret",
                                               certificateAuthority: certificate, isRunning: { true })
    }
    await #expect(throws: SubscriptionDownloadError.failed) {
        try await SubscriptionDownload.request(url: subscription, port: ports[0], username: "test", password: "wrong",
                                               certificateAuthority: certificate, isRunning: { true })
    }
    let large = try #require(URL(string: "https://localhost:\(ports[1])/large"))
    await #expect(throws: SubscriptionDownloadError.tooLarge) {
        try await SubscriptionDownload.request(url: large, port: ports[0], username: "test", password: "secret",
                                               certificateAuthority: certificate, isRunning: { true })
    }
}

@Test func subscriptionURLRequiresHTTPSWithoutCredentialsOrFragments() throws {
    let url = try SubscriptionDownload.validatedURL("  https://provider.example/config?token=sample  ")
    #expect(url.absoluteString == "https://provider.example/config?token=sample")
    for invalid in ["http://provider.example/", "https://user:pass@provider.example/",
                    "https://provider.example/#fragment", "https://", "https://provider.example/\nheader"] {
        #expect(throws: SubscriptionDownloadError.invalidURL) {
            try SubscriptionDownload.validatedURL(invalid)
        }
    }
}
