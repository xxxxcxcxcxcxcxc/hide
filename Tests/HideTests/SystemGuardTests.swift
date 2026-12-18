import HideEngine
import Testing

private final class Anchor {
    var rules = ""
    var writes = [String]()
    var failBlock = false
    var corrupt = false

    func session() throws -> SystemGuard {
        let server = try PacketFilterPolicy.Endpoint(address: "192.0.2.23", port: 443, carrier: .tcp)
        return try SystemGuard(uplink: "en0", uid: 501, endpoints: [server], replace: { input in
            self.writes.append(input)
            if self.failBlock && !input.contains("en0") { throw SystemGuard.Failure.changed }
            self.rules = self.corrupt && input.contains("en0") ? "unexpected" : input
            return input
        }, inspect: { self.rules })
    }
}

@Test func systemGuardRetiresTransportBeforeRelease() throws {
    let anchor = Anchor()
    let session = try anchor.session()
    try session.block()
    let blocked = anchor.rules
    try session.start()
    try session.requireStarting()
    #expect(anchor.rules.contains("en0") && !anchor.rules.contains("utun7"))
    try session.activate(index: 17, name: "utun7") {}
    try session.monitor(index: 17) {}
    #expect(anchor.rules.contains("utun7"))
    try session.block()
    #expect(anchor.rules == blocked)
    #expect(throws: SystemGuard.Failure.changed) {
        try session.disconnect { throw SystemGuard.Failure.changed }
    }
    #expect(anchor.rules == blocked)
    try session.disconnect {}
    #expect(anchor.rules.isEmpty)
    #expect(throws: SystemGuard.Failure.invalidTransition) { try session.start() }
    #expect(anchor.rules.isEmpty)
}

@Test func systemGuardReturnsToBlockAcrossActivationFailures() throws {
    for point in 0...5 {
        let anchor = Anchor()
        let session = try anchor.session()
        try session.block()
        let blocked = anchor.rules
        var checks = 0
        #expect(throws: SystemGuard.Failure.self) {
            anchor.corrupt = point == 0
            try session.start()
            try session.activate(index: 17, name: "utun7") {
                checks += 1
                if checks == point { throw SystemGuard.Failure.changed }
            }
            if point == 3 { anchor.rules = "changed" }
            try session.monitor(index: point == 4 ? 18 : 17) {
                if point == 5 { throw SystemGuard.Failure.changed }
            }
        }
        #expect(session.state == .blocked)
        #expect(anchor.rules == blocked)
        #expect(!anchor.writes.contains(""))
    }
}

@Test func systemGuardNeverClaimsFailedRollback() throws {
    let anchor = Anchor()
    let session = try anchor.session()
    try session.block()
    try session.start()
    anchor.failBlock = true
    anchor.rules = "changed"
    #expect(throws: SystemGuard.Failure.protectionUnverified) { try session.requireStarting() }
    #expect(session.state == .unknown)
    #expect(!anchor.writes.contains(""))
}
