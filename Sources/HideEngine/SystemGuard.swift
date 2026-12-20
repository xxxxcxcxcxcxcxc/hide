import Darwin

/// Single-owner PF session. Anchor contents survive losing the client.
package final class SystemGuard {
    package enum Failure: Error { case invalidTransition, changed, protectionUnverified }
    package enum State: Equatable { case unknown, blocked, starting, connected(UInt32), released }
    package private(set) var state = State.unknown
    private let replace: (String) throws -> String
    private let inspect: () throws -> String
    private let blocked: String
    private let starting: String
    private let connected: (String) throws -> String
    private var expected = ""

    package init(uplink: String, uid: uid_t, endpoints: Set<PacketFilterPolicy.Endpoint>,
                 replace: @escaping (String) throws -> String,
                 inspect: @escaping () throws -> String) throws {
        func policy(_ phase: PacketFilterPolicy.Phase) throws -> String {
            try PacketFilterPolicy.render(phase, uplink: uplink, uid: uid, endpoints: endpoints)
        }
        blocked = try policy(.blocked)
        starting = try policy(.starting)
        connected = { try policy(.connected(tunnel: $0)) }
        self.replace = replace
        self.inspect = inspect
    }

    private func apply(_ rules: String, as next: State) throws {
        state = .unknown
        expected = try replace(rules)
        guard expected.isEmpty == rules.isEmpty, try inspect() == expected else { throw Failure.changed }
        state = next
    }

    package func block() throws {
        guard state != .released else { throw Failure.invalidTransition }
        do { try apply(blocked, as: .blocked) }
        catch let failure as SystemHelper.Failure { throw failure }
        catch { throw Failure.protectionUnverified }
    }

    /// Never clear an anchor on failed startup, lost lease or stale evidence.
    private func guarded(_ body: () throws -> Void) throws {
        guard state != .released else { throw Failure.invalidTransition }
        do {
            guard state != .unknown, try inspect() == expected else { throw Failure.changed }
            try body()
        } catch {
            try block()
            throw error
        }
    }

    package func start() throws {
        try guarded {
            guard state == .blocked else { throw Failure.invalidTransition }
            try apply(starting, as: .starting)
        }
    }

    package func requireStarting() throws {
        try guarded {
            guard state == .starting else { throw Failure.invalidTransition }
        }
    }

    package func activate(index: UInt32, name: String, verify: () throws -> Void) throws {
        try guarded {
            guard state == .starting, index > 0 else { throw Failure.invalidTransition }
            try verify()
            try apply(connected(name), as: .connected(index))
            try verify()
        }
    }

    package func monitor(index: UInt32, verify: () throws -> Void) throws {
        try guarded {
            guard state == .connected(index) else { throw Failure.invalidTransition }
            try verify()
        }
    }

    package func hold(verifyStopped: () throws -> Void) throws {
        try guarded {
            guard state == .blocked else { throw Failure.invalidTransition }
            try verifyStopped()
        }
    }

    package func disconnect(verifyStopped: () throws -> Void) throws {
        try hold(verifyStopped: verifyStopped)
        try guarded { try apply("", as: .released) }
    }
}
