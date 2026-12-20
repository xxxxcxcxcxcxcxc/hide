import Foundation
import Testing
@testable import Hide

@Test @MainActor func startupKeychainDenialKeepsWarningAndAllowsRetry() async {
    let preferences = Preferences()
    let model = Workspace(preferences: preferences)
    #expect(model.keychainAccess == .warning)
    let release = DispatchSemaphore(value: 0)
    let attempt = Task {
        await model.unlockKeychain { id in
            #expect(!Thread.isMainThread)
            #expect(id == preferences.identities[0].id)
            _ = release.wait(timeout: .now() + 5)
            throw VaultError.unavailable
        }
    }
    while model.keychainAccess == .warning { await Task.yield() }
    #expect(model.keychainAccess == .checking)
    release.signal()
    await attempt.value
    #expect(model.keychainAccess == .denied)
    await model.unlockKeychain { _ in #expect(!Thread.isMainThread) }
    #expect(model.keychainAccess == .ready)
    #expect(Workspace(preferences: preferences).keychainAccess == .warning)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_KEYCHAIN"] == "1",
               "Set HIDE_TEST_KEYCHAIN=1 to verify isolated temporary Keychain items."))
func keychainSeparatesIdentitiesAndSecretKinds() throws {
    let first = UUID()
    let second = UUID()
    defer {
        try? IdentityVault.remove(.nodes, identity: first)
        try? IdentityVault.remove(.bridges, identity: first)
        try? IdentityVault.remove(.nodes, identity: second)
    }
    try IdentityVault.save(["synthetic server"], secret: .nodes, identity: first)
    try IdentityVault.save(["synthetic bridge"], secret: .bridges, identity: first)
    try IdentityVault.save(["another server"], secret: .nodes, identity: second)
    try IdentityVault.save(["replacement server"], secret: .nodes, identity: first)
    try IdentityVault.verifyAccess(first)
    try IdentityVault.verifyAccess(UUID())

    #expect(try IdentityVault.load([String].self, secret: .nodes, identity: first) == ["replacement server"])
    #expect(try IdentityVault.load([String].self, secret: .bridges, identity: first) == ["synthetic bridge"])
    #expect(try IdentityVault.load([String].self, secret: .nodes, identity: second) == ["another server"])
    try IdentityVault.remove(.bridges, identity: first)
    #expect(try IdentityVault.load([String].self, secret: .bridges, identity: first) == nil)
}
