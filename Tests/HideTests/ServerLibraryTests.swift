import Foundation
import Security
import Testing
@testable import Hide

private func libraryNode(_ name: String, _ address: String) -> ImportedNode {
    ImportedNode(name: name, kind: .vless, server: address, port: 443, options: ["udp": .flag(true)])
}

@Test func subscriptionTitleHidesPrivateLinksWithoutMutatingCredentials() {
    let link = "https://vpn.example/sub/private-token?key=value"
    let subscription = VPNSubscription(name: link, address: link)
    #expect(subscription.displayName == "vpn.example")
    #expect(VPNSubscription.safeName("Import " + link, address: link) == "vpn.example")
    #expect(subscription.address == link)
    #expect(VPNSubscription.safeName("My VPN", address: link) == "My VPN")
}

@Test func dailyRefreshRequiresOptInAndRejectsLateResultsAfterCancellation() throws {
    let date = Date(timeIntervalSince1970: 100000)
    var subscription = VPNSubscription(name: "Example", address: "https://provider.example/sub", lastUpdated: date)
    let old = try JSONDecoder().decode(VPNSubscription.self, from: JSONEncoder().encode(subscription))
    #expect(!old.isDue(at: date.addingTimeInterval(86400)))
    subscription.dailyRefresh = true
    #expect(!subscription.isDue(at: date.addingTimeInterval(86399)))
    #expect(subscription.isDue(at: date.addingTimeInterval(86400)))
    var library = ServerLibrary(subscriptions: [subscription])
    library.subscriptions[0].dailyRefresh = false
    #expect(throws: ServerLibrary.Failure.changedSubscription) {
        try library.refresh(subscription, incoming: [])
    }
}

@Test func scheduledRefreshRejectsCurrentNetworkBeforeDownloading() async {
    let subscription = VPNSubscription(name: "Example", address: "https://provider.example/sub", deviceBinding: false)
    let request = SubscriptionImport(subscription: subscription, path: .currentNetwork)
    await #expect(throws: SubscriptionDownloadError.upstreamUnavailable) {
        try await request.download(identity: UUID(), nodes: [], scheduled: true)
    }
}

@Test func subscriptionsRefreshTheirOwnServersAndPreserveRoutes() throws {
    let manual = libraryNode("Manual", "192.0.2.1")
    var first = libraryNode("internal-tag", "192.0.2.2")
    first.options["udp"] = .flag(false)
    let second = libraryNode("Second provider", "192.0.2.3")
    let retired = libraryNode("Retired", "192.0.2.4")
    let a = VPNSubscription(name: "First subscription", address: "https://one.example/token", nodeIDs: [first.id, retired.id])
    let b = VPNSubscription(name: "Second subscription", address: "https://two.example/token", nodeIDs: [second.id])
    var library = ServerLibrary(nodes: [first, manual, second, retired], subscriptions: [a, b],
                                preferences: .init(tcp: first.id, udp: second.id))
    var renamed = libraryNode("🇩🇪 Germany · Premium", first.server)
    renamed.sourceTag = first.name
    let added = libraryNode("New region", "192.0.2.5")
    try library.refresh(a, incoming: [renamed, added])
    try library.validate()
    #expect(library.nodes.map(\.id) == [first.id, manual.id, second.id, added.id])
    #expect(library.nodes(in: a.id).map(\.name) == [renamed.name, added.name])
    #expect(library.nodes(in: a.id).first?.supportsUDP == false)
    #expect(library.nodes(in: b.id) == [second])
    #expect(library.manualNodes == [manual])
    #expect(library.preferences.tcp == first.id && library.preferences.udp == second.id)
    #expect(library.subscriptions.first?.lastUpdated != nil)
    #expect(throws: ServerLibrary.Failure.self) { try library.refresh(a, incoming: [retired]) }
    library.removeSubscription(a.id)
    #expect(library.nodes == [manual, second])
    #expect(library.subscriptions == [b])
    #expect(library.preferences.tcp == first.id) // A missing manual route remains explicitly unavailable.
}

@Test func legacySubscriptionAdoptsOnlyMatchingPreviouslySavedNodes() throws {
    let existing = libraryNode("internal-proxy", "192.0.2.1")
    let unrelated = libraryNode("Manual peer", "192.0.2.2")
    let subscription = VPNSubscription(name: "Subscription", address: "https://provider.example/key",
                                       legacyCandidates: [existing.id, unrelated.id])
    var library = ServerLibrary(nodes: [existing, unrelated], subscriptions: [subscription],
                                preferences: .init(tcp: existing.id))
    var incoming = libraryNode("🇫🇮 Finland", existing.server)
    incoming.sourceTag = existing.name
    try library.refresh(subscription, incoming: [incoming])
    #expect(library.nodes(in: subscription.id).first?.id == existing.id)
    #expect(library.nodes(in: subscription.id).first?.name == incoming.name)
    #expect(library.manualNodes == [unrelated])
    #expect(library.subscriptions.first?.legacyCandidates.isEmpty == true)
    try library.importManual([libraryNode("Replacement manual", "192.0.2.3")], replace: true)
    #expect(library.nodes(in: subscription.id).first?.id == existing.id)
    #expect(library.manualNodes.map(\.name) == ["Replacement manual"])
    #expect(library.preferences.tcp == existing.id)
    #expect(subscription.deviceBinding)
}

@Test func libraryRejectsDuplicateLinksAndOverlappingOwnership() throws {
    let node = libraryNode("Shared", "192.0.2.10")
    let a = VPNSubscription(name: "A", address: "https://one.example/sub", nodeIDs: [node.id])
    let b = VPNSubscription(name: "B", address: a.address)
    #expect(throws: ServerLibrary.Failure.self) { try ServerLibrary(nodes: [node], subscriptions: [a, b]).validate() }
    let c = VPNSubscription(name: "C", address: "https://two.example/sub", nodeIDs: [node.id])
    #expect(throws: ServerLibrary.Failure.self) { try ServerLibrary(nodes: [node], subscriptions: [a, c]).validate() }
}

@Test func librarySupportsMultipleFullSubscriptionLists() throws {
    let first = (1...100).map { libraryNode("First \($0)", "192.0.2.\($0)") }
    let second = (1...100).map { libraryNode("Second \($0)", "198.51.100.\($0)") }
    let a = VPNSubscription(name: "A", address: "https://one.example/sub", nodeIDs: first.map(\.id))
    let b = VPNSubscription(name: "B", address: "https://two.example/sub", nodeIDs: second.map(\.id))
    let library = ServerLibrary(nodes: first + second, subscriptions: [a, b])
    try library.validate()
    #expect(library.nodes.count == 200)
    #expect(library.nodes(in: a.id).count == 100 && library.nodes(in: b.id).count == 100)
}

@Test func clearingManualServersPreservesSubscriptionNodes() throws {
    let manual = libraryNode("Manual", "192.0.2.1")
    let owned = libraryNode("Subscription", "192.0.2.2")
    let subscription = VPNSubscription(name: "Example", address: "https://provider.example/sub", nodeIDs: [owned.id],
                                       legacyCandidates: [manual.id])
    var library = ServerLibrary(nodes: [manual, owned], subscriptions: [subscription], preferences: .init(tcp: owned.id))
    library.removeManualServers()
    try library.validate()
    #expect(library.nodes == [owned])
    #expect(library.subscriptions.first?.nodeIDs == [owned.id])
    #expect(library.subscriptions.first?.legacyCandidates.isEmpty == true)
    #expect(library.preferences.tcp == owned.id)
}

@Test func subscriptionsDisplayAlphabeticallyWithoutChangingSavedFallbackOrder() {
    let first = libraryNode("Zulu node", "192.0.2.1")
    let second = libraryNode("Alpha node", "192.0.2.2")
    let zulu = VPNSubscription(name: "Zulu", address: "https://zulu.example/sub", nodeIDs: [first.id])
    let alpha = VPNSubscription(name: "Alpha", address: "https://alpha.example/sub", nodeIDs: [second.id])
    let library = ServerLibrary(nodes: [first, second], subscriptions: [zulu, alpha])
    #expect(library.subscriptionsByName.map(\.name) == ["Alpha", "Zulu"])
    #expect(library.nodes.map(\.id) == [first.id, second.id])
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_KEYCHAIN"] == "1"))
func legacyLibraryMigratesToOnePrivateKeychainItem() throws {
    let identity = UUID()
    defer { for item in IdentitySecret.allCases { try? IdentityVault.remove(item, identity: identity) } }
    let node = libraryNode("Saved", "192.0.2.12")
    let address = "https://provider.example/opaque"
    try IdentityVault.save([node], secret: .nodes, identity: identity)
    try IdentityVault.save(address, secret: .subscription, identity: identity)
    try IdentityVault.save(address, secret: .subscriptionDeviceBinding, identity: identity)
    try IdentityVault.save(VPNPreferences(tcp: node.id), secret: .vpnPreferences, identity: identity)
    let library = try ServerLibrary.load(identity)
    #expect(library.nodes == [node])
    #expect(library.subscriptions.first?.address == address)
    #expect(library.subscriptions.first?.deviceBinding == true)
    #expect(library.preferences.tcp == node.id)
    #expect(try IdentityVault.load(ServerLibrary.self, secret: .serverLibrary, identity: identity) == library)
    #expect(try IdentityVault.load([ImportedNode].self, secret: .nodes, identity: identity) == nil)
    #expect(try IdentityVault.load(String.self, secret: .subscription, identity: identity) == nil)
    var attributes: CFTypeRef?
    let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                               kSecAttrService as String: "org.hideclient.preview.server-library",
                               kSecAttrAccount as String: identity.uuidString,
                               kSecReturnAttributes as String: true]
    #expect(SecItemCopyMatching(query as CFDictionary, &attributes) == errSecSuccess)
    #expect((attributes as? [String: Any])?[kSecAttrLabel as String] as? String == IdentitySecret.serverLibrary.label)
}

#if os(macOS) && DEBUG
import AppKit
import SwiftUI

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_LIBRARY_SCREENSHOT"] != nil))
@MainActor func renderSubscriptionLibrary() throws {
    let directory = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_LIBRARY_SCREENSHOT"]))
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let first = libraryNode("🇩🇪 Germany · Frankfurt", "192.0.2.1")
    let second = libraryNode("🇫🇮 Finland · Helsinki", "192.0.2.2")
    let other = libraryNode("🇳🇱 Netherlands", "192.0.2.3")
    let a = VPNSubscription(name: "Example subscription", address: "https://one.example/sub", nodeIDs: [first.id, second.id], lastUpdated: .now,
                            usage: SubscriptionUsage(header: "upload=5000000000;download=42000000000;total=100000000000;expire=2000000000"))
    let b = VPNSubscription(name: "Backup subscription", address: "https://two.example/sub", nodeIDs: [other.id])
    let library = ServerLibrary(nodes: [first, second, other], subscriptions: [a, b])
    func save<V: View>(_ view: V, name: String) throws {
        let renderer = ImageRenderer(content: view)
        renderer.scale = 2
        let image = try #require(renderer.nsImage)
        let tiff = try #require(image.tiffRepresentation)
        let bitmap = try #require(NSBitmapImageRep(data: tiff))
        let png = try #require(bitmap.representation(using: .png, properties: [:]))
        try png.write(to: directory.appendingPathComponent(name + ".png"))
    }
    for appearance in [Appearance.dark, .light, .system] {
        let content = VStack(alignment: .leading, spacing: 16) {
            Text("Servers").font(.title.bold())
            ImportedServers(preview: Identity(name: "Synthetic"), library: library, subscription: a.id)
        }
        .padding(22).frame(width: 740, alignment: .leading)
        .background(appearance.surface)
        .environment(\.colorScheme, appearance.scheme ?? .dark).tint(appearance.accent)
        try save(content, name: "123-subscriptions-\(appearance.rawValue.lowercased())")
    }
    let editor = SubscriptionEditor(address: "https://subscription.example/synthetic") { _, _, _ in nil }
        .background(Appearance.dark.surface).environment(\.colorScheme, .dark).tint(Appearance.dark.accent)
    let hosting = NSHostingView(rootView: editor)
    hosting.frame = NSRect(origin: .zero, size: hosting.fittingSize)
    hosting.layoutSubtreeIfNeeded()
    let editorBitmap = try #require(hosting.bitmapImageRepForCachingDisplay(in: hosting.bounds))
    hosting.cacheDisplay(in: hosting.bounds, to: editorBitmap)
    let editorPNG = try #require(editorBitmap.representation(using: .png, properties: [:]))
    try editorPNG.write(to: directory.appendingPathComponent("123-add-subscription.png"))
    let notice = KeychainExplanation(appearance: .dark) {}
        .frame(width: 720, height: 535)
        .background(Appearance.dark.surface).environment(\.colorScheme, .dark).tint(Appearance.dark.accent)
    try save(notice, name: "123-keychain-explanation")
}
#endif
@Test func subscriptionUsageParsesProviderCountersAndExpiry() throws {
    let usage = try #require(SubscriptionUsage(header: "Upload=10; download = 20; total=100; expire=2000000000"))
    #expect(usage.remaining == 70)
    #expect(usage.expiresAt == Date(timeIntervalSince1970: 2_000_000_000))
    let over = try #require(SubscriptionUsage(header: "upload=9223372036854775807;download=9223372036854775807;total=100"))
    #expect(over.remaining == 0)
    let unlimited = try #require(SubscriptionUsage(header: "total=0;expire=0"))
    #expect(unlimited.remaining == nil)
    #expect(unlimited.expiresAt == nil)
    let partial = try #require(SubscriptionUsage(header: "upload=10;upload=20;download=10;total=100;expire=-1"))
    #expect(partial.remaining == nil)
    #expect(partial.expiresAt == nil)
    #expect(SubscriptionUsage(header: "upload=-1;download=oops;total=9223372036854775808;expire=253402300800") == nil)
    #expect(SubscriptionUsage(header: nil) == nil)
}

@Test func subscriptionUsagePersistsWithSuccessfulRefresh() throws {
    let subscription = VPNSubscription(name: "Example", address: "https://provider.example/token")
    var library = ServerLibrary(subscriptions: [subscription])
    let usage = try #require(SubscriptionUsage(header: "upload=10;download=20;total=100;expire=2000000000"))
    try library.refresh(subscription, incoming: [], usage: usage)
    let restored = try JSONDecoder().decode(ServerLibrary.self, from: JSONEncoder().encode(library))
    #expect(restored.subscriptions.first?.usage == usage)
    let refreshed = try #require(restored.subscriptions.first)
    try library.refresh(refreshed, incoming: [])
    #expect(library.subscriptions.first?.usage == nil)
    let previous = try JSONDecoder().decode(VPNSubscription.self, from: JSONEncoder().encode(subscription))
    #expect(previous.usage == nil)
}
