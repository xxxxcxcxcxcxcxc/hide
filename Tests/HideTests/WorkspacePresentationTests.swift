#if os(macOS) && DEBUG
import AppKit
import HideEngine
import SwiftUI
import Testing
@testable import Hide

@Test @MainActor func seasonalThemesFollowLocalCalendarOnlyWhenEnabled() throws {
    let months: [Appearance] = [.winter, .winter, .spring, .spring, .spring, .summer,
                                .summer, .summer, .autumn, .autumn, .autumn, .winter]
    #expect(Appearance.baseThemes == [.system, .light, .dark])
    let old = try JSONEncoder().encode(Preferences())
    var preferences = try JSONDecoder().decode(Preferences.self, from: old)
    #expect(preferences.seasonalThemes == nil)
    preferences.appearance = .light
    preferences.seasonalThemes = true
    let restored = try JSONDecoder().decode(Preferences.self, from: JSONEncoder().encode(preferences))
    let model = Workspace(preferences: restored)
    for (offset, expected) in months.enumerated() {
        let calendar = Calendar(identifier: .gregorian)
        let date = try #require(calendar.date(from: DateComponents(year: 2026, month: offset+1, day: 1)))
        model.refreshSeason(on: date)
        #expect(model.appearance == expected)
        #expect(model.preferences.appearance == .light)
    }
    var off = model.preferences
    off.seasonalThemes = nil
    #expect(Workspace(preferences: off).appearance == .light)
}

private func pickerLibrary() -> ServerLibrary {
    let nodes = [
        ImportedNode(name: "FI-Helsinki", kind: .vless, server: "192.0.2.1", port: 443, options: ["udp": .flag(true)]),
        ImportedNode(name: "DE-Berlin", kind: .vless, server: "192.0.2.2", port: 443, options: ["udp": .flag(true)]),
        ImportedNode(name: "FR-Paris", kind: .vless, server: "192.0.2.3", port: 443, options: [:])
    ]
    return ServerLibrary(nodes: nodes, subscriptions: [.init(name: "Travel", address: "https://example.test/private",
                                                            nodeIDs: nodes.map(\.id))])
}

private func latencySample(_ node: ImportedNode, tcp: Int?, udp: Int?, timeout: Bool = false) -> VPNServerHealth.Check {
    .init(request: .init(node: node, tcp: true, udp: node.supportsUDP), node: node, route: nil,
          tcp: tcp.map { .init(milliseconds: $0, regionalReplies: 0) }, udpMilliseconds: udp, timedOut: timeout)
}

private func exampleLibrary(count: Int = 12) throws -> ServerLibrary {
    let names = ["🇫🇮 Helsinki", "🇩🇪 Frankfurt", "🇳🇱 Amsterdam", "🇸🇪 Stockholm", "🇫🇷 Paris", "🇨🇭 Zurich",
                 "🇬🇧 London", "🇨🇦 Toronto", "🇯🇵 Tokyo", "🇦🇺 Sydney", "🇦🇹 Vienna", "🇵🇱 Warsaw"]
    let nodes = (0..<count).map { i in
        let suffix = i < names.count ? "" : " · \(i / names.count + 1)"
        return ImportedNode(name: names[i % names.count] + suffix, kind: .vless,
                            server: "192.0.2.\(i + 1)", port: 443, options: i == 4 ? [:] : ["udp": .flag(true)])
    }
    let travel = VPNSubscription(name: "Travel", address: "https://travel.example/list",
                                 nodeIDs: nodes.prefix(5).map(\.id), lastUpdated: Date(timeIntervalSince1970: 1798848000),
                                 usage: SubscriptionUsage(header: "upload=300000000;download=12000000000;total=100000000000"))
    let home = VPNSubscription(name: "Home", address: "https://home.example/list",
                               nodeIDs: nodes.dropFirst(5).map(\.id))
    var library = ServerLibrary(nodes: nodes, subscriptions: [travel, home])
    try library.select(nodes[0].id, for: .both)
    return library
}

private func exampleChecks(_ library: ServerLibrary) -> [VPNServerHealth.Check] {
    let values = [63, 81, 57, 94, 105, 79, 116, 158, 222, 307, 86, 96]
    return library.nodes.enumerated().map { i, node in
        let value = values[i % values.count]
        return latencySample(node, tcp: i == 9 ? nil : value, udp: i != 9 && node.supportsUDP ? value - 23 : nil, timeout: i == 9)
    }
}

@Test @MainActor func serverComparisonCoversAllSubscriptionsAndHonorsTransportSupport() throws {
    let library = try exampleLibrary(count: 88)
    let pool = library.comparisonCandidates
    let pinned = VPNCandidates(nodes: library.nodes, preferences: library.preferences)
    #expect(VPNServerHealth.requests(candidates: pinned, policy: Preset.vpn.policy).count == 1)
    let vpn = VPNServerHealth.requests(candidates: pool, policy: Preset.vpn.policy)
    #expect(vpn.map(\.node.id) == library.nodes.map(\.id))
    #expect(vpn.allSatisfy { $0.tcp && $0.udp == $0.node.supportsUDP })
    let chained = VPNServerHealth.requests(candidates: pool, policy: Preset.chained.policy)
    #expect(chained.count == 88)
    #expect(chained.allSatisfy { $0.tcp && !$0.udp })
    let hybrid = VPNServerHealth.requests(candidates: pool, policy: Preset.hybrid.policy)
    #expect(hybrid.count == 87)
    #expect(hybrid.allSatisfy { !$0.tcp && $0.udp })
    #expect(VPNServerHealth.requests(candidates: pool, policy: Preset.tor.policy).isEmpty)
    let options = ServerOptions(library)
    #expect(options.entries.filter { $0.matches("home") }.count == 83)
    #expect(options.title(for: .tcp) == "🇫🇮 Helsinki")
    #expect(options.entries.allSatisfy { !$0.matches(".example") })
}

@Test @MainActor func connectionListScrollsAcrossSubscriptionsInTheSmallestWindow() throws {
    let library = try exampleLibrary(count: 88)
    let model = Workspace(preferences: Preferences())
    model.previewServers(library, checks: exampleChecks(library))
    let view = ServerSelection(model: model, options: try #require(model.serverOptions), saving: .constant(false))
        .frame(width: 479, height: 242)
    try verifyVerticalScroll(of: view, width: 479, height: 242, minimumHeight: 88 * 49)
}

@Test @MainActor func latencySortIsTransportSpecificAndNeverChangesServerChoices() throws {
    var library = pickerLibrary()
    let nodes = library.nodes
    try library.select(nodes[0].id, for: .both)
    let connection = SystemConnection()
    connection.recordServerCheck(latencySample(nodes[0], tcp: 35, udp: 98))
    connection.recordServerCheck(latencySample(nodes[1], tcp: 74, udp: 20))
    connection.recordServerCheck(latencySample(nodes[2], tcp: nil, udp: nil, timeout: true))
    let entries = ServerOptions(library).entries
    #expect(entries.sortedByLatency(connection.latencies, for: .tcp).map(\.id) == nodes.map(\.id))
    for scope in [ServerScope.udp, .both] {
        #expect(entries.sortedByLatency(connection.latencies, for: scope).map(\.id) == [nodes[1].id, nodes[0].id, nodes[2].id])
    }
    #expect(connection.latencies[nodes[2].id]?.tcp == .timeout)
    #expect(connection.latencies[nodes[2].id]?.udp == nil)
    connection.recordServerCheck(.init(request: .init(node: nodes[0], tcp: true, udp: false),
                                       node: nodes[0], route: nil, tcp: nil, udpMilliseconds: nil))
    #expect(connection.latencies[nodes[0].id]?.tcp == .unavailable)
    #expect(connection.latencies[nodes[0].id]?.udp == .measured(98))
    #expect(library.preferences == .init(tcp: nodes[0].id, udp: nodes[0].id))
    connection.exitComparisons[nodes[0].id] = .different
    connection.resetServerMeasurements()
    #expect(connection.latencies.isEmpty)
    #expect(connection.exitComparisons[nodes[0].id] == .different)
    connection.recordServerCheck(latencySample(nodes[0], tcp: 90, udp: 45))
    connection.clearServerEvidence()
    #expect(connection.latencies.isEmpty)
    #expect(connection.exitComparisons.isEmpty)
}

@Test @MainActor func pingRefreshesTheWholeListWithoutChangingThePinnedRoute() async throws {
    var library = pickerLibrary()
    let first = library.nodes[0], second = library.nodes[1]
    try library.select(first.id, for: .both)
    var preferences = Preferences()
    preferences.identities[0].profile.policy = Preset.vpn.policy
    let connection = SystemConnection.previewStartup(failure: nil)
    let model = Workspace(preferences: preferences, connection: connection)
    await model.unlockKeychain { _ in }
    let checks = [latencySample(first, tcp: 50, udp: 30), latencySample(second, tcp: nil, udp: 12)]
    model.previewServers(library, checks: checks)
    connection.recentScan = .init(checks: checks, engine: URL(fileURLWithPath: "/fixture"),
                                  resolver: try CustomDNS("https://192.0.2.53/dns-query"), settings: .init())
    #expect(model.preparation.canStartQueued)
    try library.select(second.id, for: .both)
    model.didSelectServer(ServerOptions(library))
    #expect(!model.preparation.canStartQueued)
    #expect(connection.latencies.count == 2)
    let key = model.preparationKey
    model.pingServers()
    #expect(model.preparationKey != key)
    #expect(connection.latencies.isEmpty)
    #expect(connection.recentScan == nil)
    #expect(model.serverOptions?.preferences == library.preferences)
    #expect(model.canOpenConnection)
    model.sheet = .profile
    let revision = model.serverRevision
    model.pingServers()
    #expect(model.serverRevision == revision)
    #expect(!model.canOpenConnection)
    model.sheet = nil
    model.destination = .servers
    #expect(model.serverOptions == nil)
    #expect(model.preparationKey == nil)
}

@Test @MainActor func pickerPreservesExplicitRoutesAndRejectsMissingServers() throws {
    #expect(ServerScope.choices(for: Preset.tor.policy).isEmpty)
    #expect(ServerScope.choices(for: Preset.chained.policy) == [.tcp])
    #expect(ServerScope.choices(for: Preset.hybrid.policy) == [.udp])
    #expect(ServerScope.choices(for: Preset.vpn.policy) == [.both, .tcp, .udp])
    var library = pickerLibrary()
    let nodes = library.nodes
    let defaults = try JSONDecoder().decode(VPNPreferences.self, from: Data("{}".utf8))
    #expect(defaults.needsChoice(for: Preset.vpn.policy))
    #expect(!defaults.needsChoice(for: Preset.tor.policy))
    try library.select(nil, for: .tcp)
    #expect(!library.preferences.needsChoice(for: Preset.chained.policy))
    #expect(library.preferences.needsChoice(for: Preset.hybrid.policy))
    try library.select(nil, for: .both)
    #expect(!library.preferences.needsChoice(for: Preset.vpn.policy))
    try library.select(nodes[1].id, for: .both)
    #expect(library.preferences == .init(tcp: nodes[1].id, udp: nodes[1].id))
    #expect(throws: VPNCandidates.Unavailable.self) { try library.select(nodes[2].id, for: .both) }
    #expect(library.preferences == .init(tcp: nodes[1].id, udp: nodes[1].id))
    try library.select(nodes[0].id, for: .tcp)
    let saved = try JSONDecoder().decode(ServerLibrary.self, from: JSONEncoder().encode(library))
    #expect(saved.preferences == .init(tcp: nodes[0].id, udp: nodes[1].id))
    let options = ServerOptions(saved)
    #expect(options.entries.filter { $0.matches("Финляндия") }.map(\.id) == [nodes[0].id])
    #expect(options.entries.filter { $0.matches("Germany") }.map(\.id) == [nodes[1].id])
    #expect(options.entries.allSatisfy { $0.matches("travel") && !$0.matches("private") })
    #expect(!options.needsChoice(for: Preset.vpn.policy))
    library.removeNode(nodes[0].id)
    #expect(ServerOptions(library).needsChoice(for: Preset.vpn.policy))
    #expect(!ServerOptions(library).needsChoice(for: Preset.hybrid.policy))
    let pool = VPNCandidates(nodes: library.nodes, preferences: library.preferences)
    #expect(pool.attempts(for: .tcp, selected: nil).isEmpty)
    #expect(throws: VPNCandidates.Unavailable.self) { try pool.validate(Preset.chained.policy, resolver: nil) }
    try library.select(nil, for: .tcp)
    #expect(library.preferences == .init(tcp: nil, udp: nodes[1].id, autoTCP: true))
}

@Test @MainActor func workspaceMenuOpensSettingsForTheActiveIdentity() async {
    let model = Workspace(preferences: Preferences(), connection: .previewStartup(failure: nil))
    #expect(!model.navigationEnabled)
    await model.unlockKeychain { _ in }
    #expect(model.navigationEnabled)
    #expect(Destination.sidebar == [.overview, .servers, .settings])
    #expect(model.settingsSection == .index)
    for page in Destination.allCases {
        #expect(Destination.sidebar.contains(page.parent))
        model.destination = page
        #expect(model.destination == page)
    }
    for section in SettingsSection.allCases {
        model.showSettings(section)
        #expect(model.destination == .settings)
        #expect(model.settingsSection == section)
        #expect(model.refreshIdentity == model.identity.id)
    }
    model.sheet = .profile
    #expect(!model.navigationEnabled)
}

@Test @MainActor func interfaceLanguagePersistsAndKeepsTheOriginalProfileValues() throws {
    let suite = "hide.tests." + UUID().uuidString
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    let settings = InterfaceLanguage(defaults: defaults)
    #expect(settings.choice == .system)
    #expect(settings.choice.code(preferred: ["ru-RU", "en"]) == "ru")
    #expect(settings.choice.code(preferred: ["de-DE"]) == "en")
    settings.choice = .russian
    #expect(InterfaceLanguage(defaults: defaults).choice == .russian)
    #expect(settings.text("Settings") == "Настройки")
    #expect(settings.text("Connect") == "Подключить")
    for page in Destination.allCases { #expect(settings.text(page.rawValue) != page.rawValue) }
    for section in SettingsSection.allCases {
        #expect(settings.text(section.rawValue) != section.rawValue)
    }
    #expect(settings.text("100% example") == "100% example")
    #expect(settings.text("Checking servers · %@ of %@") == "Проверка серверов · %@ из %@")
    settings.choice = .english
    #expect(settings.text("Settings") == "Settings")
    #expect(try JSONDecoder().decode(TCP.self, from: Data(#""Tor over VPN""#.utf8)) == .chained)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_WORKSPACE_SCREENSHOT"] != nil))
@MainActor func renderRussianWorkspace() async throws {
    let directory = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_WORKSPACE_SCREENSHOT"]))
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    var preferences = Preferences()
    preferences.identities.append(Identity(name: "Travel"))
    let model = Workspace(preferences: preferences, connection: .previewStartup(failure: nil, address: "192.0.2.14"))
    await model.unlockKeychain { _ in }
    let language = InterfaceLanguage.shared
    let previous = language.choice
    defer { language.choice = previous }
    language.choice = .russian
    #expect(tr("Checking servers · %@ of %@", 87, 88) == "Проверка серверов · 87 из 88")
    let sample = try exampleLibrary()
    let checks = exampleChecks(sample)
    model.previewServers(sample, checks: checks)
    for page in [Destination.overview, .servers, .settings, .identities, .profiles, .inspector] {
        model.destination = page
        let view = WorkspaceView(model: model).environment(\.colorScheme, .dark).environment(\.locale, language.locale)
        try saveWorkspaceImage(view, size: CGSize(width: 720, height: 535), directory: directory, name: "ru-" + page.rawValue)
        if page == .servers {
            try saveWorkspaceImage(view, size: CGSize(width: 1050, height: 760), directory: directory, name: "ru-subscriptions")
        }
    }
    for preset in Preset.allCases {
        preferences.identities[0].profile.policy = preset.policy
        let vpn = Workspace(preferences: preferences, connection: .previewStartup(failure: nil, address: "192.0.2.14"))
        await vpn.unlockKeychain { _ in }
        vpn.previewServers(sample, checks: checks)
        let view = WorkspaceView(model: vpn).environment(\.colorScheme, .dark).environment(\.locale, language.locale)
        try saveWorkspaceImage(view, size: CGSize(width: 1050, height: 690), directory: directory, name: "ru-" + preset.rawValue)
    }
    preferences.identities[0].profile.policy = Preset.chained.policy
    let starting = Workspace(preferences: preferences,
                             connection: .previewStartup(failure: nil, address: "192.0.2.14", phase: .starting))
    await starting.unlockKeychain { _ in }
    starting.previewServers(sample, checks: checks)
    try saveWorkspaceImage(WorkspaceView(model: starting).environment(\.colorScheme, .dark),
                           size: CGSize(width: 720, height: 535), directory: directory, name: "ru-starting")
    let empty = Workspace(preferences: preferences, connection: .previewStartup(failure: nil))
    await empty.unlockKeychain { _ in }
    empty.previewServers(.init(), checks: [])
    try saveWorkspaceImage(WorkspaceView(model: empty).environment(\.colorScheme, .dark),
                           size: CGSize(width: 720, height: 535), directory: directory, name: "ru-empty")
    preferences.seasonalThemes = true
    let seasonal = Workspace(preferences: preferences)
    await seasonal.unlockKeychain { _ in }
    seasonal.showSettings(.general)
    for month in [1, 4, 7, 10] {
        let calendar = Calendar(identifier: .gregorian)
        seasonal.refreshSeason(on: try #require(calendar.date(from: DateComponents(year: 2026, month: month, day: 1))))
        let view = WorkspaceView(model: seasonal).environment(\.colorScheme, .dark).environment(\.locale, language.locale)
        try saveWorkspaceImage(view, size: CGSize(width: 720, height: 535), directory: directory, name: "ru-" + seasonal.appearance.rawValue)
    }
    let editor = ProfileEditor(model: model, creatingIdentity: false, identityID: model.identity.id,
                               draft: model.identity.profile)
        .background(Appearance.system.surface).environment(\.colorScheme, .dark)
    try saveWorkspaceImage(editor, size: CGSize(width: 500, height: 455), directory: directory, name: "ru-editor")
}

@Test @MainActor func conflictingVPNAllowsIsolatedChecksButPreventsSystemLaunch() async {
    for failure: SystemHelper.Failure? in [nil, .conflict, .unauthorized, .recoveryRequired] {
        let model = Workspace(preferences: Preferences(), connection: .previewStartup(failure: failure))
        #expect(model.preparationKey == nil)
        await model.unlockKeychain { _ in }
        #expect((model.preparationKey != nil) == (failure == nil || failure == .conflict))
        #expect(model.canOpenConnection == (failure == nil))
        model.destination = .servers
        #expect(model.preparationKey == nil)
    }
}

@Test @MainActor func vectorIconsAreBundledAndThePreferenceSurvivesRelaunch() throws {
    #expect(AppIcon.wordmark?.isValid == true)
    #expect(AppIcon.lightWordmark?.isValid == true)
    var preferences = Preferences()
    let legacy = try JSONEncoder().encode(preferences)
    #expect(try JSONDecoder().decode(Preferences.self, from: legacy).dockIcon == nil)
    for icon in AppIcon.allCases {
        let image = try #require(icon.image)
        #expect(image.isValid && image.size == CGSize(width: 1024, height: 1024))
        preferences.dockIcon = icon
        let data = try JSONEncoder().encode(preferences)
        #expect(try JSONDecoder().decode(Preferences.self, from: data).dockIcon == icon)
    }
}

@Test @MainActor func expandedConnectionChecksCanScrollToTheLastField() throws {
    let content = ConnectionCheckContent {
        Text("Advanced connection checks")
        ForEach(0..<8, id: \.self) { _ in Text("VPN server check") }
        ProfileCheckFields(inputs: .constant(.standard), udp: true)
    }
    try verifyVerticalScroll(of: content.frame(width: 412), width: 412, height: 290)
}

@MainActor private func verifyVerticalScroll(of content: some View, width: CGFloat, height: CGFloat,
                                             minimumHeight: CGFloat = 0) throws {
    let host = NSHostingView(rootView: content)
    let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: width, height: height),
                          styleMask: [.titled], backing: .buffered, defer: false)
    window.contentView = host
    defer { window.contentView = nil }
    host.layoutSubtreeIfNeeded()
    func findScrollView(in view: NSView) -> NSScrollView? {
        if let scroll = view as? NSScrollView { return scroll }
        return view.subviews.lazy.compactMap { findScrollView(in: $0) }.first
    }
    let scroll = try #require(findScrollView(in: host))
    let document = try #require(scroll.documentView)
    #expect(document.frame.height >= minimumHeight)
    let bottom = document.frame.height - scroll.contentSize.height
    #expect(bottom > 0)
    scroll.contentView.scroll(to: NSPoint(x: 0, y: bottom))
    #expect(scroll.contentView.bounds.origin.y > 0)
}

@MainActor private func saveWorkspaceImage<V: View>(_ content: V, size: CGSize, directory: URL, name: String) throws {
    let host = NSHostingView(rootView: content.frame(width: size.width, height: size.height))
    host.sizingOptions = []
    let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.titled, .resizable], backing: .buffered, defer: false)
    window.contentView = host
    window.setContentSize(size)
    host.frame = NSRect(origin: .zero, size: size)
    host.layoutSubtreeIfNeeded()
    let bitmap = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
    host.cacheDisplay(in: host.bounds, to: bitmap)
    let png = try #require(bitmap.representation(using: .png, properties: [:]))
    try png.write(to: directory.appendingPathComponent(name + ".png"))
    window.contentView = nil
}

// Optional frame capture uses only synthetic credentials and the starting state.
@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_MOTION_FRAMES"] != nil))
@MainActor func renderConnectionMotion() async throws {
    let directory = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_MOTION_FRAMES"]))
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let library = try exampleLibrary()
    let language = InterfaceLanguage.shared
    let previous = language.choice
    defer { language.choice = previous }
    language.choice = .russian
    let model = Workspace(preferences: Preferences(), connection: .previewStartup(failure: nil, address: "192.0.2.14", phase: .starting))
    await model.unlockKeychain { _ in }
    model.previewServers(library, checks: exampleChecks(library))
    let view = WorkspaceView(model: model).environment(\.colorScheme, .dark).environment(\.locale, language.locale)
    let host = NSHostingView(rootView: view.frame(width: 720, height: 535))
    host.sizingOptions = []
    let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 720, height: 535),
                          styleMask: [.titled], backing: .buffered, defer: false)
    window.contentView = host
    defer { window.contentView = nil }
    host.layoutSubtreeIfNeeded()
    let rect = NSRect(x: 0, y: host.isFlipped ? 0 : 535 - 243, width: 720, height: 243)
    let bitmap = try #require(host.bitmapImageRepForCachingDisplay(in: rect))
    let clock = ContinuousClock()
    let start = clock.now
    for frame in 0..<45 {
        try await clock.sleep(until: start.advanced(by: .milliseconds(frame * 40)))
        host.cacheDisplay(in: rect, to: bitmap)
        let png = try #require(bitmap.representation(using: .png, properties: [:]))
        try png.write(to: directory.appendingPathComponent(String(format: "%03d.png", frame)))
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_WORKSPACE_SCREENSHOT"] != nil))
@MainActor func renderWorkspaceStatusAndKeychain() async throws {
    let directory = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_WORKSPACE_SCREENSHOT"]))
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)

    let language = InterfaceLanguage.shared
    let previous = language.choice
    defer { language.choice = previous }
    language.choice = .english
    let sample = SystemConnection.preview(detail: "Synthetic session · Tor only · UDP blocked",
        traffic: try TrafficSnapshot.decode(Data(#"{"downloadTotal":7036000,"uploadTotal":84000,"connections":[{"metadata":{"network":"tcp"},"chains":["Hide-Tor"]}]}"#.utf8)),
        routeNames: ["Hide-Tor": "Tor"],
        internet: .init(numericHTTPS: .passed, tunnelDNS: .passed, loopbackDNS: .passed,
                        systemDNS: .passed, ordinaryHTTPS: .passed, filterDelta: nil, time: .now),
        origin: .init(city: "Dublin", country: "Ireland", latitude: 53.35, longitude: -6.26),
        relays: [.init(city: "Amsterdam", country: "Netherlands", latitude: 52.37, longitude: 4.9),
                 .init(city: "Stockholm", country: "Sweden", latitude: 59.33, longitude: 18.07),
                 .init(city: "Vienna", country: "Austria", latitude: 48.21, longitude: 16.37)])
    var demo = Preferences()
    demo.identities[0].profile.policy = Preset.tor.policy
    demo.identities[0].profile.bridges = .off
    let preview = Workspace(preferences: demo, connection: sample)
    await preview.unlockKeychain { _ in }
    try saveWorkspaceImage(WorkspaceView(model: preview).environment(\.colorScheme, .dark),
                           size: CGSize(width: 1060, height: 858), directory: directory, name: "tor-preview")
    var publicDemo = demo
    publicDemo.identities[0].profile.policy = Preset.chained.policy
    publicDemo.identities.append(Identity(name: "Travel"))
    publicDemo.identities[0].profile.bridges = .automatic
    let gallery = Workspace(preferences: publicDemo, connection: .previewStartup(failure: nil, address: "192.0.2.14"))
    await gallery.unlockKeychain { _ in }
    let library = try exampleLibrary()
    gallery.previewServers(library, checks: exampleChecks(library))
    for page in [Destination.overview, .servers] {
        gallery.destination = page
        let view = WorkspaceView(model: gallery).environment(\.colorScheme, .dark).environment(\.locale, language.locale)
        try saveWorkspaceImage(view, size: CGSize(width: 1050, height: 760), directory: directory,
                               name: page == .overview ? "connection" : "subscriptions")
    }
    for page in [Destination.profiles, .identities, .inspector, .settings] {
        gallery.destination = page
        let view = WorkspaceView(model: gallery).environment(\.colorScheme, .dark).environment(\.locale, language.locale)
        try saveWorkspaceImage(view, size: CGSize(width: 830, height: 610), directory: directory,
                               name: "gallery-" + page.rawValue)
    }
    publicDemo.seasonalThemes = true
    let winter = Workspace(preferences: publicDemo)
    await winter.unlockKeychain { _ in }
    winter.refreshSeason(on: try #require(Calendar(identifier: .gregorian).date(from: DateComponents(year: 2026, month: 12, day: 24))))
    winter.showSettings(.general)
    try saveWorkspaceImage(WorkspaceView(model: winter).environment(\.colorScheme, .dark).environment(\.locale, language.locale),
                           size: CGSize(width: 830, height: 610), directory: directory, name: "gallery-Winter")
    let picker = AppIconPicker(selection: .constant(.alias)).padding(18).background(Appearance.system.surface)
        .environment(\.colorScheme, .dark).tint(Appearance.system.accent)
    try saveWorkspaceImage(picker, size: CGSize(width: 550, height: 200), directory: directory, name: "icons")

    let traffic = try TrafficSnapshot.decode(Data("""
    {"downloadTotal":1234567,"uploadTotal":456789,"connections":[
        {"metadata":{"network":"tcp"},"chains":["Hide-node-00000000-0000-0000-0000-000000000001"]},
        {"metadata":{"network":"udp"},"chains":["Hide-node-00000000-0000-0000-0000-000000000002"]},
        {"metadata":{"network":"tcp"},"chains":["Hide-Tor"]},
        {"metadata":{"network":"tcp"},"chains":["Unexpected"]}
    ]}
    """.utf8))
    let detail = "Tor over VPN · TCP 🇪🇺 Automatic selection – very long synthetic European route name · UDP 🇫🇮 Finland – another long synthetic name"
    let connection = SystemConnection.preview(detail: detail, traffic: traffic, routeNames: [
        "Hide-node-00000000-0000-0000-0000-000000000001": "🇪🇺 European Union · very long synthetic TCP server name",
        "Hide-node-00000000-0000-0000-0000-000000000002": "🇫🇮 Finland · very long synthetic UDP server name"
    ])
    for appearance in Appearance.allCases {
        var preferences = Preferences()
        let month = (1...12).first { Appearance.season(month: $0) == appearance }
        preferences.appearance = month == nil ? appearance : .system
        preferences.seasonalThemes = month != nil
        preferences.identities[0].profile.policy.udp = true
        let model = Workspace(preferences: preferences, connection: connection)
        await model.unlockKeychain { _ in }
        let idle = Workspace(preferences: preferences, connection: .previewStartup(failure: nil, address: "192.0.2.14"))
        idle.previewServers(library, checks: exampleChecks(library))
        if let month {
            let date = try #require(Calendar(identifier: .gregorian).date(from: DateComponents(year: 2026, month: month, day: 1)))
            model.refreshSeason(on: date)
            idle.refreshSeason(on: date)
        }
        await idle.unlockKeychain { _ in }
        let overview = WorkspaceView(model: idle).environment(\.colorScheme, appearance.scheme ?? .dark)
        try saveWorkspaceImage(overview, size: CGSize(width: 1050, height: 690), directory: directory,
                               name: "overview-" + appearance.rawValue.lowercased())
        try saveWorkspaceImage(overview, size: CGSize(width: 720, height: 535), directory: directory,
                               name: "narrow-" + appearance.rawValue.lowercased())
        let editor = ProfileEditor(model: idle, creatingIdentity: false, identityID: idle.identity.id,
                                   draft: idle.identity.profile)
            .background(appearance.surface).environment(\.colorScheme, appearance.scheme ?? .dark)
        try saveWorkspaceImage(editor, size: CGSize(width: 500, height: 440), directory: directory,
                               name: "profile-" + appearance.rawValue.lowercased())
        model.destination = .inspector
        let content = WorkspaceView(model: model).environment(\.colorScheme, appearance.scheme ?? .dark)
        try saveWorkspaceImage(content, size: CGSize(width: 720, height: 535), directory: directory, name: "126-status-\(appearance.rawValue.lowercased())")
        if appearance == .system {
            try saveWorkspaceImage(content, size: CGSize(width: 1050, height: 690), directory: directory, name: "126-status-standard")
        }
    }
    for (access, name) in [(Workspace.KeychainAccess.warning, "warning"), (.checking, "waiting"), (.denied, "denied")] {
        let content = KeychainExplanation(appearance: .system, access: access) {}
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Appearance.system.surface).environment(\.colorScheme, .dark).tint(Appearance.system.accent)
        try saveWorkspaceImage(content, size: CGSize(width: 720, height: 535), directory: directory, name: "126-keychain-\(name)")
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_AUDIT_SCREENSHOT"] != nil))
@MainActor func renderAuditAndSystemObservations() async throws {
    let directory = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_AUDIT_SCREENSHOT"]))
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let settings = TunnelSettings(stack: .mixed, mtu: .large, auditMode: true)
    for appearance in Appearance.allCases {
        let panel = TunnelSettingsPanel(settings: .constant(settings), tcp: .chained)
            .padding(24).background(appearance.surface)
            .environment(\.colorScheme, appearance.scheme ?? .dark).tint(appearance.accent)
        try saveWorkspaceImage(panel, size: CGSize(width: 640, height: 320), directory: directory,
                               name: "127-audit-\(appearance.rawValue.lowercased())")
    }
    let traffic = try TrafficSnapshot.decode(Data(#"{"downloadTotal":0,"uploadTotal":0,"connections":[]}"#.utf8))
    let observation = SystemPathObservation(ipv4: true, ipv6: false, resolver: true,
        counters: .init(received: 34_800, sent: 81_500), time: .now)
    let connection = SystemConnection.preview(detail: "Synthetic VPN session", traffic: traffic, routeNames: [:], observation: observation)
    var preferences = Preferences()
    preferences.appearance = .dark
    preferences.identities[0].tunnel = settings
    preferences.identities[0].profile.policy = Preset.vpn.policy
    let model = Workspace(preferences: preferences, connection: connection)
    await model.unlockKeychain { _ in }
    model.destination = .inspector
    let content = WorkspaceView(model: model).environment(\.colorScheme, .dark)
    try saveWorkspaceImage(content, size: CGSize(width: 1050, height: 950), directory: directory, name: "127-system-observations")
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_INTERNET_SCREENSHOT"] != nil))
@MainActor func renderInternetFailure() async throws {
    let directory = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_INTERNET_SCREENSHOT"]))
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let traffic = try TrafficSnapshot.decode(Data(#"{"downloadTotal":0,"uploadTotal":0,"connections":[]}"#.utf8))
    let observation = SystemPathObservation(ipv4: true, ipv6: true, resolver: true,
        counters: .init(received: 350, sent: 1800), time: .now)
    let check = SystemInternetCheck(numericHTTPS: .failed, tunnelDNS: .failed, loopbackDNS: .failed, systemDNS: .failed,
        ordinaryHTTPS: .skipped, filterDelta: .init(carrierSent: 5, carrierReceived: 0, tunnelSent: 12, blockedSent: 3), time: .now)
    let connection = SystemConnection.preview(detail: "Synthetic VPN session", traffic: traffic, routeNames: [:],
        observation: observation, internet: check)
    var preferences = Preferences()
    preferences.appearance = .system
    preferences.identities[0].profile.policy = Preset.vpn.policy
    let model = Workspace(preferences: preferences, connection: connection)
    await model.unlockKeychain { _ in }
    model.destination = .inspector
    let content = WorkspaceView(model: model).environment(\.colorScheme, .dark)
    try saveWorkspaceImage(content, size: CGSize(width: 1050, height: 1000), directory: directory, name: "128-internet-check")
    try saveWorkspaceImage(content, size: CGSize(width: 720, height: 535), directory: directory, name: "128-internet-check-compact")
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_EGRESS_SYSTEM_SCREENSHOT"] != nil))
@MainActor func renderSystemEgressObservations() async throws {
    let directory = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_EGRESS_SYSTEM_SCREENSHOT"]))
    let traffic = try TrafficSnapshot.decode(Data(#"{"downloadTotal":5000,"uploadTotal":2000,"connections":[]}"#.utf8))
    let check = SystemInternetCheck(numericHTTPS: .passed, tunnelDNS: .passed, loopbackDNS: .passed,
        systemDNS: .passed, ordinaryHTTPS: .passed, filterDelta: nil, time: .now)
    let addresses: [String?] = ["192.0.2.14", "192.0.2.14", "2001:db8::14", nil]
    let exits = zip(EgressTarget.all, addresses).map { EgressObservation(target: $0.0, address: $0.1) }
    let connection = SystemConnection.preview(detail: "Synthetic VPN session", traffic: traffic, routeNames: [:],
        internet: check, egress: exits, egressPlaces: [
            "192.0.2.14": .init(city: "Moscow", country: "Russia", latitude: 55.75, longitude: 37.62),
            "2001:db8::14": .init(city: "Amsterdam", country: "Netherlands", latitude: 52.37, longitude: 4.9)
        ])
    var preferences = Preferences()
    preferences.appearance = .dark
    preferences.identities[0].profile.policy = Preset.vpn.policy
    let model = Workspace(preferences: preferences, connection: connection)
    await model.unlockKeychain { _ in }
    model.destination = .inspector
    let content = WorkspaceView(model: model).environment(\.colorScheme, .dark)
    try saveWorkspaceImage(content, size: CGSize(width: 1050, height: 900), directory: directory, name: "131-system-egress")
}
#endif
