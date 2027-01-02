import SwiftUI

enum ServerScope: String, Sendable {
    case both = "TCP + UDP", tcp = "TCP", udp = "UDP"

    static func choices(for policy: Policy) -> [Self] {
        if policy.tcp == .tor { return policy.udp ? [.udp] : [] }
        return policy.udp ? [.both, .tcp, .udp] : [.tcp]
    }

    func selection(in preferences: VPNPreferences) -> UUID? {
        self == .udp ? preferences.udp : preferences.tcp
    }

    func accepts(udp: Bool) -> Bool { self == .tcp || udp }
}

extension ServerLibrary {
    // This pool never starts a tunnel. A comparison covers the whole library even when a route is pinned.
    var comparisonCandidates: VPNCandidates { VPNCandidates(nodes: nodes) }

    mutating func select(_ id: UUID?, for scope: ServerScope) throws {
        if let id {
            guard let node = nodes.first(where: { $0.id == id }) else {
                throw VPNCandidates.Unavailable.selection(scope == .udp ? .udp : .tcp)
            }
            guard scope.accepts(udp: node.supportsUDP) else { throw VPNCandidates.Unavailable.selection(.udp) }
        }
        if scope != .udp {
            preferences.tcp = id
            preferences.autoTCP = id == nil ? true : nil
        }
        if scope != .tcp {
            preferences.udp = id
            preferences.autoUDP = id == nil ? true : nil
        }
    }
}

// Keep credentials and subscription URLs out of the picker.
struct ServerOptions: Sendable {
    struct Entry: Identifiable, Sendable {
        let id: UUID
        let display: ServerPresentation
        let source: String?
        let udp: Bool
        let region: String?

        func matches(_ query: String) -> Bool {
            query.isEmpty || [display.title, display.protocolName, display.country, region, source]
                .compactMap { $0 }.contains { $0.localizedCaseInsensitiveContains(query) }
        }
    }

    let entries: [Entry]
    let preferences: VPNPreferences

    init(_ library: ServerLibrary) {
        preferences = library.preferences
        let locations = GeoLocation.lookup(library.nodes.map(\.server))
        var sources = [UUID: String]()
        for list in library.subscriptions {
            let title = list.displayName
            for id in list.nodeIDs { sources[id] = title }
        }
        entries = library.nodes.map { node in
            let display = node.presentation(in: locations)
            return Entry(id: node.id, display: display, source: sources[node.id], udp: node.supportsUDP,
                         region: display.regionCode.flatMap { Locale(identifier: "ru").localizedString(forRegionCode: $0) })
        }
    }

    var split: Bool { preferences.tcp != preferences.udp || preferences.autoTCP != preferences.autoUDP }

    func needsChoice(for policy: Policy) -> Bool {
        if preferences.needsChoice(for: policy) { return true }
        if policy.tcp != .tor, let tcp = preferences.tcp, !entries.contains(where: { $0.id == tcp }) { return true }
        if policy.udp, let udp = preferences.udp, !entries.contains(where: { $0.id == udp && $0.udp }) { return true }
        return false
    }

    @MainActor func title(for scope: ServerScope) -> String? {
        guard let id = scope.selection(in: preferences) else {
            return (scope == .udp ? preferences.autoUDP : preferences.autoTCP) == true ? tr("Auto") : nil
        }
        return entries.first { $0.id == id && scope.accepts(udp: $0.udp) }?.display.title
    }
}

/// A flat list across all subscriptions. The search and sort affect presentation only.
struct ServerSelection: View {
    let model: Workspace
    let options: ServerOptions
    @Binding var saving: Bool
    @State private var scope: ServerScope
    @State private var search = ""
    @State private var sortByLatency = false
    @State private var error: String?

    init(model: Workspace, options: ServerOptions, saving: Binding<Bool>) {
        self.model = model
        self.options = options
        _saving = saving
        _scope = State(initialValue: ServerScope.choices(for: model.identity.profile.policy).first ?? .tcp)
    }

    private var scopes: [ServerScope] { ServerScope.choices(for: model.identity.profile.policy) }

    var body: some View {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        let matches = query.isEmpty ? options.entries : options.entries.filter { $0.matches(query) }
        let rows = sortByLatency ? matches.sortedByLatency(model.connection.latencies, for: scope) : matches
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Text(tr(model.identity.profile.policy.tcp == .chained ? "VPN entry for Tor" :
                        scopes == [.udp] ? "UDP server" : "Servers"))
                    .font(.title3.weight(.semibold)).accessibilityAddTraits(.isHeader)
                Text("\(rows.count)").monospacedDigit().foregroundStyle(.secondary)
                Spacer(minLength: 0)
                if scopes.count > 1 {
                    Picker(tr("Transport"), selection: $scope) {
                        ForEach(scopes, id: \.self) { Text($0.rawValue).tag($0) }
                    }.labelsHidden().fixedSize()
                }
                Button { model.pingServers() } label: {
                    Label(tr("Ping all"), systemImage: "waveform.path.ecg")
                }
                .disabled(model.preparation.running || model.preparationKey == nil)
                .help(tr("Check all eligible VPN servers, including hidden rows."))
            }
            HStack(spacing: 10) {
                HStack(spacing: 7) {
                    Image(systemName: "magnifyingglass").foregroundStyle(.secondary).accessibilityHidden(true)
                    TextField(tr("Country, server or subscription"), text: $search).textFieldStyle(.plain)
                    if !search.isEmpty {
                        Button { search = "" } label: { Image(systemName: "xmark.circle.fill") }
                            .buttonStyle(.plain).accessibilityLabel(tr("Clear search"))
                    }
                }.padding(.horizontal, 9).frame(minHeight: 29)
                    .background(.primary.opacity(0.065), in: RoundedRectangle(cornerRadius: 8))
                LatencySortButton(enabled: $sortByLatency, scope: scope)
                let auto = isSelected(nil)
                Button { select(nil, for: scope) } label: {
                    Label(tr("Auto"), systemImage: auto ? "checkmark" : "bolt")
                }
                .accessibilityAddTraits(auto ? .isSelected : [])
                .help(tr("Auto · compare servers"))
            }
            if let error {
                Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(.red).font(.callout)
            }
            if rows.isEmpty {
                Text(tr("No matching servers")).foregroundStyle(.secondary).padding(.vertical, 12)
            } else {
                ScrollViewReader { reader in
                    ScrollView {
                        LazyVStack(spacing: 0) {
                            ForEach(rows) { item in
                                row(item).overlay(alignment: .bottom) {
                                    if item.id != rows.last?.id { Divider().padding(.leading, 42) }
                                }
                            }
                        }
                    }
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                    .hidePanel()
                    .onAppear {
                        if let selected = scope.selection(in: options.preferences) {
                            reader.scrollTo(selected, anchor: .center)
                        }
                    }
                }
            }
        }.disabled(saving)
    }

    private func isSelected(_ id: UUID?) -> Bool {
        let preferences = options.preferences
        guard scope != .both || !options.split, scope.selection(in: preferences) == id else { return false }
        return id != nil || (scope == .udp ? preferences.autoUDP : preferences.autoTCP) == true
    }

    private func row(_ item: ServerOptions.Entry) -> some View {
        let selected = isSelected(item.id)
        let split = scope == .both && options.split
        let tcp = split && options.preferences.tcp == item.id
        let udp = split && options.preferences.udp == item.id
        let marked = selected || tcp || udp
        let target = scope == .both && !item.udp ? ServerScope.tcp : scope
        let usable = target.accepts(udp: item.udp)
        return Button { select(item.id, for: target) } label: {
            HStack(spacing: 10) {
                Image(systemName: marked ? "checkmark.circle.fill" : "circle")
                    .font(.title3).foregroundStyle(marked ? model.appearance.accent : Color.secondary)
                    .frame(width: 20).accessibilityHidden(true)
                ImportedServerLabel(presentation: item.display).layoutPriority(1)
                if tcp || udp {
                    Text(tcp ? "TCP" : "UDP").font(.caption.bold()).foregroundStyle(model.appearance.accent)
                }
                Spacer(minLength: 2)
                if let warning = model.exitComparisons[item.id], warning.warning {
                    Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                        .accessibilityLabel(tr(warning.rawValue)).help(tr(warning.rawValue))
                }
                Text(item.source ?? tr("Manual")).font(.callout).foregroundStyle(.secondary)
                    .lineLimit(1).frame(maxWidth: 118, alignment: .trailing)
                if !usable {
                    Text(tr("TCP only")).foregroundStyle(.secondary).font(.callout).frame(minWidth: 94, alignment: .trailing)
                } else {
                    VStack(alignment: .trailing, spacing: 2) {
                        LatencyLabel(latency: model.connection.latencies[item.id], scope: target, checking: model.preparation.running)
                        if target != scope {
                            Text(tr("TCP only")).font(.caption).foregroundStyle(.secondary)
                        }
                    }.frame(minWidth: 94, alignment: .trailing)
                }
            }
            .padding(.horizontal, 12).frame(minHeight: 50)
            .background(marked ? model.appearance.sidebarSelection : .clear)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!usable)
        .help(target != scope ? tr("Only TCP changes. UDP keeps its current route.") : item.display.localizedSummary)
        .accessibilityAddTraits(marked ? .isSelected : [])
    }

    private func select(_ id: UUID?, for target: ServerScope) {
        guard !saving, !model.connection.busy else { return }
        let identity = model.identity.id
        saving = true
        error = nil
        Task {
            defer { saving = false }
            do {
                let updated = try await IdentityVault.perform {
                    try ServerOptions(ServerLibrary.update(identity) { try $0.select(id, for: target) })
                }
                guard model.identity.id == identity, model.destination == .overview else { return }
                model.didSelectServer(updated)
                if target == .tcp && scopes.contains(.udp) && updated.needsChoice(for: Preset.hybrid.policy) {
                    scope = .udp
                } else if target == .udp && scopes.contains(.tcp) && updated.needsChoice(for: Preset.chained.policy) {
                    scope = .tcp
                }
            } catch {
                self.error = tr((error as? LocalizedError)?.errorDescription ?? "Unable to save the server library in Keychain.")
            }
        }
    }
}
