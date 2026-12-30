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

    @MainActor func title(for scope: ServerScope) -> String {
        if scope == .both && split { return tr("Separate servers") }
        guard let id = scope.selection(in: preferences) else {
            return (scope == .udp ? preferences.autoUDP : preferences.autoTCP) == true
                ? tr("Auto · compare servers") : tr("Choose a server or Auto")
        }
        return entries.first { $0.id == id && scope.accepts(udp: $0.udp) }?.display.localizedSummary
            ?? tr("Unavailable · choose again")
    }
}

struct OverviewServers: View {
    let model: Workspace
    let options: ServerOptions?
    let failed: Bool

    var body: some View {
        let policy = model.identity.profile.policy
        if let primary = ServerScope.choices(for: policy).first {
            Button {
                if options?.entries.isEmpty == true { model.destination = .servers }
                else { model.showServerPicker(preferences: options?.preferences) }
            } label: {
                HStack(spacing: 12) {
                    Image(systemName: "server.rack").foregroundStyle(model.appearance.accent)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(policy.tcp == .chained ? tr("VPN entry for Tor") : primary == .udp ? tr("UDP server") : tr("VPN server"))
                            .font(.caption).foregroundStyle(.secondary)
                        if let options {
                            if primary == .both && options.split {
                                Text("TCP · " + options.title(for: .tcp)).lineLimit(1)
                                Text("UDP · " + options.title(for: .udp)).lineLimit(1)
                            } else {
                                Text(options.entries.isEmpty && options.preferences == VPNPreferences()
                                     ? tr("Add server…") : options.title(for: primary)).font(.headline).lineLimit(1)
                            }
                        } else {
                            Text(failed ? tr("Unavailable") : tr("Loading server library…"))
                        }
                    }
                    Spacer(minLength: 4)
                    if let preferences = options?.preferences {
                        let tcp = preferences.tcp.flatMap { model.connection.latencies[$0]?.tcp }
                        let udp = preferences.udp.flatMap { model.connection.latencies[$0]?.udp }
                        if (primary != .udp && tcp != nil) || (primary != .tcp && udp != nil) {
                            LatencyLabel(latency: .init(tcp: tcp, udp: udp), scope: primary)
                        }
                    }
                    Text(tr("Choose…")).fixedSize().foregroundStyle(model.appearance.accent)
                    Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                }
                .padding(12).background(.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 10))
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
        if policy.tcp.usesTor {
            Label(policy.tcp == .chained ? tr("The VPN is the first hop. Tor chooses the exit.")
                  : tr("Tor chooses the TCP route and exit. Manage bridges in Tor."),
                  systemImage: "network").font(.callout).foregroundStyle(.secondary)
        }
    }
}

struct ServerSelection: View {
    let model: Workspace
    let identity: Identity
    @State private var options: ServerOptions?
    @State private var scope: ServerScope
    @State private var search = ""
    @State private var saving = false
    @State private var sortByLatency = false
    @State private var error: String?
    @Environment(\.dismiss) private var dismiss

    init(model: Workspace, options: ServerOptions? = nil) {
        self.model = model
        identity = model.identity
        _options = State(initialValue: options)
        _scope = State(initialValue: ServerScope.choices(for: model.identity.profile.policy).first ?? .tcp)
    }

    var body: some View {
        let scopes = ServerScope.choices(for: identity.profile.policy)
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label(tr("Choose server"), systemImage: "server.rack").font(.title2.bold())
                Spacer()
                Button(tr("Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
            }
            HStack {
                Text(identity.name + " · " + tr(identity.profile.policy.title)).lineLimit(1)
                Spacer()
                if model.preparation.running {
                    Text(model.preparation.label).monospacedDigit().lineLimit(1)
                } else if model.preparationKey != nil {
                    Button {
                        model.connection.resetServerMeasurements()
                        model.serverRevision += 1
                    } label: {
                        Label(tr("Check again"), systemImage: "arrow.clockwise")
                    }.buttonStyle(.borderless).fixedSize()
                }
            }.foregroundStyle(.secondary).font(.callout)
            if case .failed = model.preparation {
                Text(model.preparation.label).font(.callout).foregroundStyle(.secondary)
            }
            if let options {
                if scopes.count > 1 {
                    Picker(tr("Transport"), selection: $scope) {
                        ForEach(scopes, id: \.self) { Text($0.rawValue).tag($0) }
                    }.pickerStyle(.segmented)
                }
                HStack {
                    TextField(tr("Search by country, server or subscription"), text: $search)
                        .textFieldStyle(.roundedBorder)
                    LatencySortButton(enabled: $sortByLatency, scope: scope)
                }
                let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
                let latencies = model.connection.latencies
                let filtered = options.entries.filter { scope.accepts(udp: $0.udp) && $0.matches(query) }
                let rows = sortByLatency ? filtered.sortedByLatency(latencies, for: scope) : filtered
                let split = scope == .both && options.split
                let current = scope.selection(in: options.preferences)
                Button { select(nil) } label: {
                    HStack {
                        Label(tr("Auto · compare servers"), systemImage: "bolt")
                        Spacer()
                        if current == nil && !split && (scope == .udp ? options.preferences.autoUDP : options.preferences.autoTCP) == true { Image(systemName: "checkmark").foregroundStyle(.tint) }
                    }.padding(10).contentShape(Rectangle())
                }.buttonStyle(.plain).hidePanel()
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(rows) { item in
                            let selected = !split && item.id == current
                            Button { select(item.id) } label: {
                                HStack(spacing: 12) {
                                    ImportedServerLabel(presentation: item.display)
                                    Spacer()
                                    Text(item.source ?? tr("Manual")).font(.caption).foregroundStyle(.secondary)
                                        .lineLimit(1).frame(maxWidth: 94, alignment: .trailing)
                                    LatencyLabel(latency: latencies[item.id], scope: scope, checking: model.preparation.running)
                                        .frame(minWidth: 82, alignment: .trailing)
                                    Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                                        .foregroundStyle(selected ? model.appearance.accent : Color.secondary)
                                }.padding(10).contentShape(Rectangle())
                            }.buttonStyle(.plain).accessibilityAddTraits(selected ? .isSelected : [])
                            Divider().padding(.leading, 10)
                        }
                        if rows.isEmpty {
                            Text(tr("No matching servers")).foregroundStyle(.secondary).padding()
                        }
                    }
                }.hidePanel()
                if scopes.count > 1 {
                    Text(scope == .tcp ? tr("Only TCP changes. UDP keeps its current route.") :
                         scope == .udp ? tr("Only UDP changes. TCP keeps its current route.") :
                         tr("Only servers with UDP enabled are shown. Select TCP to choose a TCP-only server."))
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                if identity.profile.policy.tcp == .chained {
                    Text(tr("The VPN is the first hop. Tor chooses the exit.")).font(.callout)
                }
                Text(tr("A manual choice stays fixed. Server country may differ from the exit country."))
                    .font(.caption).foregroundStyle(.secondary)
            } else if error == nil { ProgressView() }
            if let error { Text(error).foregroundStyle(.red) }
            Button(tr("Open server lists")) { model.destination = .servers; dismiss() }
        }
        .padding(22).frame(width: 510, height: 515, alignment: .topLeading)
        .background(model.appearance.surface)
        .tint(model.appearance.accent)
        .disabled(saving).interactiveDismissDisabled(saving)
        .task(id: model.refreshRevision) {
            guard options == nil || model.refreshRevision > 0 else { return }
            do {
                let result = try await IdentityVault.perform { [id = identity.id] in try ServerOptions(ServerLibrary.load(id)) }
                if scope == .both && result.split {
                    if result.needsChoice(for: Preset.hybrid.policy) { scope = .udp }
                    else if result.needsChoice(for: Preset.chained.policy) { scope = .tcp }
                }
                options = result
            } catch {
                self.error = tr("Unable to unlock the saved server library in macOS Keychain.")
            }
        }
    }

    private func select(_ id: UUID?) {
        guard !saving, !model.connection.busy, model.identity == identity else { return }
        saving = true
        let target = scope
        Task {
            defer { saving = false }
            do {
                try await IdentityVault.perform { [key = identity.id] in
                    _ = try ServerLibrary.update(key) { try $0.select(id, for: target) }
                }
                model.sheet = nil
                model.serverRevision += 1
            } catch {
                self.error = tr((error as? LocalizedError)?.errorDescription ?? "Unable to save the server library in Keychain.")
            }
        }
    }
}
