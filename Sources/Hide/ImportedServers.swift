import SwiftUI
import UniformTypeIdentifiers

struct ImportedServers: View {
    let identity: Identity
    var prefilledAddress: String? = nil
    var onPrefillUsed: () -> Void = {}
    var connection: SystemConnection?
    var originalIP: String?
    var reviewRouting: () -> Void = {}
    var showSettings = false
    var showLists: () -> Void = {}
    var importManual: (() -> Void)?
    var failedRefreshes: Set<UUID> = []
    @Binding var exitComparisons: [UUID: EgressProbe.Comparison]

    private enum Group: Hashable { case manual, subscription(UUID) }
    private struct Edit: Identifiable {
        let id = UUID()
        var subscription: VPNSubscription?
        var address = ""
    }

    @State private var library: ServerLibrary?
    @State private var group = Group.manual
    @State private var editor: Edit?
    @State private var request: SubscriptionImport?
    @State private var refreshServer: UUID?
    @State private var protectedTarget: VPNSubscription?
    @State private var choosingEngine = false
    @State private var directRefresh: VPNSubscription?
    @State private var removingSubscription: VPNSubscription?
    @State private var removingNode: ImportedNode?
    @State private var checkingEgress: ImportedNode?
    @State private var checkingServers = false
    @State private var search = ""
    @State private var removingManualServers = false
    @State private var error: String?
    @State private var status: String?
    @State private var saving = false

    init(identity: Identity, prefilledAddress: String? = nil, onPrefillUsed: @escaping () -> Void = {},
         failedRefreshes: Set<UUID> = [], exitComparisons: Binding<[UUID: EgressProbe.Comparison]> = .constant([:]),
         connection: SystemConnection? = nil, originalIP: String? = nil, reviewRouting: @escaping () -> Void = {},
         showSettings: Bool = false, showLists: @escaping () -> Void = {}, importManual: (() -> Void)? = nil) {
        self.identity = identity
        self.prefilledAddress = prefilledAddress
        self.onPrefillUsed = onPrefillUsed
        self.failedRefreshes = failedRefreshes
        self.connection = connection
        self.originalIP = originalIP
        self.reviewRouting = reviewRouting
        self.showSettings = showSettings
        self.showLists = showLists
        self.importManual = importManual
        _exitComparisons = exitComparisons
    }

    #if DEBUG
    init(preview identity: Identity, library: ServerLibrary, subscription: UUID) {
        self.identity = identity
        _exitComparisons = .constant([:])
        _library = State(initialValue: library)
        _group = State(initialValue: .subscription(subscription))
    }
    #endif

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let library {
                if showSettings {
                    if library.nodes.isEmpty && library.preferences == VPNPreferences() {
                        ContentUnavailableView {
                            Label(tr("No saved servers"), systemImage: "server.rack")
                        } description: {
                            Text(tr("Add a subscription or import a server to choose a route."))
                        } actions: {
                            Button(tr("Open server lists"), action: showLists)
                        }
                    } else {
                        routeChoices(library).padding(16).hidePanel()
                    }
                    ForEach(library.subscriptionsByName) { subscription in
                        refreshSettings(subscription, library: library)
                    }
                    udpSettings(library)
                } else {
                    groupTabs(library)
                    if case .subscription(let id) = group, let subscription = library.subscriptions.first(where: { $0.id == id }) {
                        subscriptionDetails(subscription, library: library)
                    }
                }
                if saving {
                    ProgressView(tr("Saving to Keychain…"))
                } else if let request {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text(tr("Downloading “%@”…", request.subscription.displayName)).foregroundStyle(.secondary)
                        Spacer()
                        Button(tr("Cancel")) { self.request = nil; status = tr("Download cancelled. Saved servers were kept.") }
                    }
                }
                if let status { Text(status).font(.callout).foregroundStyle(.secondary) }
                if let error { Text(tr(error)).font(.callout).foregroundStyle(.red) }
                if !showSettings {
                    serverList(library).padding(16).hidePanel().disabled(request != nil || saving)
                }
            } else if let error {
                Label(error, systemImage: "lock.shield").foregroundStyle(.secondary)
                Button(tr("Retry")) { Task { await load() } }
            } else {
                ProgressView(tr("Loading server library…"))
            }
        }
        .task(id: identity.id) {
            if library == nil { await load() }
            presentPrefill()
        }
        .onChange(of: prefilledAddress) { presentPrefill() }
        .sheet(item: $editor) { edit in
            SubscriptionEditor(subscription: edit.subscription, address: edit.address) { name, address, binding in
                await saveSubscription(edit.subscription, name: name, address: address, binding: binding)
            }
        }
        .sheet(item: $checkingEgress) { node in
            ServerEgressView(node: node, identity: identity, originalIP: originalIP) { result in
                connection?.exitDetails[node.id] = result
                exitComparisons[node.id] = EgressProbe.Comparison.assess(result, original: originalIP)
            }
        }
        .sheet(isPresented: $checkingServers) {
            if let library {
                let name = library.subscriptions.first { Group.subscription($0.id) == group }?.displayName ?? tr("Manual")
                ServerHealthView(identity: identity, listName: name, nodes: visibleNodes(library),
                                 exitComparisons: $exitComparisons, originalIP: originalIP, connection: connection)
            }
        }
        .fileImporter(isPresented: $choosingEngine, allowedContentTypes: [.item]) { result in
            if let subscription = protectedTarget, case .success(let engine) = result {
                startImport(subscription, path: .vpn(engine, refreshServer))
            }
            protectedTarget = nil
        }
        .task(id: request?.id) {
            guard let current = request, let library else { return }
            defer { if request?.id == current.id { request = nil } }
            do {
                let preferred = library.nodes.filter { exitComparisons[$0.id] == .same }
                let remaining = library.nodes.filter { exitComparisons[$0.id] != .same }
                let imported = try await current.download(identity: identity.id, nodes: preferred + remaining)
                try Task.checkCancellation()
                guard request?.id == current.id else { return }
                saving = true
                defer { saving = false }
                self.library = try await current.save(imported, identity: identity.id)
                if let refreshServer, self.library?.nodes.contains(where: { $0.id == refreshServer }) != true {
                    self.refreshServer = nil
                }
                connection?.clearServerEvidence()
                status = tr("%@ supported servers saved · %@ skipped.", imported.configuration.nodes.count, imported.configuration.rejected)
                error = nil
            } catch {
                if !Task.isCancelled && request?.id == current.id { self.error = SubscriptionImport.message(for: error) }
            }
        }
        .confirmationDialog(tr("Refresh over your current network?"), isPresented: Binding(
            get: { directRefresh != nil }, set: { if !$0 { directRefresh = nil } }
        ), presenting: directRefresh) { subscription in
            Button(tr("Refresh")) { startImport(subscription, path: .currentNetwork) }
        } message: { subscription in
            Text(subscription.deviceBinding ? tr("The provider receives your current IP address and persistent Hide! device ID.") : tr("The provider receives your current IP address."))
        }
        .confirmationDialog(tr("Remove this subscription and its servers?"), isPresented: Binding(
            get: { removingSubscription != nil }, set: { if !$0 { removingSubscription = nil } }
        ), presenting: removingSubscription) { subscription in
            Button(tr("Remove subscription"), role: .destructive) {
                Task { if await persist({ $0.removeSubscription(subscription.id) }) { selectFirstGroup() } }
            }
        } message: { subscription in
            Text(tr("Remove “%@” and its server list from this identity?", subscription.displayName))
        }
        .confirmationDialog(tr("Remove this server?"), isPresented: Binding(
            get: { removingNode != nil }, set: { if !$0 { removingNode = nil } }
        ), presenting: removingNode) { node in
            Button(tr("Remove server"), role: .destructive) { Task { await persist { $0.removeNode(node.id) } } }
        } message: { node in
            Text(tr("Remove %@ from this identity?", node.name))
        }
        .confirmationDialog(tr("Remove all manual servers?"), isPresented: $removingManualServers) {
            Button(tr("Remove all manual servers"), role: .destructive) {
                Task { if await persist({ $0.removeManualServers() }) { group = .manual } }
            }
        } message: {
            Text(tr("Remove %@ servers from Manual. Subscription lists are preserved.", library?.manualNodes.count ?? 0))
        }
    }

    @ViewBuilder private func udpSettings(_ library: ServerLibrary) -> some View {
        let nodes = library.nodes.filter { $0.kind == .vless }
        if !nodes.isEmpty {
            DisclosureGroup(tr("Allow UDP on VLESS servers")) {
                Text(tr("The server must support UDP. Reachability is not verified."))
                    .font(.caption).foregroundStyle(.secondary)
                LazyVStack(alignment: .leading, spacing: 10) {
                    ForEach(nodes) { node in
                        Toggle(node.displayName, isOn: Binding(get: { node.supportsUDP }, set: { enabled in
                            Task { await persist { library in
                                guard let index = library.nodes.firstIndex(where: { $0.id == node.id }) else { return }
                                library.nodes[index].options["udp"] = .flag(enabled)
                            } }
                        }))
                    }
                }.toggleStyle(.switch).controlSize(.small)
            }.padding(16).hidePanel().disabled(saving)
        }
    }

    private func refreshSettings(_ subscription: VPNSubscription, library: ServerLibrary) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(subscription.displayName, systemImage: "link").font(.headline).lineLimit(1)
            Toggle(tr("Happ-compatible device binding"), isOn: Binding(get: { subscription.deviceBinding }, set: { enabled in
                Task { await persist { library in
                    guard let index = library.subscriptions.firstIndex(where: { $0.id == subscription.id }) else { return }
                    library.subscriptions[index].deviceBinding = enabled
                } }
            })).help(tr("Sends the persistent Hide! installation ID and macOS information during subscription requests. The provider may count it as a device."))
            if !subscription.legacyCandidates.isEmpty {
                Text(tr("Refresh to match previously imported servers to this subscription. Unmatched servers remain in Manual."))
                    .font(.callout).foregroundStyle(.secondary)
            }
            if !library.nodes.isEmpty {
                Toggle(tr("Refresh daily through VPN"), isOn: Binding(get: { subscription.dailyRefresh == true }, set: { enabled in
                    Task { await persist { library in
                        guard let index = library.subscriptions.firstIndex(where: { $0.id == subscription.id }),
                              library.subscriptions[index].address == subscription.address else { return }
                        library.subscriptions[index].dailyRefresh = enabled
                    } }
                })).disabled(PinnedMihomo.bundled == nil)
                Text(PinnedMihomo.bundled == nil ? tr("Daily refresh requires the packaged app.") :
                     tr("While Hide! is open and idle, the active identity uses its TCP choice and protected DNS. Refresh pauses in Servers and during a tunnel session."))
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .toggleStyle(.switch).controlSize(.small)
        .padding(16).hidePanel().disabled(saving)
    }

    private func routeChoices(_ library: ServerLibrary) -> some View {
        VStack(alignment: .leading, spacing: 9) {
            Label(tr("Profile routes"), systemImage: "arrow.triangle.branch").font(.headline)
            ServerChoice(title: tr("TCP · VPN entry"), nodes: library.nodes, selection: choice(.tcp), autoLabel: tr("Auto · compare servers"))
            ServerChoice(title: "UDP · VPN", nodes: library.nodes.filter(\.supportsUDP), selection: choice(.udp), autoLabel: tr("Auto · compare servers"))
            Text(tr("Auto compares eligible servers when connecting. Reconnects under a firewall block use the saved order. Manual choices stay fixed."))
                .font(.callout).foregroundStyle(.secondary)
        }.disabled(request != nil || saving)
    }

    private func groupTabs(_ library: ServerLibrary) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Button { editor = Edit() } label: { Label(tr("Add subscription…"), systemImage: "plus") }
                    .buttonStyle(.borderedProminent)
                if let importManual { Button(tr("Import server…"), action: importManual) }
                Spacer(minLength: 0)
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 6) { tabItems(library) }.fixedSize(horizontal: true, vertical: false)
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 150, maximum: 240), spacing: 6)], alignment: .leading, spacing: 6) {
                    tabItems(library)
                }
            }
        }.disabled(request != nil || saving)
    }

    @ViewBuilder private func tabItems(_ library: ServerLibrary) -> some View {
        ForEach(library.subscriptionsByName) { subscription in
            tab(subscription.displayName, icon: "link", count: subscription.nodeIDs.count,
                selection: .subscription(subscription.id))
        }
        tab(tr("Manual"), icon: "tray", count: library.manualNodes.count, selection: .manual)
            .contextMenu {
                Button(tr("Remove all manual servers…"), role: .destructive) { removingManualServers = true }
                    .disabled(library.manualNodes.isEmpty || request != nil)
            }
    }

    private func tab(_ title: String, icon: String, count: Int, selection: Group) -> some View {
        Button {
            group = selection
            search = ""
            status = nil
            error = nil
        } label: {
            HStack(spacing: 6) {
                Image(systemName: icon)
                Text(title).lineLimit(1).truncationMode(.tail)
                Text("\(count)").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
            }
            .padding(.horizontal, 10).padding(.vertical, 8)
            .frame(maxWidth: 240, alignment: .leading)
            .background {
                if group == selection { RoundedRectangle(cornerRadius: 7).fill(.tint.opacity(0.16)) }
                else { RoundedRectangle(cornerRadius: 7).fill(.primary.opacity(0.04)) }
            }
            .overlay { if group == selection { RoundedRectangle(cornerRadius: 7).strokeBorder(.tint.opacity(0.45)) } }
        }
        .buttonStyle(.plain)
        .help(title)
        .accessibilityLabel(tr("%@, %@ servers", title, count))
        .accessibilityAddTraits(group == selection ? .isSelected : [])
    }

    private func subscriptionDetails(_ subscription: VPNSubscription, library: ServerLibrary) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Label(subscription.displayName, systemImage: "link").font(.headline).lineLimit(1)
                    if let date = subscription.lastUpdated {
                        Text(tr("Updated ") + date.formatted(date: .abbreviated, time: .shortened))
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                        Text(subscription.nodeIDs.isEmpty ? tr("Subscription · awaiting first download") : tr("Subscription · awaiting refresh of the changed link"))
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                Button(tr("Edit…")) { editor = Edit(subscription: subscription) }
                Button(role: .destructive) { removingSubscription = subscription } label: { Image(systemName: "trash") }
                    .help(tr("Remove subscription and its servers")).accessibilityLabel(tr("Remove subscription"))
            }
            SubscriptionAllowance(usage: subscription.usage)
            let observations = subscription.nodeIDs.compactMap { exitComparisons[$0] }
            let warnings = observations.filter(\.warning).count
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Label(tr("Provider routing"), systemImage: "arrow.triangle.branch").font(.headline)
                    Spacer()
                    Button(tr("Review routes…"), action: reviewRouting)
                }
                if let routing = subscription.providerRouting {
                    Text(routing.geoSummary + tr(" · %@ omitted", routing.omittedRules))
                    if let tags = routing.geoTags { Text(tags.joined(separator: " · ")) }
                } else {
                    Text(tr("No GeoIP or GeoSite lists found in the subscription."))
                }
                if warnings > 0 {
                    Label(tr("Possible bypass or destination routing on %@ servers", warnings), systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                }
                Text(tr("Exit IPs can reveal differences, but cannot prove hidden rules."))
                    .foregroundStyle(.secondary)
            }
            .font(.callout).fixedSize(horizontal: false, vertical: true)
            Divider()
            if failedRefreshes.contains(subscription.id), subscription.isDue(at: .now) {
                Label(tr("Daily VPN refresh failed. Saved servers were kept."), systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(.orange)
            }
            if !library.nodes.isEmpty {
                ServerChoice(title: tr("Refresh through"), nodes: library.nodes, selection: $refreshServer)
            }
            HStack {
                if !library.nodes.isEmpty {
                    Button(tr("Refresh via VPN")) {
                        if let engine = PinnedMihomo.bundled { startImport(subscription, path: .vpn(engine, refreshServer)) }
                        else { protectedTarget = subscription; choosingEngine = true }
                    }.buttonStyle(.borderedProminent)
                        .disabled(refreshServer != nil && !library.nodes.contains { $0.id == refreshServer })
                }
                Button(tr("Use current network…")) { directRefresh = subscription }
            }
        }
        .padding(16).hidePanel()
        .disabled(request != nil || saving)
    }

    private func serverList(_ library: ServerLibrary) -> some View {
        let all = visibleNodes(library)
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        let nodes = query.isEmpty ? all : all.filter {
            $0.name.localizedCaseInsensitiveContains(query) || $0.protocolName.localizedCaseInsensitiveContains(query)
        }
        let locations = GeoLocation.lookup(nodes.map(\.server))
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(tr("%@ servers · %@ with UDP configured", all.count, all.filter(\.supportsUDP).count))
                    .font(.callout).foregroundStyle(.secondary)
                Spacer()
                Button(tr("Check servers…")) { checkingServers = true }.disabled(all.isEmpty)
            }
            if !all.isEmpty {
                HStack {
                    Image(systemName: "magnifyingglass").foregroundStyle(.secondary).accessibilityHidden(true)
                    TextField(tr("Search by name or protocol"), text: $search).textFieldStyle(.plain)
                    if !search.isEmpty {
                        Button { search = "" } label: { Image(systemName: "xmark.circle.fill") }
                            .buttonStyle(.plain).accessibilityLabel(tr("Clear search"))
                    }
                }.padding(9).background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
            }
            if nodes.isEmpty {
                Text(all.isEmpty ? tr("No servers in this list yet.") : tr("No matching servers")).foregroundStyle(.secondary)
            }
            ForEach(Array(nodes.enumerated()), id: \.element.id) { index, node in
                HStack {
                    ImportedServerLabel(presentation: node.presentation(in: locations))
                    Spacer(minLength: 8)
                    Button { checkingEgress = node } label: { Image(systemName: "globe") }
                        .help(tr("Check exit IPs by destination")).accessibilityLabel(tr("Check exit IPs for %@", node.name))
                    Button { if index > 0 { move(node.id, next: nodes[index - 1].id) } } label: { Image(systemName: "chevron.up") }
                        .accessibilityLabel(tr("Move %@ up", node.name)).disabled(!query.isEmpty || index == 0)
                    Button { if index + 1 < nodes.count { move(node.id, next: nodes[index + 1].id) } } label: { Image(systemName: "chevron.down") }
                        .accessibilityLabel(tr("Move %@ down", node.name)).disabled(!query.isEmpty || index == nodes.count - 1)
                    Button { removingNode = node } label: { Image(systemName: "trash") }
                        .accessibilityLabel(tr("Remove %@", node.name))
                }
                if let comparison = exitComparisons[node.id] {
                    Label(tr(comparison.rawValue), systemImage: comparison.warning ? "exclamationmark.triangle" : "arrow.triangle.branch")
                        .font(.caption).foregroundStyle(comparison.warning ? Color.orange : Color.secondary)
                }
                Divider()
            }
        }
    }

    private func visibleNodes(_ library: ServerLibrary) -> [ImportedNode] {
        switch group {
        case .manual: library.manualNodes
        case .subscription(let id): library.nodes(in: id)
        }
    }

    private func choice(_ transport: Transport) -> Binding<UUID?> {
        Binding(get: { library?.preferences[transport] }, set: { value in
            Task { await persist { $0.preferences[transport] = value } }
        })
    }

    private func load() async {
        error = nil
        do {
            let loaded = try await IdentityVault.perform { [id = identity.id] in try ServerLibrary.load(id) }
            try Task.checkCancellation()
            library = loaded
            refreshServer = library?.preferences.tcp
            selectFirstGroup()
            error = nil
        } catch {
            guard !Task.isCancelled else { return }
            library = nil
            self.error = tr("Unable to unlock the saved server library in macOS Keychain.")
        }
    }

    private func selectFirstGroup() {
        group = library?.subscriptionsByName.first.map { .subscription($0.id) } ?? .manual
    }

    private func presentPrefill() {
        guard let prefilledAddress, library != nil else { return }
        editor = Edit(address: prefilledAddress)
        onPrefillUsed()
    }

    @discardableResult private func persist(_ change: @escaping @Sendable (inout ServerLibrary) throws -> Void) async -> Bool {
        guard !saving else { return false }
        saving = true
        defer { saving = false }
        do {
            library = try await IdentityVault.perform { [id = identity.id] in try ServerLibrary.update(id, change) }
            error = nil
            return true
        } catch {
            self.error = tr((error as? LocalizedError)?.errorDescription ?? "Unable to save the server library in Keychain.")
            return false
        }
    }

    private func move(_ id: UUID, next: UUID) {
        Task {
            await persist { library in
                guard let from = library.nodes.firstIndex(where: { $0.id == id }),
                      let to = library.nodes.firstIndex(where: { $0.id == next }) else { return }
                library.nodes.swapAt(from, to)
            }
        }
    }

    private func saveSubscription(_ previous: VPNSubscription?, name: String, address: String, binding: Bool) async -> String? {
        let id = previous?.id ?? UUID()
        if library?.subscriptions.contains(where: { $0.id != id && $0.address == address }) == true {
            return tr("This subscription link is already saved. Choose its tab to refresh it.")
        }
        guard await persist({ library in
            var title = name
            var number = 2
            while library.subscriptions.contains(where: { $0.id != id && $0.name.localizedCaseInsensitiveCompare(title) == .orderedSame }) {
                title = "\(name) \(number)"
                number += 1
            }
            if let index = library.subscriptions.firstIndex(where: { $0.id == id }) {
                library.subscriptions[index].name = title
                if library.subscriptions[index].address != address {
                    library.subscriptions[index].dailyRefresh = nil
                    library.subscriptions[index].legacyCandidates = []
                    library.subscriptions[index].lastUpdated = nil
                    library.subscriptions[index].usage = nil
                    library.subscriptions[index].providerRouting = nil
                }
                library.subscriptions[index].address = address
                library.subscriptions[index].deviceBinding = binding
            } else {
                library.subscriptions.append(.init(id: id, name: title, address: address, deviceBinding: binding))
            }
        }) else { return error ?? tr("Unable to save subscription.") }
        group = .subscription(id)
        if previous?.address != address, let subscription = library?.subscriptions.first(where: { $0.id == id }) {
            startImport(subscription, path: .currentNetwork)
        }
        return nil
    }

    private func startImport(_ subscription: VPNSubscription, path: SubscriptionImport.Path) {
        guard request == nil else { return }
        request = SubscriptionImport(subscription: subscription, path: path)
        status = nil
        error = nil
    }
}

private struct SubscriptionAllowance: View {
    let usage: SubscriptionUsage?

    private var allowance: String {
        if let remaining = usage?.remaining, let total = usage?.total {
            return tr("%@ of %@ left", ByteCountFormatter.string(fromByteCount: remaining, countStyle: .file), ByteCountFormatter.string(fromByteCount: total, countStyle: .file))
        }
        if usage?.total == 0 { return tr("No limit reported") }
        return tr("Not reported")
    }

    private var expiration: String {
        if let date = usage?.expiresAt {
            return (date <= .now ? tr("Expired · ") : "") + date.formatted(date: .abbreviated, time: .shortened)
        }
        return usage?.expire == 0 ? tr("No expiry reported") : tr("Not reported")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            metric(tr("Traffic remaining"), icon: "chart.bar", value: allowance)
            if let remaining = usage?.remaining, let total = usage?.total {
                GeometryReader { geometry in
                    ZStack(alignment: .leading) {
                        Capsule().fill(.primary.opacity(0.1))
                        Capsule().fill(.tint)
                            .frame(width: geometry.size.width * Double(remaining) / Double(total))
                    }
                }
                    .frame(height: 5)
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel(tr("Remaining subscription traffic"))
                    .accessibilityValue(allowance)
            }
            metric(tr("Expiration"), icon: "calendar", value: expiration)
        }
        .padding(10).background(.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 7))
    }

    private func metric(_ title: String, icon: String, value: String) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 8) {
                Label(title, systemImage: icon).foregroundStyle(.secondary).fixedSize()
                Spacer(minLength: 8)
                Text(value).fontWeight(.medium).fixedSize()
            }
            VStack(alignment: .leading, spacing: 4) {
                Label(title, systemImage: icon).foregroundStyle(.secondary)
                Text(value).fontWeight(.medium).fixedSize(horizontal: false, vertical: true)
            }
        }
        .font(.callout)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct ServerChoice: View {
    let title: String
    let nodes: [ImportedNode]
    @Binding var selection: UUID?
    var autoLabel = tr("Auto · server order")

    private var missing: Bool {
        selection != nil && !nodes.contains { $0.id == selection }
    }

    var body: some View {
        let locations = GeoLocation.lookup(nodes.map(\.server))
        HStack(spacing: 12) {
            Text(title).font(.callout.weight(.medium)).fixedSize()
            Spacer(minLength: 0)
            Picker(title, selection: $selection) {
                Text(autoLabel).tag(nil as UUID?)
                if missing { Text(tr("Unavailable · choose again")).tag(selection) }
                ForEach(Array(nodes.enumerated()), id: \.element.id) { index, node in
                    Text("\(index + 1) · \(node.presentation(in: locations).summary) · \(node.protocolName)").tag(Optional(node.id))
                }
            }
            .labelsHidden().lineLimit(1).truncationMode(.middle)
            .frame(minWidth: 100, maxWidth: 300)
            .accessibilityLabel(title)
            .help(nodes.first { $0.id == selection }?.presentation(in: locations).summary ?? autoLabel)
        }
        if missing {
            Text(tr("This route needs a new selection. No other server will be tried."))
                .font(.callout).foregroundStyle(.orange)
        }
    }
}
