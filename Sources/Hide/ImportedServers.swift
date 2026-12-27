import SwiftUI
import UniformTypeIdentifiers

struct ImportedServers: View {
    let identity: Identity
    var prefilledAddress: String? = nil
    var onPrefillUsed: () -> Void = {}
    var connection: SystemConnection?
    var originalIP: String?
    var reviewRouting: () -> Void = {}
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
    @State private var removingManualServers = false
    @State private var error: String?
    @State private var status: String?
    @State private var saving = false

    init(identity: Identity, prefilledAddress: String? = nil, onPrefillUsed: @escaping () -> Void = {},
         failedRefreshes: Set<UUID> = [], exitComparisons: Binding<[UUID: EgressProbe.Comparison]> = .constant([:]),
         connection: SystemConnection? = nil, originalIP: String? = nil, reviewRouting: @escaping () -> Void = {}) {
        self.identity = identity
        self.prefilledAddress = prefilledAddress
        self.onPrefillUsed = onPrefillUsed
        self.failedRefreshes = failedRefreshes
        self.connection = connection
        self.originalIP = originalIP
        self.reviewRouting = reviewRouting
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
                groupTabs(library)
                if !library.nodes.isEmpty || library.preferences != VPNPreferences() {
                    routeChoices(library)
                }
                if case .subscription(let id) = group, let subscription = library.subscriptions.first(where: { $0.id == id }) {
                    subscriptionDetails(subscription, library: library)
                }
                if saving {
                    ProgressView("Saving to Keychain…")
                } else if let request {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("Downloading “\(request.subscription.name)”…").foregroundStyle(.secondary)
                        Spacer()
                        Button("Cancel") { self.request = nil; status = "Download cancelled. Saved servers were kept." }
                    }
                }
                if let status { Text(status).font(.callout).foregroundStyle(.secondary) }
                if let error { Text(error).font(.callout).foregroundStyle(.red) }
                serverList(library).disabled(request != nil || saving)
            } else if let error {
                Label(error, systemImage: "lock.shield").foregroundStyle(.secondary)
                Button("Retry") { Task { await load() } }
            } else {
                ProgressView("Loading server library…")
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
                let name = library.subscriptions.first { Group.subscription($0.id) == group }?.name ?? "Manual"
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
                status = "\(imported.configuration.nodes.count) supported servers saved · \(imported.configuration.rejected) skipped."
                error = nil
            } catch {
                if !Task.isCancelled && request?.id == current.id { self.error = SubscriptionImport.message(for: error) }
            }
        }
        .confirmationDialog("Refresh over your current network?", isPresented: Binding(
            get: { directRefresh != nil }, set: { if !$0 { directRefresh = nil } }
        ), presenting: directRefresh) { subscription in
            Button("Refresh") { startImport(subscription, path: .currentNetwork) }
        } message: { subscription in
            Text(subscription.deviceBinding ? "The provider receives your current IP address and persistent Hide! device ID." : "The provider receives your current IP address.")
        }
        .confirmationDialog("Remove this subscription and its servers?", isPresented: Binding(
            get: { removingSubscription != nil }, set: { if !$0 { removingSubscription = nil } }
        ), presenting: removingSubscription) { subscription in
            Button("Remove subscription", role: .destructive) {
                Task { if await persist({ $0.removeSubscription(subscription.id) }) { selectFirstGroup() } }
            }
        } message: { subscription in
            Text("Remove “\(subscription.name)” and its server list from this identity?")
        }
        .confirmationDialog("Remove this server?", isPresented: Binding(
            get: { removingNode != nil }, set: { if !$0 { removingNode = nil } }
        ), presenting: removingNode) { node in
            Button("Remove server", role: .destructive) { Task { await persist { $0.removeNode(node.id) } } }
        } message: { node in
            Text("Remove \(node.name) from this identity?")
        }
        .confirmationDialog("Remove all manual servers?", isPresented: $removingManualServers) {
            Button("Remove all manual servers", role: .destructive) {
                Task { if await persist({ $0.removeManualServers() }) { group = .manual } }
            }
        } message: {
            Text("Remove \(library?.manualNodes.count ?? 0) servers from Manual. Subscription lists are preserved.")
        }
    }

    private func routeChoices(_ library: ServerLibrary) -> some View {
        VStack(alignment: .leading, spacing: 9) {
            Label("Profile routes", systemImage: "arrow.triangle.branch").font(.headline)
            ServerChoice(title: "TCP · VPN entry", nodes: library.nodes, selection: choice(.tcp), autoLabel: "Auto · compare servers")
            ServerChoice(title: "UDP · VPN", nodes: library.nodes.filter(\.supportsUDP), selection: choice(.udp), autoLabel: "Auto · compare servers")
            Text("Auto compares eligible servers when connecting. Reconnects under a firewall block use the saved order. Manual choices stay fixed.")
                .font(.callout).foregroundStyle(.secondary)
        }.padding(12).background(.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 10))
            .disabled(request != nil || saving)
    }

    private func groupTabs(_ library: ServerLibrary) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Server lists").font(.headline)
                Spacer()
                Button { editor = Edit() } label: { Label("Subscription", systemImage: "plus") }
                    .buttonStyle(.borderedProminent).fixedSize()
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
            tab(subscription.name, icon: "link", count: subscription.nodeIDs.count,
                selection: .subscription(subscription.id))
        }
        tab("Manual", icon: "tray", count: library.manualNodes.count, selection: .manual)
            .contextMenu {
                Button("Remove all manual servers…", role: .destructive) { removingManualServers = true }
                    .disabled(library.manualNodes.isEmpty || request != nil)
            }
    }

    private func tab(_ title: String, icon: String, count: Int, selection: Group) -> some View {
        Button {
            group = selection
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
        .accessibilityLabel("\(title), \(count) servers")
        .accessibilityAddTraits(group == selection ? .isSelected : [])
    }

    private func subscriptionDetails(_ subscription: VPNSubscription, library: ServerLibrary) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Label(subscription.name, systemImage: "link").font(.headline).lineLimit(1)
                    if let date = subscription.lastUpdated {
                        Text("Updated " + date.formatted(date: .abbreviated, time: .shortened))
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                        Text(subscription.nodeIDs.isEmpty ? "Subscription · awaiting first download" : "Subscription · awaiting refresh of the changed link")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                Button("Edit…") { editor = Edit(subscription: subscription) }
                Button(role: .destructive) { removingSubscription = subscription } label: { Image(systemName: "trash") }
                    .help("Remove subscription and its servers").accessibilityLabel("Remove subscription")
            }
            SubscriptionAllowance(usage: subscription.usage)
            let observations = subscription.nodeIDs.compactMap { exitComparisons[$0] }
            let warnings = observations.filter(\.warning).count
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Label("Provider routing", systemImage: "arrow.triangle.branch").font(.headline)
                    Spacer()
                    Button("Review routes…", action: reviewRouting)
                }
                if let routing = subscription.providerRouting {
                    Text(routing.geoSummary + " · \(routing.omittedRules) omitted")
                    if let tags = routing.geoTags { Text(tags.joined(separator: " · ")) }
                } else {
                    Text("No GeoIP or GeoSite lists found in the subscription.")
                }
                if warnings > 0 {
                    Label("Possible bypass or destination routing on \(warnings) servers", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                }
                Text("Check servers to compare exit IPs with your pre-connection address. Hidden rules cannot be confirmed from a subscription.")
                    .foregroundStyle(.secondary)
            }
            .font(.callout).fixedSize(horizontal: false, vertical: true)
            .padding(12).background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10))
            Toggle("Happ-compatible device binding", isOn: Binding(get: { subscription.deviceBinding }, set: { enabled in
                Task { await persist { library in
                    guard let index = library.subscriptions.firstIndex(where: { $0.id == subscription.id }) else { return }
                    library.subscriptions[index].deviceBinding = enabled
                } }
            })).help("Sends the persistent Hide! installation ID and macOS information during subscription requests. The provider may count it as a device.")
            if !subscription.legacyCandidates.isEmpty {
                Text("Refresh to match previously imported servers to this subscription. Unmatched servers remain in Manual.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if !library.nodes.isEmpty {
                if failedRefreshes.contains(subscription.id), subscription.isDue(at: .now) {
                    Label("Daily VPN refresh failed. Saved servers were kept.", systemImage: "exclamationmark.triangle")
                        .font(.callout).foregroundStyle(.secondary)
                }
                Toggle("Refresh daily through VPN", isOn: Binding(get: { subscription.dailyRefresh == true }, set: { enabled in
                    Task { await persist { library in
                        guard let index = library.subscriptions.firstIndex(where: { $0.id == subscription.id }),
                              library.subscriptions[index].address == subscription.address else { return }
                        library.subscriptions[index].dailyRefresh = enabled
                    } }
                })).disabled(PinnedMihomo.bundled == nil)
                Text(PinnedMihomo.bundled == nil ? "Daily refresh requires the packaged app." :
                     "While Hide! is open and idle, the active identity uses its TCP choice and protected DNS. Refresh pauses in Servers and during a tunnel session.")
                    .font(.caption).foregroundStyle(.secondary)
                ServerChoice(title: "Refresh through", nodes: library.nodes, selection: $refreshServer)
                Text("Auto tries servers with matching exit IPs first, then the remaining saved servers. Refresh stays on VPN.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            HStack {
                if !library.nodes.isEmpty {
                    Button("Refresh subscription") {
                        if let engine = PinnedMihomo.bundled { startImport(subscription, path: .vpn(engine, refreshServer)) }
                        else { protectedTarget = subscription; choosingEngine = true }
                    }.buttonStyle(.borderedProminent)
                        .disabled(refreshServer != nil && !library.nodes.contains { $0.id == refreshServer })
                }
                Button("Refresh using current network…") { directRefresh = subscription }
            }
        }
        .padding(12).background(.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 10))
        .disabled(request != nil || saving)
    }

    private func serverList(_ library: ServerLibrary) -> some View {
        let nodes = visibleNodes(library)
        let locations = GeoLocation.lookup(nodes.map(\.server))
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("\(nodes.count) servers · \(nodes.filter(\.supportsUDP).count) with UDP configured")
                    .font(.callout).foregroundStyle(.secondary)
                Spacer()
                Button("Check servers…") { checkingServers = true }.disabled(nodes.isEmpty)
            }
            if nodes.isEmpty {
                Text("No servers in this list yet.").foregroundStyle(.secondary)
            }
            ForEach(Array(nodes.enumerated()), id: \.element.id) { index, node in
                HStack {
                    ImportedServerLabel(presentation: node.presentation(in: locations))
                    Spacer(minLength: 8)
                    Button { checkingEgress = node } label: { Image(systemName: "globe") }
                        .help("Check exit IPs by destination").accessibilityLabel("Check exit IPs for \(node.name)")
                    Button { if index > 0 { move(node.id, next: nodes[index - 1].id) } } label: { Image(systemName: "chevron.up") }
                        .accessibilityLabel("Move \(node.name) up").disabled(index == 0)
                    Button { if index + 1 < nodes.count { move(node.id, next: nodes[index + 1].id) } } label: { Image(systemName: "chevron.down") }
                        .accessibilityLabel("Move \(node.name) down").disabled(index == nodes.count - 1)
                    Button { removingNode = node } label: { Image(systemName: "trash") }
                        .accessibilityLabel("Remove \(node.name)")
                }
                if let comparison = exitComparisons[node.id] {
                    Label(comparison.rawValue, systemImage: comparison.warning ? "exclamationmark.triangle" : "arrow.triangle.branch")
                        .font(.caption).foregroundStyle(comparison.warning ? Color.orange : Color.secondary)
                }
                if node.kind == .vless {
                    Toggle("Allow UDP", isOn: Binding(get: { node.supportsUDP }, set: { enabled in
                        Task { await persist { library in
                            guard let index = library.nodes.firstIndex(where: { $0.id == node.id }) else { return }
                            library.nodes[index].options["udp"] = .flag(enabled)
                        } }
                    })).help("The server must support UDP. Reachability is not verified.")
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
            self.error = "Unable to unlock the saved server library in macOS Keychain."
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
            self.error = (error as? LocalizedError)?.errorDescription ?? "Unable to save the server library in Keychain."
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
            return "This subscription link is already saved. Choose its tab to refresh it."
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
        }) else { return error ?? "Unable to save subscription." }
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
            return "\(ByteCountFormatter.string(fromByteCount: remaining, countStyle: .file)) of \(ByteCountFormatter.string(fromByteCount: total, countStyle: .file)) left"
        }
        if usage?.total == 0 { return "No limit reported" }
        return "Not reported"
    }

    private var expiration: String {
        if let date = usage?.expiresAt {
            return (date <= .now ? "Expired · " : "") + date.formatted(date: .abbreviated, time: .shortened)
        }
        return usage?.expire == 0 ? "No expiry reported" : "Not reported"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            metric("Traffic remaining", icon: "chart.bar", value: allowance)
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
                    .accessibilityLabel("Remaining subscription traffic")
                    .accessibilityValue(allowance)
            }
            metric("Expiration", icon: "calendar", value: expiration)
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
    var autoLabel = "Auto · server order"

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
                if missing { Text("Unavailable · choose again").tag(selection) }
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
            Text("This route needs a new selection. No other server will be tried.")
                .font(.callout).foregroundStyle(.orange)
        }
    }
}
