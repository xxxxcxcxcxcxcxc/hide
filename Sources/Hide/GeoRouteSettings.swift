import SwiftUI
import UniformTypeIdentifiers

struct GeoRouteSettings: View {
    let identity: Identity
    var exitComparisons: [UUID: EgressProbe.Comparison] = [:]
    var details: [UUID: [EgressObservation]] = [:]
    var workspace = false
    var readOnly = false
    var onSave: () -> Void = {}
    @State private var nodes: [ImportedNode] = []
    @State private var subscriptions: [VPNSubscription] = []
    @State private var saved: GeoRoutes?
    @State private var providerDraft: GeoRoutes.ProviderSelection?
    private enum Choice: Hashable {
        case block, tor, vpn(UUID)
        var server: UUID? {
            if case .vpn(let id) = self { return id }
            return nil
        }
    }

    @State private var choices: [String: Choice] = [:]
    @State private var pending: Data?
    @State private var selected = Choice.block
    @State private var importing = false
    @State private var entering = false
    @State private var destinations = ""
    @State private var clearing = false
    @State private var loading = true
    @State private var message: String?

    init(identity: Identity, exitComparisons: [UUID: EgressProbe.Comparison] = [:], details: [UUID: [EgressObservation]] = [:],
         workspace: Bool = false, readOnly: Bool = false, onSave: @escaping () -> Void = {}) {
        self.workspace = workspace
        self.readOnly = readOnly
        self.onSave = onSave
        self.details = details
        self.identity = identity
        self.exitComparisons = exitComparisons
    }

    #if DEBUG
    init(preview identity: Identity, library: ServerLibrary, selection: GeoRoutes.ProviderSelection) {
        self.identity = identity
        _nodes = State(initialValue: library.nodes)
        _subscriptions = State(initialValue: library.subscriptionsByName)
        _providerDraft = State(initialValue: selection)
        _choices = State(initialValue: Self.choices(for: selection))
        _loading = State(initialValue: false)
    }
    #endif

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if workspace {
                VStack(alignment: .leading, spacing: 12) {
                    Label(tr("Exit IPs"), systemImage: "network").font(.headline)
                    exitObservations
                }.padding(18).hidePanel()
                VStack(alignment: .leading, spacing: 12) { destinationRules }
                    .disabled(readOnly).padding(18).hidePanel()
            } else {
                exitObservations
                destinationRules
            }
        }
        .disabled(loading)
        .task(id: identity.id) {
            do {
                let (library, loadedRules) = try await IdentityVault.perform { [id = identity.id] in
                    (try ServerLibrary.load(id), try GeoRouteStore.load(id))
                }
                try Task.checkCancellation()
                nodes = library.nodes
                subscriptions = library.subscriptionsByName
                saved = loadedRules
                providerDraft = nil
                selected = savedChoice
            } catch {
                guard !Task.isCancelled else { return }
                message = error.localizedDescription
            }
            loading = false
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.plainText, UTType(filenameExtension: "list") ?? .data,
                       UTType(filenameExtension: "yaml") ?? .data, UTType(filenameExtension: "yml") ?? .data],
                      allowsMultipleSelection: true) { result in
            guard case .success(let urls) = result else { return }
            loading = true
            Task {
                defer { loading = false }
                do {
                    let (bytes, count) = try await Task.detached {
                        var bytes = Data()
                        for url in urls {
                            let scoped = url.startAccessingSecurityScopedResource()
                            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                            if !bytes.isEmpty { bytes.append(10) }
                            let yaml = ["yaml", "yml"].contains(url.pathExtension.lowercased())
                            bytes.append(try GeoRoutes.localList(GeoRouteStore.read(url), yaml: yaml))
                            guard bytes.count <= GeoRoutes.limit else { throw GeoRoutes.Failure.tooLarge }
                        }
                        let routes = try GeoRoutes(data: bytes, serverID: nil)
                        return (bytes, routes.networks.count + routes.domains.count)
                    }.value
                    pending = bytes
                    providerDraft = nil
                    if saved?.provider != nil { selected = .block }
                    message = tr("%@ entries ready. Save to replace the current list.", count)
                } catch { pending = nil; message = error.localizedDescription }
            }
        }
        .confirmationDialog(tr("Clear this identity’s routing lists?"), isPresented: $clearing) {
            Button(tr("Clear lists"), role: .destructive) { save(clear: true) }
        }
    }

    @ViewBuilder private var exitObservations: some View {
        let flagged = nodes.filter { exitComparisons[$0.id]?.warning == true }
        if !flagged.isEmpty {
            Label(tr("Possible destination routing or bypass"), systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            ForEach(flagged) { node in evidence(node) }
            Text(tr("Each site reports the IP it saw through this server. Different exits alone cannot prove a bypass."))
                .font(.caption).foregroundStyle(.secondary)
        }
        let others = nodes.filter { exitComparisons[$0.id]?.warning != true && details[$0.id]?.isEmpty == false }
        if workspace && flagged.isEmpty && others.isEmpty {
            if loading {
                ProgressView(tr("Loading server library…"))
            } else if let message {
                Label(tr(message), systemImage: "exclamationmark.triangle")
            } else {
                Label(tr("Run server checks to compare exit IPs."), systemImage: "network")
                    .foregroundStyle(.secondary)
            }
        }
        if !others.isEmpty {
            let title = tr("Exit IPs by server (%@)", others.count)
            if workspace {
                Text(title).font(.headline)
                serverObservations(others)
            } else {
                DisclosureGroup(title) { serverObservations(others) }
            }
        }
    }

    private func serverObservations(_ servers: [ImportedNode]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(tr("A missing site response only limits the IP comparison. Check VPN availability in Servers."))
                .font(.callout).foregroundStyle(.secondary)
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(servers) { node in
                    Divider()
                    evidence(node)
                }
            }
        }.frame(maxWidth: .infinity, alignment: .leading).padding(.top, 8)
    }

    @ViewBuilder private var destinationRules: some View {
        let locations = GeoLocation.lookup(nodes.map(\.server))
        Label(tr("GeoIP & GeoSite"), systemImage: "globe").font(.headline)
        Text(tr("Enter addresses or import a list. Choose another VPN, Tor over VPN or Block. Tor blocks matching UDP. Direct access requires Unlock Internet."))
            .font(.callout).foregroundStyle(.secondary)
        if identity.profile.policy.tcp.usesTor {
            Text(tr("Choose a VPN profile to apply destination rules. Tor profiles already send all TCP through Tor.")).font(.callout)
        }
        if let saved {
            if saved.provider == nil { entries(saved.domains + saved.networks) }
            LabeledContent(tr("Saved lists"), value: tr("%@ networks · %@ domains", saved.networks.count, saved.domains.count))
            if let provider = saved.provider {
                LabeledContent(tr("Saved policy"), value: VPNSubscription.safeName(provider.name))
                LabeledContent(tr("Assigned servers"), value: "\(saved.serverIDs.count)")
                DisclosureGroup(tr("Saved destination routes")) {
                    ForEach(provider.policy.targets, id: \.self) { target in
                        let id = provider.assignments[target]
                        let tor = provider.torTargets?.contains(target) == true
                        let route = tor ? tr("Tor over VPN · UDP blocked") : id == nil ? tr("Block") :
                            nodes.first { $0.id == id }?.displayName ?? tr("Unavailable")
                        LabeledContent(target, value: route)
                        entries(provider.policy.rules.filter { $0.target == target }.flatMap(\.entries))
                    }
                }
                Button(tr("Edit saved policy…")) { review(provider) }
            } else if saved.usesTor {
                LabeledContent(tr("Current route"), value: tr("Tor over VPN · UDP blocked"))
            } else if let id = saved.serverID {
                LabeledContent(tr("Current route"), value: nodes.first { $0.id == id }?.presentation(in: locations).summary ?? tr("Server unavailable"))
            } else {
                LabeledContent(tr("Current route"), value: tr("Block"))
            }
        }
        if (saved != nil && saved?.provider == nil) || pending != nil {
            routePicker(tr("Route matches to"), selection: $selected, locations: locations)
                .frame(maxWidth: 420)
        }
        if let message { Text(tr(message)).font(.callout).foregroundStyle(.secondary) }
        ViewThatFits(in: .horizontal) {
            HStack { actions }
            VStack(alignment: .leading) { actions }
        }
        if entering {
            Text(tr("One IP address, CIDR, domain or +.domain suffix per line. Saving replaces the current list."))
                .font(.callout).foregroundStyle(.secondary)
            TextEditor(text: $destinations).font(.body.monospaced()).frame(height: 110)
                .accessibilityLabel(tr("IP addresses and domains"))
            HStack {
                Button(tr("Review addresses")) {
                    do {
                        let data = try GeoRoutes.destinationList(destinations)
                        let routes = try GeoRoutes(data: data, serverID: nil)
                        pending = data
                        providerDraft = nil
                        selected = .block
                        message = tr("%@ networks · %@ domains. Choose a route and save.", routes.networks.count, routes.domains.count)
                        destinations = ""
                        entering = false
                    } catch { message = error.localizedDescription }
                }.disabled(destinations.isEmpty)
                Button(tr("Cancel")) { entering = false; destinations = ""; message = nil }
            }
        }
        if subscriptions.contains(where: { $0.providerRouting != nil }) || providerDraft != nil {
            Divider()
            subscriptionRoutes(locations: locations)
        }
        Text(tr("Domains require DNS visibility. Apps using their own encrypted DNS may match IP rules only."))
            .font(.caption).foregroundStyle(.secondary)
    }

    private var savedChoice: Choice {
        if saved?.usesTor == true { return .tor }
        return saved?.serverID.map(Choice.vpn) ?? .block
    }

    @ViewBuilder private var actions: some View {
        Button(saved == nil ? tr("Import lists…") : tr("Replace lists…")) { importing = true }
        Button(tr("Enter addresses…")) { entering = true }
        if pending != nil || (saved?.provider == nil && selected != savedChoice) {
            Button(tr("Save rule")) { save() }.buttonStyle(.borderedProminent)
            Button(tr("Cancel")) { pending = nil; selected = savedChoice; message = nil }
        }
        if loading { ProgressView().controlSize(.small) }
        if saved != nil || message != nil {
            Button(tr("Clear…"), role: .destructive) { clearing = true }
        }
    }

    private func entries(_ values: [String]) -> some View {
        DisclosureGroup(tr("Matched destinations (%@)", values.count)) {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 4) {
                    ForEach(values.indices, id: \.self) { index in
                        Text(values[index]).font(.callout.monospaced()).textSelection(.enabled)
                    }
                }
            }.frame(height: min(150, CGFloat(values.count) * 23 + 8))
        }
    }

    private func evidence(_ node: ImportedNode) -> some View {
        let observations = details[node.id] ?? []
        let replies = observations.compactMap(\.address)
        let summary = exitComparisons[node.id].map { tr($0.rawValue) } ??
            (replies.isEmpty ? tr("No exit IP reported") : tr("Only one site replied"))
        return DisclosureGroup {
            ForEach(observations, id: \.target) { reply in
                LabeledContent(reply.target.domain) {
                    Text(reply.address ?? tr("Site unavailable")).monospacedDigit().textSelection(.enabled)
                        .foregroundStyle(reply.address == nil ? Color.secondary : Color.primary)
                }.font(.callout).padding(.vertical, 3)
            }
        } label: {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(node.displayName).font(.callout.weight(.medium)).lineLimit(2).help(node.displayName)
                    Text(summary).font(.caption).foregroundStyle(.secondary)
                }
                Spacer(minLength: 4)
                Text(Set(replies).sorted().joined(separator: "\n"))
                    .font(.callout.monospacedDigit()).multilineTextAlignment(.trailing).textSelection(.enabled)
            }.frame(maxWidth: .infinity, alignment: .leading)
        }.padding(.vertical, 8).frame(maxWidth: .infinity, alignment: .leading)
    }

    private static func choices(for selection: GeoRoutes.ProviderSelection) -> [String: Choice] {
        var choices = selection.assignments.mapValues(Choice.vpn)
        for target in selection.torTargets ?? [] { choices[target] = .tor }
        return choices
    }

    private func routePicker(_ title: String, selection: Binding<Choice>, locations: [String: GeoPlace]) -> some View {
        Picker(title, selection: selection) {
            Text(tr("Block")).tag(Choice.block)
            Text(tr("Tor over VPN")).tag(Choice.tor)
            if let id = selection.wrappedValue.server, !nodes.contains(where: { $0.id == id }) {
                Text(tr("Unavailable")).tag(Choice.vpn(id))
            }
            ForEach(nodes) { node in
                let source = subscriptions.first { $0.nodeIDs.contains(node.id) }
                let sourceLabel = source.map { $0.displayName + " · " } ?? ""
                let evidence = exitComparisons[node.id].map { tr($0.rawValue) } ?? tr("Unchecked")
                Text(node.presentation(in: locations).summary + " · " + sourceLabel + evidence).tag(Choice.vpn(node.id))
                    .disabled((identity.profile.policy.udp && !node.supportsUDP) || exitComparisons[node.id]?.warning == true)
            }
        }
    }

    private func subscriptionRoutes(locations: [String: GeoPlace]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(tr("Subscription routing"), systemImage: "arrow.triangle.branch").font(.headline)
            Text(tr("Review supplied domain and IP lists in order. Choose a VPN server, Tor over VPN or Block for each target. Unmatched traffic uses your profile."))
                .font(.callout).foregroundStyle(.secondary)
            if !exitComparisons.isEmpty {
                Text(tr("Exit comparisons cover the two sites tested in Servers. Matching IPs cannot rule out other destination rules."))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Menu(tr("Choose subscription…")) {
                ForEach(subscriptions.filter { $0.providerRouting != nil }) { subscription in
                    if let policy = subscription.providerRouting {
                        Button(tr("%@ · %@ entries", subscription.displayName, policy.ruleCount)) { review(subscription, policy: policy) }

                    }
                }
            }
            if let draft = providerDraft {
                Text(VPNSubscription.safeName(draft.name)).font(.subheadline.bold()).lineLimit(1)
                Text(tr("%@ entries · %@ unsupported or default rules skipped", draft.policy.ruleCount, draft.policy.omittedRules))
                    .font(.caption).foregroundStyle(.secondary)
                if let tags = draft.policy.geoTags {
                    Text(tr("Named lists · ") + tags.joined(separator: " · ")).font(.caption)
                }
                ForEach(draft.policy.targets, id: \.self) { target in
                    HStack(spacing: 12) {
                        Text(target).lineLimit(1).help(target)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        routePicker(tr("Route ") + target, selection: Binding(
                            get: { choices[target] ?? .block }, set: { choices[target] = $0 }
                        ), locations: locations)
                        .labelsHidden().frame(maxWidth: 360)
                    }
                    .frame(maxWidth: .infinity)
                    entries(draft.policy.rules.filter { $0.target == target }.flatMap(\.entries))
                }
                HStack {
                    Button(tr("Apply routing policy")) { saveProvider(draft) }.buttonStyle(.borderedProminent)
                        .disabled(identity.profile.policy.tcp.usesTor || draft.policy.rules.isEmpty)
                    Button(tr("Cancel")) { providerDraft = nil; choices = [:]; message = nil }
                }
                Text(tr("Saved rules replace your current GeoIP and GeoSite lists. Refreshes need a new review. Up to two physical VPN carriers are allowed."))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Text(tr("Named lists need local data. Import trusted IP networks or domains above. Provider rules cannot reveal hidden server routing."))
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private func review(_ selection: GeoRoutes.ProviderSelection) {
        providerDraft = selection
        choices = Self.choices(for: selection)
        pending = nil
        selected = savedChoice
        message = nil
    }

    private func review(_ subscription: VPNSubscription, policy: ProviderRoutingPolicy) {
        let members = nodes.filter { subscription.nodeIDs.contains($0.id) }
        var defaults = [String: UUID]()
        for target in policy.targets where !["DIRECT", "REJECT", "REJECT-DROP", "BLOCK", "BLACKHOLE", "FREEDOM"].contains(target.uppercased()) {
            let matches = target.uppercased() == "PROXY" && members.count == 1 ? members :
                members.filter { $0.name == target || $0.sourceTag == target }
            if matches.count == 1, let node = matches.first, !identity.profile.policy.udp || node.supportsUDP {
                defaults[target] = node.id
            }
        }
        review(.init(name: subscription.displayName, policy: policy, assignments: defaults))
    }

    private func saveProvider(_ draft: GeoRoutes.ProviderSelection) {
        let torTargets = Set(choices.filter { $0.value == .tor }.keys)
        let selection = GeoRoutes.ProviderSelection(name: draft.name, policy: draft.policy,
            assignments: choices.compactMapValues(\.server), torTargets: torTargets)
        let id = identity.id, pool = VPNCandidates(nodes: nodes), udp = identity.profile.policy.udp
        loading = true
        Task {
            defer { loading = false }
            do {
                saved = try await IdentityVault.perform {
                    let rules = try GeoRoutes(provider: selection)
                    _ = try rules.selectedNodes(in: pool, udp: udp)
                    guard rules.serverIDs.count <= 2 else { throw GeoRoutes.Failure.tooManyCarriers }
                    try GeoRouteStore.saveProvider(selection, identity: id)
                    return rules
                }
                onSave()
                pending = nil
                providerDraft = nil
                selected = .block
                message = tr("Subscription routing policy saved.")
            } catch { message = error.localizedDescription }
        }
    }

    private func save(clear: Bool = false) {
        let id = identity.id, target = selected, bytes = pending, previous = saved
        let pool = VPNCandidates(nodes: nodes), udp = identity.profile.policy.udp
        loading = true
        Task {
            defer { loading = false }
            do {
                saved = try await IdentityVault.perform { () throws -> GeoRoutes? in
                    if clear {
                        try GeoRouteStore.save(nil, server: nil, identity: id)
                        return nil
                    }
                    guard let data = bytes ?? previous.map({ Data(($0.networks + $0.domains).joined(separator: "\n").utf8) })
                    else { throw GeoRoutes.Failure.empty }
                    let routes = try GeoRoutes(data: data, serverID: target.server, tor: target == .tor)
                    _ = try routes.node(in: pool, udp: udp)
                    try GeoRouteStore.save(data, server: target.server, tor: target == .tor, identity: id)
                    return routes
                }
                onSave()
                selected = savedChoice
                pending = nil
                providerDraft = nil
                message = nil
            } catch { message = error.localizedDescription }
        }
    }
}
