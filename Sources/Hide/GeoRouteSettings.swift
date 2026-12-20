import SwiftUI
import UniformTypeIdentifiers

struct GeoRouteSettings: View {
    let identity: Identity
    @State private var nodes: [ImportedNode] = []
    @State private var subscriptions: [VPNSubscription] = []
    @State private var saved: GeoRoutes?
    @State private var providerDraft: GeoRoutes.ProviderSelection?
    @State private var assignments: [String: UUID] = [:]
    @State private var pending: Data?
    @State private var selected: UUID?
    @State private var importing = false
    @State private var clearing = false
    @State private var loading = true
    @State private var message: String?

    init(identity: Identity) { self.identity = identity }

    #if DEBUG
    init(preview identity: Identity, library: ServerLibrary, selection: GeoRoutes.ProviderSelection) {
        self.identity = identity
        _nodes = State(initialValue: library.nodes)
        _subscriptions = State(initialValue: library.subscriptionsByName)
        _providerDraft = State(initialValue: selection)
        _assignments = State(initialValue: selection.assignments)
        _loading = State(initialValue: false)
    }
    #endif

    var body: some View {
        let locations = GeoLocation.lookup(nodes.map(\.server))
        VStack(alignment: .leading, spacing: 12) {
            Label("GeoIP & GeoSite", systemImage: "globe").font(.headline)
            Text("Load local text or Mihomo YAML payload lists with IP networks or domains. Matches use the selected VPN or are blocked. Other traffic follows the profile.")
                .font(.callout).foregroundStyle(.secondary)
            if identity.profile.policy.tcp.usesTor {
                Text("Applies to VPN profiles only. Tor routes stay unchanged.").font(.callout)
            }
            if let saved {
                LabeledContent("Saved lists", value: "\(saved.networks.count) networks · \(saved.domains.count) domains")
                if let provider = saved.provider {
                    LabeledContent("Saved policy", value: provider.name)
                    LabeledContent("Assigned servers", value: "\(saved.serverIDs.count)")
                    Button("Edit saved policy…") { review(provider) }
                } else if let id = saved.serverID {
                    LabeledContent("Current route", value: nodes.first { $0.id == id }?.presentation(in: locations).summary ?? "Server unavailable")
                } else {
                    LabeledContent("Current route", value: "Block")
                }
            }
            if (saved != nil && saved?.provider == nil) || pending != nil {
                Picker("Route matches to", selection: $selected) {
                    Text("Block").tag(nil as UUID?)
                    if selected != nil && !nodes.contains(where: { $0.id == selected }) {
                        Text("Unavailable").tag(selected)
                    }
                    ForEach(nodes) { node in
                        Text(node.presentation(in: locations).summary).tag(Optional(node.id))
                            .disabled(identity.profile.policy.udp && !node.supportsUDP)
                    }
                }
                .frame(maxWidth: 420)
            }
            if let message { Text(message).font(.callout).foregroundStyle(.secondary) }
            HStack {
                Button(saved == nil ? "Import lists…" : "Replace lists…") { importing = true }
                if pending != nil || (saved?.provider == nil && selected != saved?.serverID) {
                    Button("Save rule") { save() }.buttonStyle(.borderedProminent)
                    Button("Cancel") { pending = nil; selected = saved?.serverID; message = nil }
                }
                Spacer()
                if loading { ProgressView().controlSize(.small) }
                if saved != nil || message != nil {
                    Button("Clear…", role: .destructive) { clearing = true }
                }
            }
            if subscriptions.contains(where: { $0.providerRouting != nil }) || providerDraft != nil {
                Divider()
                subscriptionRoutes(locations: locations)
            }
            Text("Domains require DNS visibility. Apps using their own encrypted DNS may match IP rules only.")
                .font(.caption).foregroundStyle(.secondary)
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
                selected = saved?.serverID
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
                    if saved?.provider != nil { selected = nil }
                    message = "\(count) entries ready. Save to replace the current list."
                } catch { pending = nil; message = error.localizedDescription }
            }
        }
        .confirmationDialog("Clear this identity’s routing lists?", isPresented: $clearing) {
            Button("Clear lists", role: .destructive) { save(clear: true) }
        }
    }

    private func subscriptionRoutes(locations: [String: GeoPlace]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("Subscription routing", systemImage: "arrow.triangle.branch").font(.headline)
            Text("Review supplied domain and IP lists in order. Assign each target to an allowed VPN server or Block. Unmatched traffic uses your profile.")
                .font(.callout).foregroundStyle(.secondary)
            Menu("Choose subscription…") {
                ForEach(subscriptions.filter { $0.providerRouting != nil }) { subscription in
                    if let policy = subscription.providerRouting {
                        Button("\(subscription.name) · \(policy.ruleCount) entries") { review(subscription, policy: policy) }
                            .disabled(policy.rules.isEmpty)
                    }
                }
            }
            if let draft = providerDraft {
                Text(draft.name).font(.subheadline.bold()).lineLimit(1)
                Text("\(draft.policy.ruleCount) entries · \(draft.policy.omittedRules) unsupported or default rules skipped")
                    .font(.caption).foregroundStyle(.secondary)
                ForEach(draft.policy.targets, id: \.self) { target in
                    HStack(spacing: 12) {
                        Text(target).lineLimit(1).help(target)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Picker("Route \(target)", selection: Binding(get: { assignments[target] }, set: { assignments[target] = $0 })) {
                            Text("Block").tag(nil as UUID?)
                            if let selected = assignments[target], !nodes.contains(where: { $0.id == selected }) {
                                Text("Unavailable").tag(Optional(selected))
                            }
                            ForEach(nodes) { node in
                                Text(node.presentation(in: locations).summary).tag(Optional(node.id))
                                    .disabled(identity.profile.policy.udp && !node.supportsUDP)
                            }
                        }
                        .labelsHidden().frame(maxWidth: 260)
                    }
                    .frame(maxWidth: 470)
                }
                HStack {
                    Button("Apply routing policy") { saveProvider(draft) }.buttonStyle(.borderedProminent)
                        .disabled(identity.profile.policy.tcp.usesTor)
                    Button("Cancel") { providerDraft = nil; assignments = [:]; message = nil }
                }
                Text("Saved rules replace your current GeoIP and GeoSite lists. Refreshes need a new review. Up to two physical VPN carriers are allowed.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Text("Remote rule URLs, named GeoIP/GeoSite datasets and unsupported match conditions are skipped. Import trusted text or YAML payload lists above.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private func review(_ selection: GeoRoutes.ProviderSelection) {
        providerDraft = selection
        assignments = selection.assignments
        pending = nil
        selected = saved?.serverID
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
        review(.init(name: subscription.name, policy: policy, assignments: defaults))
    }

    private func saveProvider(_ draft: GeoRoutes.ProviderSelection) {
        let selection = GeoRoutes.ProviderSelection(name: draft.name, policy: draft.policy, assignments: assignments)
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
                pending = nil
                providerDraft = nil
                selected = nil
                message = "Subscription routing policy saved."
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
                    let routes = try GeoRoutes(data: data, serverID: target)
                    _ = try routes.node(in: pool, udp: udp)
                    try GeoRouteStore.save(data, server: target, identity: id)
                    return routes
                }
                selected = saved?.serverID
                pending = nil
                providerDraft = nil
                message = nil
            } catch { message = error.localizedDescription }
        }
    }
}
