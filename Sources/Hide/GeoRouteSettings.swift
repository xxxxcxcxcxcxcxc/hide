import SwiftUI
import UniformTypeIdentifiers

struct GeoRouteSettings: View {
    let identity: Identity
    @State private var nodes: [ImportedNode] = []
    @State private var saved: GeoRoutes?
    @State private var pending: Data?
    @State private var selected: UUID?
    @State private var importing = false
    @State private var clearing = false
    @State private var loading = true
    @State private var message: String?

    var body: some View {
        let locations = GeoLocation.lookup(nodes.map(\.server))
        VStack(alignment: .leading, spacing: 12) {
            Label("GeoIP & GeoSite", systemImage: "globe").font(.headline)
            Text("Load local .list files with IP networks or domains. Matches use the selected VPN or are blocked. Other traffic follows the profile.")
                .font(.callout).foregroundStyle(.secondary)
            if identity.profile.policy.tcp.usesTor {
                Text("Applies to VPN profiles only. Tor routes stay unchanged.").font(.callout)
            }
            if let saved {
                LabeledContent("Saved lists", value: "\(saved.networks.count) networks · \(saved.domains.count) domains")
                if let id = saved.serverID {
                    LabeledContent("Current route", value: nodes.first { $0.id == id }?.presentation(in: locations).summary ?? "Server unavailable")
                } else {
                    LabeledContent("Current route", value: "Block")
                }
            }
            if saved != nil || pending != nil {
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
                if pending != nil || selected != saved?.serverID {
                    Button("Save rule") { save() }.buttonStyle(.borderedProminent)
                    Button("Cancel") { pending = nil; selected = saved?.serverID; message = nil }
                }
                Spacer()
                if loading { ProgressView().controlSize(.small) }
                if saved != nil || message != nil {
                    Button("Clear…", role: .destructive) { clearing = true }
                }
            }
            Text("Domains require DNS visibility. Apps using their own encrypted DNS may match IP rules only.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .disabled(loading)
        .task(id: identity.id) {
            do {
                let (loadedNodes, loadedRules) = try await IdentityVault.perform { [id = identity.id] in
                    (try VPNCandidates.load(id).nodes, try GeoRouteStore.load(id))
                }
                try Task.checkCancellation()
                nodes = loadedNodes
                saved = loadedRules
                selected = saved?.serverID
            } catch {
                guard !Task.isCancelled else { return }
                message = error.localizedDescription
            }
            loading = false
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.plainText, UTType(filenameExtension: "list") ?? .data],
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
                            bytes.append(try GeoRouteStore.read(url))
                            guard bytes.count <= GeoRoutes.limit else { throw GeoRoutes.Failure.tooLarge }
                        }
                        let routes = try GeoRoutes(data: bytes, serverID: nil)
                        return (bytes, routes.networks.count + routes.domains.count)
                    }.value
                    pending = bytes
                    message = "\(count) entries ready. Save to replace the current list."
                } catch { pending = nil; message = error.localizedDescription }
            }
        }
        .confirmationDialog("Clear this identity’s routing lists?", isPresented: $clearing) {
            Button("Clear lists", role: .destructive) { save(clear: true) }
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
                message = nil
            } catch { message = error.localizedDescription }
        }
    }
}
