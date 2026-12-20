import SwiftUI

struct ImportedServers: View {
    let identity: Identity
    var onServersChanged: () -> Void = {}
    @State private var nodes: [ImportedNode] = []
    @State private var error: String?
    @State private var preferences = VPNPreferences()
    @State private var removing: ImportedNode?

    private var udpCount: Int { VPNCandidates(nodes: nodes).eligible(for: .udp).count }

    var body: some View {
        let locations = GeoLocation.lookup(nodes.map(\.server))
        VStack(alignment: .leading, spacing: 10) {
            Text("Imported servers").font(.headline)
            if let error {
                Text(error).foregroundStyle(.secondary)
                Button("Retry") { load() }
            }
            if !nodes.isEmpty || preferences != VPNPreferences() {
                VStack(alignment: .leading, spacing: 9) {
                    Label("Profile routes", systemImage: "arrow.triangle.branch").font(.headline)
                    ServerChoice(title: "TCP · VPN entry", nodes: nodes, selection: choice(.tcp))
                    ServerChoice(title: "UDP · VPN", nodes: nodes.filter(\.supportsUDP), selection: choice(.udp))
                    Text("Manual choices stay fixed. Auto follows server order. Your profile controls which routes are used.")
                        .font(.callout).foregroundStyle(.secondary)
                }
                .padding(12).background(.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 10))
            }
            if nodes.isEmpty && error == nil {
                Text("No saved servers for this identity.").foregroundStyle(.secondary)
            } else if !nodes.isEmpty {
                Text("\(identity.name) · \(udpCount) with UDP configured. Reachability is untested.")
                    .foregroundStyle(.secondary)
                ForEach(Array(nodes.enumerated()), id: \.element.id) { index, node in
                    HStack {
                        ImportedServerLabel(presentation: node.presentation(in: locations))
                        Spacer(minLength: 8)
                        Button { move(index, by: -1) } label: { Image(systemName: "chevron.up") }
                            .accessibilityLabel("Move \(node.name) up").disabled(index == 0)
                        Button { move(index, by: 1) } label: { Image(systemName: "chevron.down") }
                            .accessibilityLabel("Move \(node.name) down").disabled(index == nodes.count - 1)
                        Button { removing = node } label: { Image(systemName: "trash") }
                            .accessibilityLabel("Remove \(node.name)")
                    }
                    if node.kind == .vless {
                        Toggle("Allow UDP", isOn: Binding(
                            get: { node.supportsUDP },
                            set: { updateUDP(node.id, enabled: $0) }
                        ))
                        .help("The server must support UDP. Reachability is not verified.")
                    }
                    Divider()
                }
            }
        }
        .task(id: identity.id) { load() }
        .confirmationDialog("Remove this server?", isPresented: Binding(
            get: { removing != nil }, set: { if !$0 { removing = nil } }
        ), presenting: removing) { node in
            Button("Remove server", role: .destructive) { remove(node) }
        } message: { node in
            Text("Remove \(node.name) from this identity?")
        }
    }

    private func choice(_ transport: Transport) -> Binding<UUID?> {
        Binding(get: { preferences[transport] }, set: { value in
            var updated = preferences
            updated[transport] = value
            do {
                try IdentityVault.save(updated, secret: .vpnPreferences, identity: identity.id)
                preferences = updated
                error = nil
                onServersChanged()
            } catch {
                self.error = "Unable to save the profile route."
            }
        })
    }

    private func load() {
        do {
            let saved = try VPNCandidates.load(identity.id)
            nodes = saved.nodes
            preferences = saved.preferences
            error = nil
        } catch {
            nodes = []
            preferences = VPNPreferences()
            self.error = "Unable to load saved servers from Keychain."
        }
    }

    private func move(_ from: Int, by offset: Int) {
        let to = from + offset
        guard nodes.indices.contains(from), nodes.indices.contains(to) else { return }
        var reordered = nodes
        reordered.swapAt(from, to)
        do {
            try IdentityVault.save(reordered, secret: .nodes, identity: identity.id)
            nodes = reordered
            error = nil
            onServersChanged()
        } catch {
            self.error = "Unable to save the new server order."
        }
    }

    private func remove(_ node: ImportedNode) {
        let remaining = nodes.filter { $0.id != node.id }
        do {
            try IdentityVault.save(remaining, secret: .nodes, identity: identity.id)
            nodes = remaining
            removing = nil
            error = nil
            onServersChanged()
        } catch {
            self.error = "Unable to remove the server."
        }
    }

    private func updateUDP(_ id: UUID, enabled: Bool) {
        guard let index = nodes.firstIndex(where: { $0.id == id }), nodes[index].kind == .vless else { return }
        var updated = nodes
        updated[index].options["udp"] = .flag(enabled)
        do {
            try IdentityVault.save(updated, secret: .nodes, identity: identity.id)
            nodes = updated
            error = nil
            onServersChanged()
        } catch {
            self.error = "Unable to save the UDP setting."
        }
    }
}

struct ServerChoice: View {
    let title: String
    let nodes: [ImportedNode]
    @Binding var selection: UUID?

    private var missing: Bool {
        selection != nil && !nodes.contains { $0.id == selection }
    }

    var body: some View {
        let locations = GeoLocation.lookup(nodes.map(\.server))
        HStack(spacing: 12) {
            Text(title).font(.callout.weight(.medium)).fixedSize()
            Spacer(minLength: 0)
            Picker(title, selection: $selection) {
                Text("Auto · server order").tag(nil as UUID?)
                if missing { Text("Unavailable · choose again").tag(selection) }
                ForEach(Array(nodes.enumerated()), id: \.element.id) { index, node in
                    Text("\(index + 1) · \(node.presentation(in: locations).summary) · \(node.protocolName)").tag(Optional(node.id))
                }
            }
            .labelsHidden().lineLimit(1).truncationMode(.middle)
            .frame(minWidth: 100, maxWidth: 300)
            .accessibilityLabel(title)
            .help(nodes.first { $0.id == selection }?.presentation(in: locations).summary ?? "Auto · server order")
        }
        if missing {
            Text("This route needs a new selection. No other server will be tried.")
                .font(.callout).foregroundStyle(.orange)
        }
    }
}
