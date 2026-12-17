import SwiftUI

struct ImportedServers: View {
    let identity: Identity
    var onServersChanged: () -> Void = {}
    @State private var nodes: [ImportedNode] = []
    @State private var error: String?
    @State private var removing: ImportedNode?

    private var udpCount: Int { VPNCandidates(nodes: nodes).eligible(for: .udp).count }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Imported servers").font(.headline)
            if let error {
                Text(error).foregroundStyle(.secondary)
                Button("Retry") { load() }
            }
            if nodes.isEmpty && error == nil {
                Text("No saved servers for this identity.").foregroundStyle(.secondary)
            } else if !nodes.isEmpty {
                Text("\(identity.name) · \(udpCount) with UDP configured. Reachability is untested.")
                    .foregroundStyle(.secondary)
                ForEach(Array(nodes.enumerated()), id: \.element.id) { index, node in
                    HStack {
                        Text(node.name).lineLimit(1)
                        Spacer()
                        Text(node.protocolName).foregroundStyle(.secondary)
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
                Text("Server order sets the preference for fallback.")
                    .font(.callout).foregroundStyle(.secondary)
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

    private func load() {
        do {
            nodes = try IdentityVault.load([ImportedNode].self, secret: .nodes, identity: identity.id) ?? []
            error = nil
        } catch {
            nodes = []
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
