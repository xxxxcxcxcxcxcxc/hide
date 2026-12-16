import SwiftUI

struct ImportedServers: View {
    let identity: Identity
    @State private var nodes: [ImportedNode] = []
    @State private var error: String?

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
                    }
                    Divider()
                }
                Text("Server order sets the preference for fallback.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
        .task(id: identity.id) { load() }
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
        } catch {
            self.error = "Unable to save the new server order."
        }
    }
}
