import Darwin
import SwiftUI
import UniformTypeIdentifiers

struct VPNReachabilityView: View {
    let identity: Identity
    @State private var servers: [ImportedNode] = []
    @State private var selected: UUID?
    @State private var endpoint = ""
    @State private var choosing = false
    @State private var request: URL?
    @State private var status = "Not tested"
    @State private var loadError = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            LabeledContent("VPN TCP check", value: status).font(.headline)
            Text("Enter an HTTPS endpoint that returns status 204. This checks one TCP request through the selected server.")
                .font(.callout).foregroundStyle(.secondary)
            if loadError {
                Text("Unable to load saved servers from Keychain.").foregroundStyle(.secondary)
            } else if servers.isEmpty {
                Text("Import a server first.").foregroundStyle(.secondary)
            } else {
                Picker("Server", selection: $selected) {
                    ForEach(servers) { server in Text(server.name).tag(Optional(server.id)) }
                }
                TextField("HTTPS endpoint", text: $endpoint)
                    .textFieldStyle(.roundedBorder)
                Button("Choose Mihomo and check…") { choosing = true }
                    .disabled(selected == nil || endpoint.isEmpty || request != nil)
                if request != nil {
                    Button("Cancel") { request = nil; status = "Cancelled" }
                }
            }
        }
        .task(id: identity.id) {
            do {
                servers = try IdentityVault.load([ImportedNode].self, secret: .nodes, identity: identity.id) ?? []
                selected = servers.first?.id
                loadError = false
            } catch {
                servers = []
                selected = nil
                loadError = true
            }
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result { status = "Checking"; request = url }
        }
        .task(id: request) {
            guard let binary = request else { return }
            guard let server = servers.first(where: { $0.id == selected }),
                  let url = URL(string: endpoint) else {
                status = "Failed"
                request = nil
                return
            }
            let accessed = binary.startAccessingSecurityScopedResource()
            defer {
                if accessed { binary.stopAccessingSecurityScopedResource() }
                if !Task.isCancelled { request = nil }
            }
            do {
                let port = try LocalListenerPort.reserve()
                let result = try await VPNReachability.verifyTCP(node: server, engine: binary, port: port, endpoint: url)
                try Task.checkCancellation()
                status = result ? "Request passed" : "Failed"
            } catch {
                if !Task.isCancelled { status = "Failed" }
            }
        }
    }


}
