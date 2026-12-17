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
                let port = try unusedPort()
                let result = try await VPNReachability.verifyTCP(node: server, engine: binary, port: port, endpoint: url)
                try Task.checkCancellation()
                status = result ? "Request passed" : "Failed"
            } catch {
                if !Task.isCancelled { status = "Failed" }
            }
        }
    }

    private func unusedPort() throws -> UInt16 {
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw VPNReachabilityError.upstreamStopped }
        defer { close(descriptor) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr = in_addr(s_addr: in_addr_t(INADDR_LOOPBACK).bigEndian)
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard result == 0 else { throw VPNReachabilityError.upstreamStopped }
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let found = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(descriptor, $0, &length) }
        }
        let port = UInt16(bigEndian: address.sin_port)
        guard found == 0, port >= 1024 else { throw VPNReachabilityError.upstreamStopped }
        return port
    }
}
