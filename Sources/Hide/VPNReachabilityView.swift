import Darwin
import SwiftUI
import UniformTypeIdentifiers

struct VPNReachabilityView: View {
    let identity: Identity
    @State private var servers: [ImportedNode] = []
    @State private var selected: UUID?
    @State private var endpoint = ""
    @State private var udp = false
    @State private var host = ""
    @State private var echoPort = ""

    private var target: UDPEchoTarget? {
        guard let port = UInt16(echoPort) else { return nil }
        return try? UDPEchoTarget(host: host, port: port)
    }

    private var server: ImportedNode? { servers.first { $0.id == selected } }

    @State private var choosing = false
    @State private var request: URL?
    @State private var status = "Not tested"
    @State private var loadError = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            LabeledContent("VPN server check", value: status).font(.headline)
            Text("One request through the selected server. The server connection uses your current network. System routing is untested.")
                .font(.callout).foregroundStyle(.secondary)
            if loadError {
                Text("Unable to load saved servers from Keychain.").foregroundStyle(.secondary)
            } else if servers.isEmpty {
                Text("Import a server first.").foregroundStyle(.secondary)
            } else {
                Group {
                    Picker("Server", selection: $selected) {
                        ForEach(servers) { server in Text(server.name).tag(Optional(server.id)) }
                    }
                    Picker("Protocol", selection: $udp) {
                        Text("TCP · HTTPS").tag(false)
                        Text("UDP · Echo").tag(true)
                    }
                    .pickerStyle(.segmented)
                    if udp {
                        if server?.supportsUDP == true {
                            Text("Use an IPv4 echo server you control. It must return the same random message.")
                                .font(.callout).foregroundStyle(.secondary)
                            HStack {
                                TextField("IPv4 address", text: $host)
                                TextField("Port", text: $echoPort).frame(width: 82)
                            }
                        } else {
                            Text("Choose a server with UDP enabled.").foregroundStyle(.secondary)
                        }
                    } else {
                        TextField("HTTPS endpoint returning 204", text: $endpoint)
                    }
                    Button("Choose Mihomo and check…") { choosing = true }
                        .disabled(server == nil || (udp ? server?.supportsUDP != true || target == nil : endpoint.isEmpty))
                }
                .disabled(request != nil)
                if request != nil {
                    Button("Cancel") { request = nil; status = "Cancelled" }
                }
            }
        }
        .onChange(of: selected) { status = "Not tested" }
        .onChange(of: udp) { status = "Not tested" }
        .onChange(of: [endpoint, host, echoPort]) { status = "Not tested" }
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
            guard let server else {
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
                let result: Bool
                if udp {
                    guard let target else { throw UDPProbeError.invalidAddress }
                    result = try await UDPReachability.verify(node: server, engine: binary, target: target)
                } else {
                    guard let url = URL(string: endpoint) else { throw VPNReachabilityError.invalidEndpoint }
                    result = try await VPNReachability.verifyTCP(node: server, engine: binary,
                        port: LocalListenerPort.reserve(), endpoint: url)
                }
                try Task.checkCancellation()
                status = result ? (udp ? "Echo received" : "HTTP 204 received") : "Failed"
            } catch {
                if !Task.isCancelled { status = "Failed" }
            }
        }
    }


}
