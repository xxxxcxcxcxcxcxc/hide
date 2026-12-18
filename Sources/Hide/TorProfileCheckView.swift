import HideEngine
import SwiftUI
import UniformTypeIdentifiers

struct TorProfileCheckView: View {
    let identity: Identity
    @Environment(\.dismiss) private var dismiss
    @State private var endpoint = ""
    @State private var choosing = false
    @State private var engine: URL?
    @State private var request: UUID?
    @State private var message = ""
    private var chained: Bool { identity.profile.policy.tcp == .chained }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Image(systemName: "point.3.connected.trianglepath.dotted")
                    .font(.system(size: 22)).foregroundStyle(.tint)
                    .frame(width: 42, height: 42)
                    .background(.tint.opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
                VStack(alignment: .leading, spacing: 3) {
                    Text("Check Tor route").font(.title2.bold())
                    Text(identity.name).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                }
                Spacer()
                Text(identity.profile.policy.tcp.rawValue).font(.headline).fixedSize()
            }
            Text(chained
                 ? "Tor connects through a saved VPN server. Up to three servers can be tried. There is no direct retry."
                 : "Tor connects over your current network. Your provider may see Tor traffic.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            LabeledContent("Bridges", value: identity.profile.bridges.rawValue)
            if identity.profile.bridges != .off {
                Text(identity.profile.bridges == .automatic
                     ? "Try up to four saved vanilla bridges in order."
                     : "Use the saved vanilla bridges together.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Divider()
            Text("TCP · HTTPS").font(.callout.weight(.semibold))
            TextField("HTTPS endpoint returning 204", text: $endpoint)
                .textFieldStyle(.roundedBorder).disabled(request != nil)
                .onChange(of: endpoint) { message = "" }
            Text("This checks one HTTPS request through Tor. UDP and system routes stay unchanged. The session closes after the check.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if !message.isEmpty {
                Text(message).font(.callout.weight(.medium)).lineLimit(4).truncationMode(.middle)
            }
            HStack {
                if request != nil {
                    ProgressView().controlSize(.small)
                    Text("Checking Tor route…").foregroundStyle(.secondary)
                    Spacer()
                    Button("Cancel") { request = nil; message = "Cancelled" }
                } else {
                    Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
                    Spacer()
                    Button(chained ? "Choose Mihomo and check…" : "Check Tor route") {
                        message = ""
                        if chained { choosing = true } else { request = UUID() }
                    }
                    .buttonStyle(.borderedProminent).disabled(endpoint.isEmpty)
                }
            }
        }
        .padding(24).frame(width: 460)
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.item]) { selection in
            if case .success(let url) = selection { engine = url; request = UUID() }
        }
        .task(id: request) {
            guard let token = request else { return }
            let binary = engine
            let accessed = binary?.startAccessingSecurityScopedResource() == true
            defer {
                if accessed { binary?.stopAccessingSecurityScopedResource() }
                if request == token { request = nil; engine = nil }
            }
            do {
                guard let tor = TorDirectRuntime.homebrewTor() else { throw TorRuntimeError.invalidBinary }
                guard let url = URL(string: endpoint) else { throw VPNReachabilityError.invalidEndpoint }
                let bridges = identity.profile.bridges == .off ? [] :
                    try IdentityVault.load([TorBridge].self, secret: .bridges, identity: identity.id) ?? []
                let nodes = chained ? try IdentityVault.load([ImportedNode].self, secret: .nodes, identity: identity.id) ?? [] : []
                let resolver = chained ? try IdentityVault.load(CustomDNS.self, secret: .dns, identity: identity.id) : nil
                try Task.checkCancellation()
                let plan = TorProfileCheck(profile: identity.profile, bridges: bridges, tor: tor, endpoint: url)
                let entry = try await plan.run(engine: binary, candidates: .init(nodes: nodes), resolver: resolver) { stage in
                    if request == token && !Task.isCancelled { message = stage }
                }
                try Task.checkCancellation()
                message = "HTTPS 204 through Tor · Entry via " + entry
            } catch {
                guard !Task.isCancelled, request == token else { return }
                message = switch error {
                case TorRuntimeError.invalidBinary: "Install Tor with Homebrew to run this check."
                case TorConfigurationError.bridgesUnavailable: "Add a vanilla bridge in Bridges or change the bridge policy."
                case TorConfigurationError.transportUnavailable: "This check supports vanilla bridges only."
                case TorProfileCheck.Failure.missingVPN: "Import a VPN server in Servers first."
                case TorProfileCheck.Failure.rejected: "The HTTPS endpoint did not return 204 through Tor."
                case VPNReachabilityError.invalidEndpoint: "Enter a valid HTTPS endpoint."
                case MihomoPreflightError.unverifiedBinary: "Choose the pinned Mihomo v1.19.35 Apple Silicon binary."
                case is VaultError: "Unable to read this identity from Keychain."
                case is ServerDNS.Failure: "Cannot resolve the VPN server through the saved DNS path."
                default: "Could not verify the Tor route. System routing is unchanged."
                }
            }
        }
    }
}
