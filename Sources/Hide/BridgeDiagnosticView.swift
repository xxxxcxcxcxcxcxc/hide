import SwiftUI
import UniformTypeIdentifiers

struct BridgeDiagnosticView: View {
    let identity: Identity
    @State private var choosing = false
    @State private var checkingChain = false
    @State private var binary: URL?
    @State private var status = "Not tested"

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("Bridge connection check", systemImage: "network")
                .font(.headline)
            if identity.profile.policy.tcp == .chained {
                Text("Check the selected bridge policy through a saved VPN. Tor will not retry on the current network.")
                    .font(.callout).foregroundStyle(.secondary)
                Button("Check Tor over VPN…") { checkingChain = true }
                    .sheet(isPresented: $checkingChain) { TorProfileCheckView(identity: identity) }
            } else {
                Text("Tests up to four saved vanilla bridges using the current network. This exposes Tor connections to your current network provider and does not check system protection. obfs4 and WebTunnel are not tested.")
                    .font(.callout).foregroundStyle(.secondary)
                Text(status).foregroundStyle(.secondary)
                if binary == nil {
                    Button("Choose Tor and test…") { choosing = true }
                } else {
                    Button("Cancel") { binary = nil; status = "Cancelled" }
                }
            }
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result { status = "Testing…"; binary = url }
        }
        .task(id: binary) {
            guard let binary else { return }
            let accessed = binary.startAccessingSecurityScopedResource()
            defer {
                if accessed { binary.stopAccessingSecurityScopedResource() }
                if !Task.isCancelled { self.binary = nil }
            }
            do {
                let saved = try IdentityVault.load([TorBridge].self, secret: .bridges, identity: identity.id) ?? []
                let result = try await TorDirectRuntime.startBridgeSession(binary: binary, saved: saved,
                    bundled: [], attemptTimeout: .seconds(20))
                try await result.runtime.stop()
                try Task.checkCancellation()
                status = "A saved vanilla bridge completed Tor bootstrap."
            } catch {
                if !Task.isCancelled { status = "No bridge verified. Check saved vanilla bridges and the Tor binary." }
            }
        }
    }
}
