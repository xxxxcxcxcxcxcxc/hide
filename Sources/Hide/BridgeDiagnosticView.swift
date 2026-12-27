import SwiftUI

struct BridgeDiagnosticView: View {
    let identity: Identity
    @State private var checking = false
    @State private var speed = false
    @State private var snowflake = false

    private var chained: Bool { identity.profile.policy.tcp != .tor }

    private var diagnosticIdentity: Identity {
        var copy = identity
        copy.profile.policy = chained ? Preset.chained.policy : Preset.tor.policy
        return copy
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("Bridge connection check", systemImage: "network").font(.headline)
            Text(chained
                 ? "Check automatic discovery and Tor HTTPS through a saved VPN with the embedded Tor runtime."
                 : "Check automatic discovery and Tor HTTPS over the current network using the embedded Tor runtime.")
                .font(.callout).foregroundStyle(.secondary)
            Button(chained ? "Check Tor over VPN…" : identity.profile.bridges == .automatic ? "Find bridges and check Tor…" : "Check Tor route…") { checking = true }
                .sheet(isPresented: $checking) { TorProfileCheckView(identity: diagnosticIdentity) }
            Button("Tor speed test · 10 s…") { speed = true }
                .sheet(isPresented: $speed) {
                    TorProfileCheckView(identity: diagnosticIdentity, measureSpeed: true)
                }
            if TorDirectRuntime.embeddedAvailable {
                Button("Check Snowflake…") { snowflake = true }
                    .sheet(isPresented: $snowflake) {
                        TorProfileCheckView(identity: Identity(name: identity.name, profile: .init(policy: Preset.tor.policy, bridges: .off)),
                                            snowflakeDiagnostic: true)
                    }
                Text("Snowflake uses WebRTC over the current network. This check runs outside the system tunnel.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}
