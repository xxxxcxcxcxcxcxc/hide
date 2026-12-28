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
            Label(tr("Route tests"), systemImage: "network").font(.headline)
            Text(chained
                 ? tr("Check Tor through a saved VPN. The speed test measures the entire route.")
                 : tr("Check Tor on the current network. The speed test measures the entire route."))
                .font(.callout).foregroundStyle(.secondary)
            HStack {
                Button(chained ? tr("Check Tor over VPN…") : tr("Check Tor route…")) { checking = true }
                    .buttonStyle(.borderedProminent)
                    .sheet(isPresented: $checking) { TorProfileCheckView(identity: diagnosticIdentity) }
                Button { speed = true } label: { Label(tr("Speed · 10 s…"), systemImage: "speedometer") }
                    .sheet(isPresented: $speed) {
                        TorProfileCheckView(identity: diagnosticIdentity, measureSpeed: true)
                    }
            }
            if TorDirectRuntime.embeddedAvailable {
                Divider()
                Button(tr("Check Snowflake…")) { snowflake = true }
                    .sheet(isPresented: $snowflake) {
                        TorProfileCheckView(identity: Identity(name: identity.name, profile: .init(policy: Preset.tor.policy, bridges: .off)),
                                            snowflakeDiagnostic: true)
                    }
                Text(tr("Snowflake uses WebRTC over the current network. This check runs outside the system tunnel."))
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}
