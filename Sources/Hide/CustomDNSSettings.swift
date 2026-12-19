import SwiftUI

struct CustomDNSSettings: View {
    let identity: Identity
    @State private var saved = false
    @State private var editing = false
    @State private var removing = false
    @State private var address = ""
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("DNS over HTTPS", systemImage: "network")
                    .font(.headline)
                Spacer()
                Text(saved ? "Custom" : "Automatic · Cloudflare").foregroundStyle(.secondary)
            }
            Text("Connections use this resolver through the active VPN or Tor route. Automatic uses https://1.1.1.1/dns-query. Set a numeric HTTPS endpoint to use your own provider.")
                .font(.callout).foregroundStyle(.secondary)
            if editing {
                SecureField("https://192.0.2.53/dns-query", text: $address)
                    .textFieldStyle(.roundedBorder)
                    .accessibilityLabel("DNS over HTTPS endpoint")
                HStack {
                    Button("Save") { save() }
                        .buttonStyle(.borderedProminent)
                        .disabled(address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    Button("Cancel") { address = ""; editing = false; error = nil }
                }
            } else {
                HStack {
                    Button(saved ? "Change resolver…" : "Add resolver…") {
                        address = ""
                        editing = true
                    }
                    if saved { Button("Use automatic DNS…") { removing = true } }
                }
            }
            if let error { Text(error).foregroundStyle(.red) }
        }
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12))
        .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(.primary.opacity(0.08), lineWidth: 1) }
        .task(id: identity.id) {
            do {
                saved = try IdentityVault.load(CustomDNS.self, secret: .dns, identity: identity.id) != nil
                error = nil
            } catch {
                saved = false
                self.error = VaultError.unavailable.errorDescription
            }
        }
        .confirmationDialog("Use automatic DNS for this identity?", isPresented: $removing) {
            Button("Use automatic DNS") {
                do {
                    try IdentityVault.remove(.dns, identity: identity.id)
                    saved = false
                    error = nil
                } catch {
                    self.error = VaultError.unavailable.errorDescription
                }
            }
        }
    }

    private func save() {
        do {
            let resolver = try CustomDNS(address)
            guard ProtectedDNS.supports(resolver.address) else {
                error = "Use an HTTPS address with an IP instead of a hostname and no dns query parameter."
                return
            }
            try IdentityVault.save(resolver, secret: .dns, identity: identity.id)
            saved = true
            editing = false
            address = ""
            error = nil
        } catch {
            self.error = (error as? LocalizedError)?.errorDescription ?? VaultError.unavailable.errorDescription
        }
    }
}
