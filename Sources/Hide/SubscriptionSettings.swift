import SwiftUI

struct SubscriptionSettings: View {
    let identity: Identity
    @State private var address = ""
    @State private var saved = false
    @State private var editing = false
    @State private var removing = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("VPN subscription", systemImage: "link")
                    .font(.headline)
                Spacer()
                Text(saved ? "Saved" : "Not configured").foregroundStyle(.secondary)
            }
            Text("Save an HTTPS subscription for this identity. Download and refresh are not available in this preview.")
                .font(.callout).foregroundStyle(.secondary)
            if editing {
                SecureField("HTTPS subscription URL", text: $address)
                    .textFieldStyle(.roundedBorder)
                    .accessibilityLabel("HTTPS subscription URL")
                HStack {
                    Button("Save") { save() }.buttonStyle(.borderedProminent)
                    Button("Cancel") { address = ""; editing = false; error = nil }
                }
            } else {
                HStack {
                    Button(saved ? "Replace subscription…" : "Add subscription…") {
                        address = ""
                        editing = true
                    }
                    if saved { Button("Remove subscription…") { removing = true } }
                }
            }
            if let error { Text(error).foregroundStyle(.red) }
        }
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12))
        .overlay {
            RoundedRectangle(cornerRadius: 12).strokeBorder(.primary.opacity(0.08), lineWidth: 1)
        }
        .task(id: identity.id) {
            do {
                saved = try IdentityVault.load(String.self, secret: .subscription, identity: identity.id) != nil
                error = nil
            } catch {
                saved = false
                self.error = "Unable to access the subscription in Keychain."
            }
        }
        .confirmationDialog("Remove this identity’s subscription?", isPresented: $removing) {
            Button("Remove subscription", role: .destructive) {
                do {
                    try IdentityVault.remove(.subscription, identity: identity.id)
                    saved = false
                    error = nil
                } catch {
                    self.error = VaultError.unavailable.errorDescription
                }
            }
        }
    }

    private func save() {
        let value = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard value.utf8.count <= 4096,
              let url = URLComponents(string: value),
              url.scheme?.lowercased() == "https",
              let host = url.host, !host.isEmpty,
              url.user == nil, url.password == nil, url.fragment == nil else {
            error = "Enter a valid HTTPS URL without embedded credentials or a fragment."
            return
        }
        do {
            try IdentityVault.save(value, secret: .subscription, identity: identity.id)
            saved = true
            address = ""
            editing = false
            error = nil
        } catch {
            self.error = VaultError.unavailable.errorDescription
        }
    }
}
