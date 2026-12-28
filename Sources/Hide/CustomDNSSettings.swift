import SwiftUI

struct CustomDNSSettings: View {
    let identity: Identity
    var onSave: () -> Void = {}
    @State private var saved = false
    @State private var editing = false
    @State private var removing = false
    @State private var address = ""
    @State private var error: String?
    @State private var loading = true
    @State private var loaded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label(tr("DNS over HTTPS"), systemImage: "network")
                    .font(.headline)
                Spacer()
                Text(!loaded ? tr("Unavailable") : saved ? tr("Custom") : tr("Automatic · Cloudflare")).foregroundStyle(.secondary)
            }
            Text(tr("Connections use this resolver through the active VPN or Tor route. Automatic uses https://1.1.1.1/dns-query. Set a numeric HTTPS endpoint to use your own provider."))
                .font(.callout).foregroundStyle(.secondary)
            if loading {
                ProgressView(tr("Accessing Keychain…"))
            } else if !loaded {
                Button(tr("Retry Keychain")) { Task { await load() } }
            } else {
                HStack {
                    Button(saved ? tr("Change resolver…") : tr("Add resolver…")) {
                        address = ""
                        editing = true
                    }
                    if saved { Button(tr("Use automatic DNS…")) { removing = true } }
                }
            }
            if let error { Text(tr(error)).foregroundStyle(.red) }
        }
        .padding(18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12))
        .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(.primary.opacity(0.08), lineWidth: 1) }
        .task(id: identity.id) {
            await load()
        }
        .sheet(isPresented: $editing, onDismiss: { address = ""; error = nil }) {
            VStack(alignment: .leading, spacing: 14) {
                Text(tr("DNS over HTTPS endpoint")).font(.headline)
                SecureField("https://192.0.2.53/dns-query", text: $address)
                    .textFieldStyle(.roundedBorder)
                    .accessibilityLabel(tr("DNS over HTTPS endpoint"))
                if let error { Text(tr(error)).foregroundStyle(.red) }
                HStack {
                    Spacer()
                    Button(tr("Cancel")) { editing = false }.keyboardShortcut(.cancelAction)
                    Button(tr("Save")) { save() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .padding(22).frame(width: 430).disabled(loading).interactiveDismissDisabled(loading)
        }
        .confirmationDialog(tr("Use automatic DNS for this identity?"), isPresented: $removing) {
            Button(tr("Use automatic DNS")) {
                Task { await store(nil) }
            }
        }
    }

    private func load() async {
        loading = true
        defer { loading = false }
        error = nil
        do {
            saved = try await IdentityVault.perform { [id = identity.id] in
                try IdentityVault.load(CustomDNS.self, secret: .dns, identity: id) != nil
            }
            try Task.checkCancellation()
            loaded = true
        } catch {
            guard !Task.isCancelled else { return }
            loaded = false
            self.error = VaultError.unavailable.errorDescription
        }
    }

    private func save() {
        do {
            let resolver = try CustomDNS(address)
            guard ProtectedDNS.supports(resolver.address) else {
                error = tr("Use an HTTPS address with an IP instead of a hostname and no dns query parameter.")
                return
            }
            Task { await store(resolver) }
        } catch {
            self.error = (error as? LocalizedError)?.errorDescription ?? VaultError.unavailable.errorDescription
        }
    }

    private func store(_ resolver: CustomDNS?) async {
        guard !loading else { return }
        loading = true
        defer { loading = false }
        do {
            try await IdentityVault.perform { [id = identity.id] in
                if let resolver { try IdentityVault.save(resolver, secret: .dns, identity: id) }
                else { try IdentityVault.remove(.dns, identity: id) }
            }
            saved = resolver != nil
            onSave()
            editing = false
            address = ""
            error = nil
        } catch {
            self.error = (error as? LocalizedError)?.errorDescription ?? VaultError.unavailable.errorDescription
        }
    }
}
