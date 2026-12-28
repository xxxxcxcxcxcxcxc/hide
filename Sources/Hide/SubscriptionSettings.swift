import HideEngine
import SwiftUI

struct SubscriptionEditor: View {
    let subscription: VPNSubscription?
    let save: (String, String, Bool) async -> String?
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var address: String
    @State private var deviceBinding: Bool
    @State private var error: String?
    @State private var saving = false

    init(subscription: VPNSubscription? = nil, address: String = "", save: @escaping (String, String, Bool) async -> String?) {
        self.subscription = subscription
        self.save = save
        _name = State(initialValue: subscription?.displayName ?? "")
        _address = State(initialValue: subscription?.address ?? address)
        _deviceBinding = State(initialValue: subscription?.deviceBinding ?? true)
    }

    private var downloads: Bool { subscription?.address != address.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(subscription == nil ? tr("Add subscription") : tr("Edit subscription"), systemImage: "link")
                .font(.title2.bold())
            VStack(alignment: .leading, spacing: 5) {
                Text(tr("Subscription name")).font(.callout.weight(.medium))
                TextField(tr("Optional · provider host by default"), text: $name).textFieldStyle(.roundedBorder)
                Text(tr("Subscription URL")).font(.callout.weight(.medium))
                SecureField("https://…", text: $address).textFieldStyle(.roundedBorder)
            }
            Toggle(tr("Happ-compatible device binding"), isOn: $deviceBinding)
            Text(tr("Happ compatibility sends a persistent Hide! device ID and macOS information to the provider. It may count as a registered device."))
                .font(.callout).foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 10) {
                notice(tr("The link and server credentials are protected by macOS Keychain."), icon: "lock.shield")
                if downloads {
                    notice(tr("The subscription will be downloaded over your current network and its supported servers saved automatically. The provider receives your current IP address."), icon: "network")
                }
            }
            if let error { Text(tr(error)).foregroundStyle(.red).font(.callout) }
            if saving { ProgressView(tr("Saving to Keychain…")) }
            HStack {
                Spacer()
                Button(tr("Cancel"), role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(downloads ? tr("Save & import") : tr("Save")) {
                    let link = address.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard (try? SubscriptionDownload.validatedURL(link)) != nil else {
                        error = tr("Enter a valid HTTPS subscription link.")
                        return
                    }
                    let title = VPNSubscription.safeName(name, address: link)
                    saving = true
                    Task {
                        defer { saving = false }
                        if let failure = await save(title, link, deviceBinding) { error = failure }
                        else { dismiss() }
                    }
                }
                .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                .disabled(address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(24).frame(width: 470)
        .disabled(saving)
        .interactiveDismissDisabled(saving)
    }

    private func notice(_ message: String, icon: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: icon).frame(width: 20).accessibilityHidden(true)
            Text(tr(message)).frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(.callout).foregroundStyle(.secondary)
    }
}

struct SubscriptionImport: Identifiable {
    enum Path {
        case currentNetwork
        case vpn(URL, UUID?)
    }

    let id = UUID()
    let subscription: VPNSubscription
    let path: Path

    func download(identity: UUID, nodes: [ImportedNode], scheduled: Bool = false) async throws -> SubscriptionDownload.Result {
        let device = try await subscription.deviceBinding ? SubscriptionDevice.current() : nil
        switch path {
        case .currentNetwork:
            guard !scheduled else { throw SubscriptionDownloadError.upstreamUnavailable }
            return try await SubscriptionDownload.initialImport(address: subscription.address, device: device)
        case .vpn(let engine, let selected):
            let accessed = engine.startAccessingSecurityScopedResource()
            defer { if accessed { engine.stopAccessingSecurityScopedResource() } }
            let resolver: CustomDNS? = try await IdentityVault.perform {
                if scheduled { return try CustomDNS.effective(identity: identity) }
                return try IdentityVault.load(CustomDNS.self, secret: .dns, identity: identity)
            }
            try Task.checkCancellation()
            let candidates = VPNCandidates(nodes: nodes)
            guard let result = try await candidates.firstSuccess(for: .tcp, selected: selected, limit: nodes.count, perform: { node in
                try await candidates.withServerRoute(node: node, selected: selected, resolver: resolver, engine: engine) { server, route in
                    try await SubscriptionDownload.fetch(address: subscription.address, node: server, engine: engine,
                                                         route: route, resolver: resolver, device: device)
                }
            }) else { throw SubscriptionDownloadError.upstreamUnavailable }
            return result.value
        }
    }

    func save(_ imported: SubscriptionDownload.Result, identity: UUID) async throws -> ServerLibrary {
        try await IdentityVault.perform { [subscription] in
            try ServerLibrary.update(identity) {
                try $0.refresh(subscription, incoming: imported.configuration.nodes, usage: imported.usage,
                               providerRouting: imported.configuration.providerRouting)
            }
        }
    }

    @MainActor static func message(for failure: Error) -> String {
        switch failure {
        case XraySubscription.Failure.deviceBindingRequired:
            return tr("The provider requires a device ID. Enable Happ-compatible device binding and refresh again.")
        case SubscriptionDownloadError.httpStatus(let code):
            return tr("Subscription server returned HTTP %@. Check the link or device binding. Saved servers were kept.", code)
        case SubscriptionDownloadError.deviceRedirect:
            return tr("The device-bound link redirected to another origin. Use the provider’s subscription URL.")
        case SubscriptionDownloadError.tooLarge, MihomoImportError.tooLarge:
            return tr("Subscription exceeds %@ MiB. Ask for a smaller list. Saved servers were kept.", MihomoImport.maxBytes / 1_048_576)
        case MihomoImportError.tooManyEntries:
            return tr("Subscription exceeds %@ entries. Split it into smaller lists. Saved servers were kept.", MihomoImport.maxEntries)
        case MihomoImportError.smallPayloadTooLarge:
            return tr("The individual configuration exceeds 128 KiB.")
        case let error as URLError where [.secureConnectionFailed, .serverCertificateHasBadDate,
                                          .serverCertificateUntrusted, .serverCertificateHasUnknownRoot,
                                          .serverCertificateNotYetValid, .clientCertificateRejected,
                                          .clientCertificateRequired].contains(error.code):
            return tr("Could not establish a trusted HTTPS connection to the subscription server. Saved servers were kept.")
        case let error as URLError where error.code == .timedOut:
            return tr("The subscription request timed out. Check your network or refresh through a saved VPN. Saved servers were kept.")
        case let error as URLError where [.cannotFindHost, .cannotConnectToHost, .dnsLookupFailed,
                                          .notConnectedToInternet, .networkConnectionLost].contains(error.code):
            return tr("Cannot reach the subscription server. Check your network or refresh through a saved VPN. Saved servers were kept.")
        case SubscriptionDownloadError.upstreamUnavailable:
            return tr("The selected VPN could not reach the subscription server. Saved servers were kept.")
        case ServerDNS.Failure.missingBootstrap:
            return tr("Custom DNS needs a VPN server with a numeric address. Choose one or use Auto.")
        case is ServerDNS.Failure:
            return tr("The protected DNS lookup failed. Check the DNS resolver in Settings.")
        case is TransportRoute.Failure:
            return tr("The network route changed. Retry the subscription refresh.")
        case MihomoPreflightError.unverifiedBinary:
            return tr("Choose the pinned Mihomo binary to refresh through VPN.")
        case VaultError.unavailable:
            return tr("macOS Keychain access was unavailable. Saved servers were kept.")
        case let error as ServerLibrary.Failure:
            return tr(error.errorDescription ?? "The subscription changed during the request.")
        default:
            return tr("Subscription import or validation failed. Saved servers were kept.")
        }
    }
}
