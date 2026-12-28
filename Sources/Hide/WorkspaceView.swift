import SwiftUI

struct WorkspaceView: View {
    @Bindable var model: Workspace
    @State private var identityToEdit: Identity?
    @State private var identityToDelete: Identity?
    @State private var identityName = ""
    @State private var identityError: String?

    var body: some View {
        if model.keychainAccess == .ready {
            workspace
        } else {
            KeychainExplanation(appearance: model.preferences.appearance, access: model.keychainAccess) {
                Task { await model.unlockKeychain() }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(model.preferences.appearance.surface)
            .tint(model.preferences.appearance.accent)
            .frame(minWidth: 720, minHeight: 535)
        }
    }

    private var workspace: some View {
        HStack(spacing: 0) {
            VStack(spacing: 0) {
                HStack(spacing: 10) {
                    if let image = (model.preferences.dockIcon ?? .alias).image {
                        Image(nsImage: image).resizable().frame(width: 38, height: 38)
                            .accessibilityHidden(true)
                    }
                    if let wordmark = model.preferences.appearance == .light ? AppIcon.lightWordmark : AppIcon.wordmark {
                        Image(nsImage: wordmark).resizable().scaledToFit().frame(width: 86)
                            .accessibilityLabel("Hide!")
                    } else {
                        Text("hide!").font(.system(size: 24, weight: .bold)).tracking(-0.7)
                    }
                    Spacer()
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 17)
                ScrollView {
                    VStack(spacing: 3) {
                        ForEach(Destination.allCases.filter { $0 != .settings }) { page in
                            sidebarButton(page)
                        }
                    }
                    .padding(.horizontal, 8)
                }
                .frame(maxHeight: .infinity)
                sidebarButton(.settings)
                    .padding(8)
            }
            .frame(width: 180)
            .frame(maxHeight: .infinity)
            .background(model.preferences.appearance.sidebarSurface)
            Rectangle().fill(model.preferences.appearance.sidebarSurface).overlay(.primary.opacity(0.08)).frame(width: 1)
            VStack(spacing: 0) {
                if model.connection.phase != .idle {
                    ConnectionStatusPanel(connection: model.connection)
                    Divider()
                }
                ScrollView {
                    VStack(alignment: .leading, spacing: 22) {
                        if model.destination ?? .overview == .overview {
                            Overview(model: model)
                        } else {
                            pageContent(model.destination ?? .overview)
                        }
                    }
                    .frame(maxWidth: 1050, alignment: .leading)
                    .padding(28)
                    .frame(maxWidth: .infinity)
                }
                .id(model.destination)
                .frame(maxHeight: .infinity)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(model.preferences.appearance.surface)
        }
        .tint(model.preferences.appearance.accent)
        .frame(minWidth: 720, maxWidth: .infinity, minHeight: 535, maxHeight: .infinity)
        .disabled(model.removingIdentity)
        .task(id: model.preparationKey) {
            if let key = model.preparationKey { await model.prepare(key) }
        }
        .sheet(item: $model.sheet) { sheet in
            if sheet == .importProfile {
                ImportProfile(model: model, identity: model.identity)
            } else {
                ProfileEditor(model: model, creatingIdentity: sheet == .identity,
                              identityID: model.identity.id, draft: model.identity.profile)
            }
        }
        .alert("Rename identity", isPresented: Binding(
            get: { identityToEdit != nil },
            set: { if !$0 { identityToEdit = nil } }
        )) {
            TextField("Identity name", text: $identityName)
            Button("Cancel", role: .cancel) { identityToEdit = nil }
            Button("Save") {
                if let identityToEdit, !model.renameIdentity(identityToEdit.id, to: identityName) {
                    identityError = "Choose a unique name between 1 and 64 characters."
                }
                identityToEdit = nil
            }
        }
        .confirmationDialog("Delete identity and its saved servers, bridges and subscriptions?",
                            isPresented: Binding(
                                get: { identityToDelete != nil },
                                set: { if !$0 { identityToDelete = nil } }
                            )) {
            Button("Delete identity", role: .destructive) {
                if let id = identityToDelete?.id {
                    Task {
                        do { try await model.removeIdentity(id) }
                        catch { identityError = "Unable to remove all Keychain items. Some saved items may already have been removed. Retry to finish." }
                    }
                }
                identityToDelete = nil
            }
        }
        .alert("Identity", isPresented: Binding(
            get: { identityError != nil },
            set: { if !$0 { identityError = nil } }
        )) {
            Button("OK") { identityError = nil }
        } message: { Text(identityError ?? "") }
    }

    private func sidebarButton(_ page: Destination) -> some View {
        let selected = (model.destination ?? .overview) == page
        let appearance = model.preferences.appearance
        return Button {
            model.destination = page
        } label: {
            HStack(spacing: 12) {
                Image(systemName: page.icon)
                    .font(.system(size: 16, weight: .medium))
                    .foregroundStyle(selected ? appearance.accent : Color.secondary)
                    .frame(width: 20)
                    .accessibilityHidden(true)
                Text(page.rawValue)
                    .font(.system(size: 14, weight: selected ? .semibold : .regular))
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 11)
            .frame(minHeight: 38)
            .foregroundStyle(.primary)
            .background(selected ? appearance.sidebarSelection : .clear, in: RoundedRectangle(cornerRadius: 9))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    @ViewBuilder private func pageContent(_ page: Destination) -> some View {
        HStack(spacing: 14) {
            Image(systemName: page.icon)
                .font(.title2)
                .foregroundStyle(model.preferences.appearance.accent)
                .frame(width: 46, height: 46)
                .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 12))
                .accessibilityHidden(true)
            Text(page.rawValue).font(.largeTitle.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
            Spacer()
        }
        if model.connection.busy && page != .inspector && page != .settings {
            Label("Disconnect to make changes.", systemImage: "lock")
                .font(.callout).foregroundStyle(.secondary)
        }
        pageControls(page)
            .disabled(model.connection.busy && page != .inspector && page != .settings && page != .routing)
    }

    @ViewBuilder private func pageControls(_ page: Destination) -> some View {
        switch page {
        case .overview:
            EmptyView()
        case .identities:
            Text("Each identity keeps its own connection profile.").foregroundStyle(.secondary)
            if model.removingIdentity { ProgressView("Removing identity from Keychain…") }
            VStack(spacing: 0) {
                ForEach(model.preferences.identities) { identity in
                    HStack(spacing: 0) {
                    Button {
                        model.selectIdentity(identity.id)
                    } label: {
                        HStack(spacing: 14) {
                            Image(systemName: "person.crop.circle")
                                .font(.title2)
                                .foregroundStyle(.secondary)
                                .accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(identity.name).font(.headline)
                                Text(identity.profile.policy.title).font(.callout).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if identity.id == model.identity.id {
                                Label("Selected", systemImage: "checkmark.circle.fill")
                                    .foregroundStyle(Color.accentColor)
                            } else {
                                Image(systemName: "chevron.right").foregroundStyle(.secondary)
                            }
                        }
                        .padding(16)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    Menu {
                        Button("Rename…") { identityName = identity.name; identityToEdit = identity }
                        Button("Edit profile…") { model.selectIdentity(identity.id); model.sheet = .profile }
                        Button("Delete…", role: .destructive) { identityToDelete = identity }
                            .disabled(model.preferences.identities.count == 1)
                    } label: { Image(systemName: "ellipsis") }
                        .menuStyle(.borderlessButton)
                        .fixedSize()
                        .accessibilityLabel("Manage \(identity.name)")
                        .padding(.trailing, 16)
                    }
                    if identity.id != model.preferences.identities.last?.id { Divider().padding(.leading, 50) }
                }
            }
            .hidePanel()
            Button("New identity") { model.sheet = .identity }.buttonStyle(.borderedProminent)
            if model.preferences.identities.count == 1 {
                Text("Keep at least one identity.").font(.callout).foregroundStyle(.secondary)
            }
        case .profiles:
            VStack(spacing: 0) {
                ForEach(Preset.allCases, id: \.self) { preset in
                    HStack(spacing: 14) {
                        Image(systemName: preset == .vpn ? "shield" : preset == .hybrid ? "arrow.triangle.branch" : "network")
                            .font(.title2)
                            .foregroundStyle(.secondary)
                            .frame(width: 30)
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(preset.rawValue).font(.headline)
                            Text(preset.summary).font(.callout).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(model.identity.profile.policy == preset.policy ? "Selected" : "Select") {
                            model.applyPreset(preset)
                        }
                        .disabled(model.identity.profile.policy == preset.policy)
                        .accessibilityLabel("Select \(preset.rawValue)")
                    }
                    .padding(16)
                    if preset != Preset.allCases.last { Divider().padding(.leading, 60) }
                }
            }
            .hidePanel()
            HStack {
                Button("Edit current profile") { model.sheet = .profile }
                Button("Import profile…") { model.sheet = .importProfile }
            }
        case .servers:
            ImportedServers(identity: model.identity,
                prefilledAddress: model.subscriptionDraft?.identity == model.identity.id ? model.subscriptionDraft?.address : nil,
                onPrefillUsed: { model.subscriptionDraft = nil }, failedRefreshes: model.subscriptionRefreshErrors,
                exitComparisons: $model.exitComparisons, connection: model.connection, originalIP: model.connection.originalIP,
                reviewRouting: { model.destination = .routing })
                .id("\(model.identity.id)-\(model.serverRevision)")
                .padding(18).hidePanel()
            Button("Import manual server…") { model.sheet = .importProfile }
        case .routing:
            HStack {
                Text("Connection policy · \(model.identity.name)").font(.headline)
                Spacer()
                Button("Edit routes…") { model.sheet = .profile }.disabled(model.connection.busy)
            }
            PolicyRows(policy: model.identity.profile.policy).padding(18).hidePanel()
            GeoRouteSettings(identity: model.identity, exitComparisons: model.exitComparisons, details: model.connection.exitDetails) {
                model.serverRevision += 1
            }
                .disabled(model.connection.busy)
                .id(model.identity.id).padding(18).hidePanel()
        case .bridges:
            TorBridgeSettings(model: model).id(model.identity.id).padding(18).hidePanel()
            BridgeDiagnosticView(identity: model.identity).disabled(model.connection.busy).id(model.identity.id.uuidString + model.identity.profile.policy.tcp.rawValue).padding(18).hidePanel()
        case .inspector:
            #if HIDE_PACKET_LAB
            PacketLabView().disabled(model.connection.busy)
            Divider()
            #endif
            Label("Protection unverified", systemImage: "shield.slash")
                .font(.title3.bold())
            if model.connection.busy {
                Text("Review the current route above. Disconnect to run local checks.")
                    .foregroundStyle(.secondary)
            } else {
                Text("Connect from Overview to check DNS, HTTPS and exit IPs.").foregroundStyle(.secondary)
                Text("Local checks").font(.headline)
                TorOfflineCheckView().padding(18).hidePanel()
                DisclosureGroup("Test a specific server or HTTPS address") {
                    VPNReachabilityView(identity: model.identity).id(model.identity.id).padding(.top, 10)
                }.padding(18).hidePanel()
                NativeTUNPreflightView(identity: model.identity).id(model.identity.id).padding(18).hidePanel()
            }
            Text("Configured policy").font(.headline)
            PolicyRows(policy: model.identity.profile.policy).padding(18).hidePanel()
            if model.identity.tunnelSettings.auditEnabled {
                Label("Audit compatibility enabled · real DNS · sniffing off", systemImage: "checkmark.shield")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if model.connection.active {
                Text("Observed exit IPs").font(.headline)
                VStack(spacing: 0) {
                    ForEach(Array(EgressTarget.all.enumerated()), id: \.element.id) { index, target in
                        let observation = model.connection.egressObservations.first { $0.target == target }
                        HStack(alignment: .top, spacing: 12) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(target.domain).font(.subheadline.weight(.medium))
                                Text(target.region).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer(minLength: 4)
                            VStack(alignment: .trailing, spacing: 3) {
                                if let address = observation?.address {
                                    Text(address).font(.system(.subheadline, design: .monospaced)).textSelection(.enabled)
                                    if let place = model.connection.egressPlaces[address] {
                                        Text([place.city, place.country].filter { !$0.isEmpty }.joined(separator: ", "))
                                            .font(.caption).foregroundStyle(.secondary)
                                    }
                                } else {
                                    Text(model.connection.checkingInternet ? "Checking…" : (observation == nil ? "Not checked" : "Unavailable"))
                                        .foregroundStyle(.secondary)
                                }
                            }.multilineTextAlignment(.trailing)
                        }.padding(14)
                        if index < EgressTarget.all.count - 1 { Divider().padding(.leading, 14) }
                    }
                }.hidePanel()
                Text("Each HTTPS site reports the public address it sees. The exit can vary by destination.")
                    .font(.caption).foregroundStyle(.secondary)
                if !model.connection.egressPlaces.isEmpty {
                    Text(GeoLocation.attribution).font(.caption2).foregroundStyle(.secondary)
                }
            }
            Text("System observations").font(.headline)
            let observation = model.connection.systemObservation
            let rows = systemObservationRows
            VStack(spacing: 0) {
                ForEach(Array(rows.enumerated()), id: \.offset) { index, row in
                    HStack {
                        Text(row.0).foregroundStyle(.secondary)
                        Spacer(minLength: 12)
                        Text(row.1).multilineTextAlignment(.trailing)
                    }.padding(14)
                    if index < rows.count - 1 { Divider().padding(.leading, 14) }
                }
            }
            .hidePanel()
            if let observation {
                Text("Last kernel observation · " + observation.time.formatted(date: .omitted, time: .standard))
                    .font(.caption).foregroundStyle(.secondary)
            }
        case .settings:
            VStack(alignment: .leading, spacing: 12) {
                Picker("Theme", selection: $model.preferences.appearance) {
                    ForEach(Appearance.allCases, id: \.self) { choice in
                        Text(choice.title).tag(choice)
                    }
                }
                .pickerStyle(.segmented)
                Divider()
                AppIconPicker(selection: Binding(
                    get: { model.preferences.dockIcon ?? .alias },
                    set: { model.preferences.dockIcon = $0 }
                ))
            }
            .padding(18)
            .hidePanel()
            connectionSettings.disabled(model.connection.busy)
        }
    }

    @ViewBuilder private var connectionSettings: some View {
        Text("Connection · \(model.identity.name)").font(.headline)
        Text(model.connection.busy ? "Disconnect to change connection settings." : "Changes apply the next time this identity connects.")
            .font(.callout).foregroundStyle(.secondary)
        VStack(alignment: .leading, spacing: 16) {
            Picker("TCP route", selection: Binding(
                get: { model.identity.profile.policy.tcp },
                set: { value in
                    var profile = model.identity.profile
                    profile.policy.tcp = value
                    model.apply(profile)
                }
            )) {
                ForEach(TCP.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            Picker("UDP route", selection: Binding(
                get: { model.identity.profile.policy.udp },
                set: { value in
                    var profile = model.identity.profile
                    profile.policy.udp = value
                    model.apply(profile)
                }
            )) {
                Text("Block").tag(false)
                Text("VPN").tag(true)
            }
            .pickerStyle(.segmented)
            Picker("Tor bridges", selection: Binding(
                get: { model.identity.profile.bridges },
                set: { value in
                    var profile = model.identity.profile
                    profile.bridges = value
                    model.apply(profile)
                }
            )) {
                ForEach(Bridges.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .disabled(!model.identity.profile.policy.tcp.usesTor)
            Button("Edit profile and destination rules…") { model.sheet = .profile }
        }.padding(18).hidePanel()
        VStack(alignment: .leading, spacing: 12) {
            Label("Server scanning", systemImage: "waveform.path.ecg").font(.headline)
            Picker("Scan mode", selection: $model.scanSettings.mode) {
                ForEach(ServerScanSettings.Mode.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            if model.scanSettings.mode == .parallel {
                Picker("Time per server", selection: $model.scanSettings.timeLimit) {
                    ForEach(ServerScanSettings.TimeLimit.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                Text("Checks start together. The time limit applies to each server.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Text("Connect reuses matching results from Servers for two minutes. Changes to DNS or test settings require new checks.")
                .font(.caption).foregroundStyle(.secondary)
        }.padding(18).hidePanel()
        TunnelSettingsPanel(settings: $model.tunnelSettings, tcp: model.identity.profile.policy.tcp)
            .id(model.identity.id).padding(18).hidePanel()
        CustomDNSSettings(identity: model.identity) {
            model.connection.clearServerEvidence()
            model.serverRevision += 1
        }.id(model.identity.id)
    }

    private func observedPath(_ value: Bool?) -> String {
        guard let value else {
            if !model.connection.active { return "Not tested" }
            return model.connection.systemObservation == nil ? "Awaiting observation" : "Unavailable"
        }
        return value ? "Matches Hide! tunnel" : "Mismatch observed"
    }

    private var systemObservationRows: [(String, String)] {
        let observation = model.connection.systemObservation
        let check = model.connection.internetCheck
        let filter = check?.filterDelta
        let counters = observation?.counters.map { counters in
            let incoming = ByteCountFormatter.string(fromByteCount: Int64(clamping: counters.received), countStyle: .file)
            let outgoing = ByteCountFormatter.string(fromByteCount: Int64(clamping: counters.sent), countStyle: .file)
            return "In \(incoming) · Out \(outgoing)"
        } ?? "Unavailable"
        let udp = model.connection.traffic.map { "\($0.routes.reduce(0) { $0 + $1.udp }) active flows" } ?? "Unavailable"
        func count(_ value: UInt64?) -> String { value.map { String($0) } ?? "Unavailable" }
        return [
            ("IPv4 sampled routes", observedPath(observation?.ipv4)),
            ("IPv6 sampled routes", observedPath(observation?.ipv6)),
            ("System DNS resolver", observedPath(observation?.resolver)),
            ("Kernel tunnel bytes", counters),
            ("Core UDP activity", udp),
            ("Numeric DNS over HTTPS", internetResult(check?.numericHTTPS)),
            ("Tunnel DNS reply", internetResult(check?.tunnelDNS)),
            ("Local protected DNS reply", internetResult(check?.loopbackDNS)),
            ("macOS hostname lookup", internetResult(check?.systemDNS)),
            ("Ordinary HTTPS 204", internetResult(check?.ordinaryHTTPS)),
            ("PF carrier packets sent", count(filter?.carrierSent)),
            ("PF carrier packets received", count(filter?.carrierReceived)),
            ("PF tunnel packets sent", count(filter?.tunnelSent)),
            ("PF blocked packets", count(filter?.blockedSent)),
            ("Kill switch on tunnel loss", "Not tested"),
            ("Identity transitions", "Not tested")
        ]
    }

    private func internetResult(_ result: SystemInternetCheck.Result?) -> String {
        switch result {
        case .passed: "Passed"
        case .failed: "Failed"
        case .skipped: "Not checked"
        case nil: model.connection.checkingInternet ? "Checking…" : "Not tested"
        }
    }

}

struct TunnelSettingsPanel: View {
    @Binding var settings: TunnelSettings
    let tcp: TCP

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Mihomo TUN", systemImage: "point.3.connected.trianglepath.dotted").font(.headline)
                Spacer()
                Button("Reset") { settings = TunnelSettings() }
                    .disabled(settings == TunnelSettings())
                    .accessibilityLabel("Reset tunnel settings")
            }
            Toggle("Security Audit compatibility", isOn: $settings.auditEnabled)
                .toggleStyle(.switch)
            Text("Uses real DNS answers, disables sniffing and enforces the profile’s allowed routes.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if settings.auditEnabled {
                let effective = settings.effective(for: tcp)
                HStack { Text("Network stack"); Spacer(); Text(effective.stack.rawValue) }
                HStack { Text("MTU (bytes)"); Spacer(); Text(String(effective.mtu.rawValue)) }
                Text("TCP and VPN-carried UDP follow the configured routes. Raw packets and ICMP require separate support and verification.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            } else {
                Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 10) {
                    GridRow {
                        Text("Network stack")
                        Picker("Network stack", selection: $settings.stack) {
                            ForEach(TunnelSettings.Stack.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                        }
                    }
                    GridRow {
                        Text("MTU (bytes)")
                        Picker("MTU in bytes", selection: $settings.mtu) {
                            ForEach(TunnelSettings.MTU.allCases, id: \.self) { Text(String($0.rawValue)).tag($0) }
                        }
                    }
                }.labelsHidden().pickerStyle(.segmented)
            }
            Text("System connections use gVisor. Inspector can validate System and Mixed configurations.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct KeychainExplanation: View {
    let appearance: Appearance
    var access: Workspace.KeychainAccess = .warning
    let proceed: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Image(systemName: "lock.shield").font(.system(size: 38, weight: .medium))
                .foregroundStyle(appearance.accent)
            Text(access == .denied ? "Keychain access required" : "Preparing Hide!").font(.title.bold())
            Text("Hide! stores VPN credentials, subscription links, and Tor bridges in macOS Keychain.")
                .fixedSize(horizontal: false, vertical: true)
            Text("Allow access in the macOS dialog to check your saved routes.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Text("Approve the network helper once per app launch for connection, diagnostics and recovery. Before connecting, api64.ipify.org sees your current public IP for the map.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if access == .checking {
                ProgressView("Waiting for macOS Keychain…")
            } else if access == .denied {
                Label("Keychain access was denied or unavailable. Unlock your login keychain and try again. Your saved credentials were kept.", systemImage: "lock.trianglebadge.exclamationmark")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if access == .denied {
                    Button("Retry Keychain", action: proceed).buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                }
                Button("Quit Hide!") { NSApp.terminate(nil) }
            }
        }
        .padding(32).frame(maxWidth: 480, alignment: .leading)
    }
}

private struct ConnectionStatusPanel: View {
    let connection: SystemConnection

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .top, spacing: 12) {
                Text(connection.title).font(.title3.weight(.semibold))
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                ViewThatFits(in: .horizontal) {
                    HStack { actions }.fixedSize(horizontal: true, vertical: false)
                    VStack(alignment: .trailing, spacing: 4) { actions }
                }
            }
            Text(connection.detail).font(.callout).foregroundStyle(.secondary)
                .lineLimit(2).truncationMode(.middle).help(connection.detail)
            if connection.active {
                if let check = connection.internetCheck {
                    Text("Protection unverified · Numeric HTTPS \(check.numericHTTPS.rawValue) · Tunnel DNS \(check.tunnelDNS.rawValue) · macOS DNS \(check.systemDNS.rawValue) · HTTPS \(check.ordinaryHTTPS.rawValue)")
                        .font(.caption).foregroundStyle(.secondary).lineLimit(2)
                } else if connection.checkingInternet {
                    Text("Checking system DNS and HTTPS · Protection unverified")
                        .font(.caption).foregroundStyle(.secondary)
                }
                if let count = connection.torCircuitCount {
                    Text("Tor · \(count) built · \(connection.torActiveCircuitCount) active").font(.caption).foregroundStyle(.secondary)
                    if !connection.torPath.isEmpty {
                        let label = connection.torActiveCircuitCount > 0 ? "Active" : count > 0 ? "Built" : "Last observed"
                        Text(label + " · " + connection.torPath).font(.caption).textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                if !connection.torMessage.isEmpty {
                    Text(connection.torMessage).font(.caption).foregroundStyle(.secondary)
                        .lineLimit(2).help(connection.torMessage)
                }
                if let traffic = connection.traffic {
                    HStack(spacing: 14) {
                        Text("Traffic")
                        Label(ByteCountFormatter.string(fromByteCount: Int64(clamping: traffic.download), countStyle: .file),
                              systemImage: "arrow.down").monospacedDigit()
                        Label(ByteCountFormatter.string(fromByteCount: Int64(clamping: traffic.upload), countStyle: .file),
                              systemImage: "arrow.up").monospacedDigit()
                    }.font(.caption).foregroundStyle(.secondary)
                    if traffic.routes.isEmpty {
                        Text("No active core flows").font(.caption).foregroundStyle(.secondary)
                    } else {
                        ScrollView {
                            VStack(spacing: 2) {
                                ForEach(traffic.routes, id: \.outbound) { route in
                                    HStack(spacing: 8) {
                                        Text(connection.routeName(route.outbound)).lineLimit(1)
                                            .help(connection.routeName(route.outbound))
                                        Spacer(minLength: 4)
                                        Text("TCP \(route.tcp) · UDP \(route.udp)" + (route.other > 0 ? " · Other \(route.other)" : ""))
                                            .monospacedDigit().fixedSize()
                                    }.font(.caption).frame(minHeight: 17)
                                }
                            }
                        }
                        .frame(height: CGFloat(min(traffic.routes.count, 3)) * 19)
                    }
                } else {
                    Text("Waiting for core telemetry").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.primary.opacity(0.035))
        .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder private var actions: some View {
        if connection.active && connection.internetCheck != nil {
            Button("Retry checks") { connection.checkInternet() }.disabled(connection.checkingInternet)
        }
        if connection.canRotateTor {
            Button("New Tor circuit") { connection.newTorCircuit() }
        }
        if connection.phase == .blocked || connection.phase == .failed {
            Button("Unlock Internet") { connection.unlock() }
        }
        if connection.busy {
            Button("Disconnect") { connection.disconnect() }
                .disabled(connection.phase == .stopping)
        }
    }
}

extension View {
    func hidePanel() -> some View {
        self
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.primary.opacity(0.047), in: RoundedRectangle(cornerRadius: 12))
            .overlay {
                RoundedRectangle(cornerRadius: 12).strokeBorder(.primary.opacity(0.11), lineWidth: 1)
                    .allowsHitTesting(false)
            }
    }
}

struct CutPanel: Shape {
    var cut: CGFloat = 12

    func path(in rect: CGRect) -> Path {
        let inset = min(cut, rect.width / 2, rect.height / 2)
        var path = Path()
        path.move(to: rect.origin)
        path.addLine(to: CGPoint(x: rect.maxX - inset, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.minY + inset))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX + inset, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX, y: rect.maxY - inset))
        path.closeSubpath()
        return path
    }
}

private struct RouteIndicator: View {
    let accent: Color
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        TimelineView(.animation(minimumInterval: 1.0 / 24, paused: reduceMotion)) { tick in
            Canvas { context, size in
                let phase = tick.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 2) / 2
                for index in 0..<18 {
                    let step = Double(index) / 18
                    let angle = step * 2 * Double.pi
                    let trail = (phase - step + 1).truncatingRemainder(dividingBy: 1)
                    let opacity = reduceMotion ? 1 : 0.25 + 0.75 * pow(1 - trail, 3)
                    let dot = CGRect(x: size.width / 2 + 11 * cos(angle) - 1.5,
                                     y: size.height / 2 + 11 * sin(angle) - 1.5, width: 3, height: 3)
                    context.fill(Path(ellipseIn: dot), with: .color(accent.opacity(opacity)))
                }
            }
        }.frame(width: 26, height: 26).accessibilityHidden(true)
    }
}

private struct Overview: View {
    @Bindable var model: Workspace
    @State private var compactRoute = false
    @State private var queued: Workspace.PreparationKey?
    private var appearance: Appearance { model.preferences.appearance }
    private var profile: ConnectionProfile { model.identity.profile }
    private var blocked: Bool { model.forUDP && !profile.policy.udp }
    private var observedRoutes: [String] {
        (model.connection.traffic?.routes ?? []).filter { model.forUDP ? $0.udp > 0 : $0.tcp > 0 }
            .map { model.connection.routeName($0.outbound) }
    }
    private var geographicRoutes: [ObservedRoute] {
        let connection = model.connection
        guard connection.active, !blocked else { return [] }
        var routes: [ObservedRoute] = []
        if !model.forUDP && (profile.policy.tcp.usesTor || connection.torCircuitCount != nil) {
            var places = connection.torLocations
            if let entry = connection.torEntryLocation { places.insert(entry, at: 0) }
            let state = connection.torActiveCircuitCount > 0 ? "Active" :
                (connection.torCircuitCount ?? 0) > 0 ? "Built · idle" : "Last observed"
            if !places.isEmpty {
                let title = connection.torLocations.isEmpty ? "VPN entry · awaiting Tor" : state + " Tor circuit · estimated"
                routes.append(.init(title: title, places: places))
            }
            if profile.policy.tcp.usesTor { return routes }
        }
        let flows = (connection.traffic?.routes ?? []).filter { model.forUDP ? $0.udp > 0 : $0.tcp > 0 }
        let carriers = flows.compactMap { route -> ObservedRoute? in
            guard let location = connection.vpnLocations[route.outbound] else { return nil }
            return .init(title: connection.routeName(route.outbound) + " · endpoint estimate", places: [location], kind: .carrier)
        }
        routes += carriers
        if carriers.isEmpty, let key = model.forUDP ? connection.primaryUDP : connection.primaryTCP,
           let location = connection.vpnLocations[key] {
            routes.append(.init(title: "Selected VPN · estimated", places: [location], kind: .carrier))
        }
        return routes
    }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 7) {
                Label {
                    Text(model.connection.phase == .idle ? model.connection.title : "Route overview")
                } icon: {
                    if model.connection.active {
                        Image(systemName: "network")
                    } else if model.connection.phase == .starting {
                        RouteIndicator(accent: model.preferences.appearance.accent)
                    } else {
                        Image(systemName: "circle.dotted")
                    }
                }
                    .font(.largeTitle.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                HStack(spacing: 8) {
                    Text("Identity").foregroundStyle(.secondary)
                    identityMenu.disabled((model.connection.busy && !model.connection.active) || model.connection.switchingIdentity)
                }
            }
            Spacer()
            Button { model.sheet = .identity } label: {
                Label("New identity", systemImage: "plus")
            }
            .disabled(model.connection.busy)
            .help(model.connection.busy ? "Disconnect to create an identity" : "Create an identity")
        }
        if model.connection.startingAuthorization {
            ProgressView("Checking administrator access…").controlSize(.small)
        } else if let message = model.connection.startupMessage, model.connection.phase == .idle {
            HStack {
                Label(model.connection.startupFailure == .conflict
                      ? "Disconnect the other VPN, then select Retry to connect." : message,
                      systemImage: "exclamationmark.triangle")
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button("Retry") { Task { await model.connection.authorizeStartup(retry: true) } }
            }
        }
        if !model.connection.busy {
            launchPanel
        }
        Group {
            if compactRoute {
                compactRouteView
            } else {
                ObservedGlobe(routes: mapRoutes, accent: model.preferences.appearance.accent,
                              emptyMessage: blocked ? "Blocked by profile" : "No observed locations")
            }
        }
            .overlay(alignment: .topLeading) {
                HStack(spacing: 2) {
                    transportButton("TCP", udp: false)
                    transportButton("UDP", udp: true)
                }
                .padding(3)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 4))
                .accessibilityElement(children: .contain)
                .accessibilityLabel("Transport")
                .padding(12)
            }
        HStack(spacing: 10) {
            Image(systemName: "network").foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 3) {
                Text("Public IP before connection").font(.caption).foregroundStyle(.secondary)
                if let address = model.connection.originalIP {
                    Text(address).font(.callout.monospaced()).textSelection(.enabled)
                } else {
                    Text(model.connection.checkingOriginalIP || model.connection.startingAuthorization
                         ? "Checking…" : "No address recorded").font(.callout)
                }
            }
            if model.connection.phase == .idle {
                Button { Task { await model.connection.checkOriginalIP() } } label: {
                    Image(systemName: "arrow.clockwise")
                }.buttonStyle(.borderless).help("Refresh public IP").accessibilityLabel("Refresh public IP")
                    .disabled(model.connection.checkingOriginalIP || model.connection.startingAuthorization)
            }
            Spacer()
            Button { compactRoute.toggle() } label: {
                Label(compactRoute ? "Globe" : "Compact route", systemImage: compactRoute ? "globe" : "point.3.connected.trianglepath.dotted")
            }.controlSize(.small)
        }
        .padding(.horizontal, 12).padding(.vertical, 8).hidePanel()
        let flagged = model.exitComparisons.values.filter(\.warning).count
        if flagged > 0 {
            HStack {
                Label("Possible bypass or destination routing · \(flagged) servers", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange).font(.callout)
                Spacer()
                Button("Review routes…") { model.destination = .routing }
            }
        }
        if profile.policy.tcp.usesTor {
            detail("Tor bridges", profile.bridges.rawValue) { model.destination = .bridges }
        }
        detail("Connection checks", "Inspector") { model.destination = .inspector }
        .sheet(item: $model.connectionSheet) { mode in
            if profile.policy.tcp.usesTor {
                TorProfileCheckView(identity: model.identity, connection: model.connection, startImmediately: mode == .connect)
            } else {
                VPNProfileCheckView(identity: model.identity, connection: model.connection, startImmediately: mode == .connect)
            }
        }
        .onChange(of: model.identity) { model.connectionSheet = nil }
        .onChange(of: model.connection.busy) { if model.connection.busy { model.connectionSheet = nil } }
    }

    private var launchPanel: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Text("Profile").foregroundStyle(.secondary)
                Menu {
                    ForEach(Preset.allCases, id: \.self) { preset in
                        Button {
                            model.applyPreset(preset)
                        } label: {
                            if profile.policy == preset.policy {
                                Label(preset.rawValue, systemImage: "checkmark")
                            } else { Text(preset.rawValue) }
                        }
                    }
                    Divider()
                    Button("Edit profile and routing…") { model.sheet = .profile }
                } label: {
                    Text(profile.policy.title).font(.headline)
                }
                .fixedSize().accessibilityLabel("Connection profile").accessibilityValue(profile.policy.title)
                Button("Edit…") { model.sheet = .profile }
                    .help("Edit profile and routing").accessibilityLabel("Edit profile and routing")
                Spacer(minLength: 0)
                if model.preparation == .empty && model.connection.phase == .idle {
                    Button("Add server…") { model.destination = .servers }.buttonStyle(.borderedProminent)
                } else {
                    Button {
                        if queued != nil { queued = nil }
                        else if model.preparation.running, let key = model.preparationKey { queued = key }
                        else { model.connectionSheet = .connect }
                    } label: {
                        Label(queued != nil ? "Cancel" : model.connection.phase == .idle ? "Connect" : "Reconnect…",
                              systemImage: queued != nil ? "xmark" : "power")
                            .font(.headline)
                            .padding(.horizontal, 16).frame(minHeight: 36)
                            .foregroundStyle(appearance.accentInk)
                            .background(appearance.accent, in: RoundedRectangle(cornerRadius: 9))
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(!model.canOpenConnection)
                }
                Button {
                    model.connectionSheet = .options
                } label: { Image(systemName: "ellipsis.circle").font(.title3) }
                    .buttonStyle(.borderless).accessibilityLabel("Advanced connection options")
                    .help("Advanced connection options")
                    .disabled(queued != nil || model.preparation.running || !model.canOpenConnection)
            }
            HStack(spacing: 18) {
                Label("TCP · " + profile.policy.tcp.rawValue, systemImage: "arrow.right")
                Label("UDP · " + (profile.policy.udp ? "VPN" : "Blocked"),
                      systemImage: profile.policy.udp ? "arrow.up.arrow.down" : "nosign")
            }
            .font(.callout)
            .foregroundStyle(.secondary)
            if model.connection.phase == .idle {
                Divider()
                HStack(spacing: 8) {
                    if model.preparation.running {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: "waveform.path.ecg").foregroundStyle(appearance.accent)
                    }
                    Text(model.connection.checkingOriginalIP ? "Checking public IP…" : model.preparation.label)
                        .font(.callout).monospacedDigit()
                    Spacer(minLength: 0)
                    if !model.preparation.running && model.preparationKey != nil {
                        Button { model.serverRevision += 1; model.connection.clearServerEvidence() } label: {
                            Label("Check again", systemImage: "arrow.clockwise")
                        }.controlSize(.small).fixedSize()
                    }
                }
                if case let .checking(done, total) = model.preparation {
                    ProgressView(value: Double(done), total: Double(total)).controlSize(.small)
                }
                if !model.subscriptionRefreshErrors.isEmpty {
                    Button("Subscription update failed · Review servers") { model.destination = .servers }
                        .buttonStyle(.link)
                }
                if profile.policy.tcp == .tor {
                    Text(profile.bridges == .automatic
                         ? "Tor entry and public bridge discovery use your current network."
                         : "Tor connects over your current network.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Text(model.connection.startupFailure == .conflict
                     ? "Server checks use the current VPN."
                     : queued == nil ? "Connect starts a system tunnel and may interrupt existing connections." :
                        "Hide! will connect when checks finish. Cancel to stay disconnected.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(16).hidePanel()
        .onChange(of: model.preparation) {
            guard let queued, !model.preparation.running else { return }
            self.queued = nil
            guard model.canOpenConnection, model.preparationKey == queued, model.preparation.canStartQueued else { return }
            model.connectionSheet = .connect
        }
        .onChange(of: model.preparationKey) { if queued != model.preparationKey { queued = nil } }
        .onDisappear { queued = nil }
    }

    private var identityMenu: some View {
        let name = model.identity.name
        let font = NSFont.systemFont(ofSize: 13, weight: .medium)
        let nameWidth = ceil((name as NSString).size(withAttributes: [.font: font]).width)
        return Menu {
            Picker("Active identity", selection: model.identityBinding) {
                ForEach(model.preferences.identities) { identity in
                    Text(identity.name).tag(identity.id)
                }
            }
            .pickerStyle(.inline)
        } label: {
            Text(name)
                .font(.system(size: 13, weight: .medium))
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(width: min(nameWidth + 2, 210), alignment: .leading)
        }
        .fixedSize()
        .accessibilityLabel("Active identity")
        .accessibilityValue(name)
        .help(name)
    }

    private func transportButton(_ title: String, udp: Bool) -> some View {
        let selected = model.forUDP == udp
        let appearance = model.preferences.appearance
        return Button { model.forUDP = udp } label: {
            Text(title)
                .font(.system(size: 12, weight: .semibold))
                .frame(width: 44, height: 25)
                .foregroundStyle(selected ? appearance.accentInk : Color.primary)
                .background(selected ? appearance.accent : .clear, in: RoundedRectangle(cornerRadius: 5))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var mapRoutes: [ObservedRoute] {
        guard let place = model.connection.originalPlace else { return geographicRoutes }
        return [ObservedRoute(title: "Before connection · estimated", places: [place], kind: .origin)] + geographicRoutes
    }

    private var compactRouteView: some View {
        VStack(spacing: 16) {
            Image(systemName: blocked ? "hand.raised" : "point.3.connected.trianglepath.dotted")
                .font(.largeTitle)
                .foregroundStyle(model.preferences.appearance.accent)
            Text(model.connection.active ? (blocked ? "Blocked by profile" :
                !geographicRoutes.isEmpty ? geographicRoutes.map { route in [model.connection.originalPlace?.title, route.summary].compactMap { $0 }.joined(separator: " → ") }.joined(separator: "\n") :
                observedRoutes.isEmpty ? "No active flows for this transport" : observedRoutes.joined(separator: " · ")) :
                (blocked ? "Blocked by profile" : model.connection.originalPlace?.title ?? "No observed locations"))
                .font(.headline)
                .multilineTextAlignment(.center)
                .textSelection(.enabled)
            if !mapRoutes.isEmpty {
                GeolocationAttribution()
            }
        }
        .frame(maxWidth: .infinity)
        .frame(height: 200)
        .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12))
        .accessibilityElement(children: .combine)
    }

    private func detail(_ name: String, _ value: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack {
                Text(name)
                Spacer()
                Text(value).foregroundStyle(.secondary)
                Image(systemName: "chevron.right")
                    .font(.caption.bold())
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
            .padding(.vertical, 10)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}
