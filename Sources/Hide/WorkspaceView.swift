import SwiftUI

struct WorkspaceView: View {
    @Bindable var model: Workspace
    @Environment(\.colorScheme) private var colorScheme

    private static let brandIcon = Bundle.main.url(forResource: "HideAppIcon", withExtension: "icns")
        .flatMap { NSImage(contentsOf: $0) }

    var body: some View {
        NavigationSplitView {
            List(selection: $model.destination) {
                ForEach(Destination.allCases) { page in
                    Label(page.rawValue, systemImage: page.icon)
                        .foregroundStyle(.primary)
                        .tag(page)
                }
            }
            .safeAreaInset(edge: .top, alignment: .leading) {
                Label {
                    Text("Hide!").font(.title2.bold())
                } icon: {
                    if let image = Self.brandIcon {
                        Image(nsImage: image).resizable().frame(width: 38, height: 38)
                    } else {
                        Image(systemName: "point.3.connected.trianglepath.dotted")
                    }
                }
                .padding(.horizontal, 18)
                .padding(.vertical, 16)
            }
            .navigationSplitViewColumnWidth(min: 155, ideal: 180, max: 225)
        } detail: {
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
        }
        .tint(colorScheme == .dark ? .mint : .teal)
        .frame(minWidth: 720, minHeight: 535)
        .sheet(item: $model.sheet) { sheet in
            if sheet == .importProfile {
                ImportProfile(model: model, identity: model.identity)
            } else {
                ProfileEditor(model: model, creatingIdentity: sheet == .identity, draft: model.identity.profile)
            }
        }
    }

    @ViewBuilder private func pageContent(_ page: Destination) -> some View {
        HStack(spacing: 14) {
            Image(systemName: page.icon)
                .font(.title2)
                .foregroundStyle(Color.accentColor)
                .frame(width: 46, height: 46)
                .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 12))
                .accessibilityHidden(true)
            Text(page.rawValue).font(.largeTitle.bold())
                .accessibilityAddTraits(.isHeader)
            Spacer()
        }
        switch page {
        case .overview:
            EmptyView()
        case .identities:
            Text("Each identity keeps its own preview profile.").foregroundStyle(.secondary)
            VStack(spacing: 0) {
                ForEach(model.preferences.identities) { identity in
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
                    if identity.id != model.preferences.identities.last?.id { Divider().padding(.leading, 50) }
                }
            }
            .hidePanel()
            Button("New identity") { model.sheet = .identity }.buttonStyle(.borderedProminent)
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
            SubscriptionSettings(identity: model.identity).id(model.identity.id)
            ImportedServers(identity: model.identity).padding(18).hidePanel()
            Text("Sample locations for the globe preview.").foregroundStyle(.secondary)
            VStack(spacing: 0) {
                ForEach(Server.allCases, id: \.self) { server in
                    HStack {
                        Label(server.rawValue, systemImage: "server.rack")
                        Spacer()
                        Button(model.identity.profile.server == server ? "Selected" : "Select") {
                            var profile = model.identity.profile
                            profile.server = server
                            model.apply(profile)
                        }
                        .disabled(model.identity.profile.server == server)
                    }
                    .padding(16)
                    if server != Server.allCases.last { Divider().padding(.leading, 16) }
                }
            }
            .hidePanel()
        case .routing:
            Text("Connection policy").font(.headline)
            HStack(spacing: 12) {
                routeSummary("TCP", model.identity.profile.policy.tcp.rawValue, "arrow.right")
                routeSummary("UDP", model.identity.profile.policy.udp ? "VPN or blocked" : "Blocked", "arrow.up.arrow.down")
            }
            PolicyRows(policy: model.identity.profile.policy).padding(18).hidePanel()
            Button("Edit routes…") { model.sheet = .profile }
        case .bridges:
            Label("Bridge discovery is inactive in the preview", systemImage: "network.slash")
                .font(.callout).foregroundStyle(.secondary)
            TorBridgeSettings(model: model).id(model.identity.id).padding(18).hidePanel()
        case .inspector:
            #if HIDE_PACKET_LAB
            PacketLabView()
            Divider()
            #endif
            Label("Protection unverified", systemImage: "shield.slash")
                .font(.title3.bold())
            Text("Tunnel inactive. Live checks require an active system tunnel.").foregroundStyle(.secondary)
            Text("Configured policy").font(.headline)
            PolicyRows(policy: model.identity.profile.policy).padding(18).hidePanel()
            Text("System observations").font(.headline)
            VStack(spacing: 0) {
                ForEach(["IPv4 and IPv6 egress", "DNS resolution", "UDP reachability", "Kill switch on tunnel loss", "Identity transitions"], id: \.self) { check in
                    LabeledContent(check, value: "Not tested")
                        .padding(14)
                    if check != "Identity transitions" { Divider().padding(.leading, 14) }
                }
            }
            .hidePanel()
        case .settings:
            Text("Appearance").font(.headline)
            VStack(alignment: .leading, spacing: 12) {
                Label("App theme", systemImage: "circle.lefthalf.filled").font(.headline)
                Picker("Appearance", selection: $model.preferences.appearance) {
                    ForEach(Appearance.allCases, id: \.self) { choice in
                        Text(choice.rawValue).tag(choice)
                    }
                }
                .pickerStyle(.segmented)
            }
            .padding(18)
            .hidePanel()
            Text("Connection").font(.headline)
            VStack(spacing: 0) {
                settingsLink("Profiles", "Configure TCP, UDP and bridge policy", "square.3.layers.3d", .profiles)
                Divider().padding(.leading, 50)
                settingsLink("VPN subscriptions", "Manage the current identity’s subscription", "server.rack", .servers)
                Divider().padding(.leading, 50)
                settingsLink("Tor bridges", "Choose a bridge policy and manage saved bridges", "network", .bridges)
            }.hidePanel()
        }
    }

    private func routeSummary(_ title: String, _ value: String, _ icon: String) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(title, systemImage: icon).font(.callout).foregroundStyle(.secondary)
            Text(value).font(.headline)
        }
        .padding(16).hidePanel()
    }

    private func settingsLink(_ title: String, _ subtitle: String, _ icon: String, _ destination: Destination) -> some View {
        Button { model.destination = destination } label: {
            HStack(spacing: 14) {
                Image(systemName: icon).frame(width: 24).foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 3) {
                    Text(title).font(.headline)
                    Text(subtitle).font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(.secondary)
            }.padding(16).contentShape(Rectangle())
        }.buttonStyle(.plain)
    }
}

private extension View {
    func hidePanel() -> some View {
        self
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12))
            .overlay {
                RoundedRectangle(cornerRadius: 12)
                    .strokeBorder(.primary.opacity(0.08), lineWidth: 1)
            }
    }
}

private struct Overview: View {
    @Bindable var model: Workspace
    @Environment(\.colorScheme) private var colorScheme
    @State private var compactRoute = false
    private var profile: ConnectionProfile { model.identity.profile }
    private var cities: [String] { profile.policy.cities(forUDP: model.forUDP, server: profile.server) }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 7) {
                Label("Tunnel inactive", systemImage: "circle.dotted")
                    .font(.title.bold())
                    .accessibilityAddTraits(.isHeader)
                Picker("Active identity", selection: model.identityBinding) {
                    ForEach(model.preferences.identities) { identity in
                        Text(identity.name).tag(identity.id)
                    }
                }
                .labelsHidden()
                .fixedSize()
            }
            Spacer()
            Button("New identity") { model.sheet = .identity }
                .buttonStyle(.borderedProminent)
                .tint(colorScheme == .dark ? .mint : .teal)
        }
        Group {
            if compactRoute {
                compactRouteView
            } else {
                Globe(cities: cities)
                    .frame(height: 300)
            }
        }
            .overlay(alignment: .topLeading) {
                Picker("Transport", selection: $model.forUDP) {
                    Text("TCP").tag(false)
                    Text("UDP").tag(true)
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .fixedSize()
                .padding(14)
            }
            .overlay(alignment: .bottomTrailing) {
                Text("Illustrative route")
                    .font(.callout)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(.regularMaterial, in: Capsule())
                    .padding(12)
            }
        Button(compactRoute ? "Show globe" : "Show compact route") {
            compactRoute.toggle()
        }
        .buttonStyle(.link)
        VStack(spacing: 0) {
            detail("Profile", profile.policy.title) { model.sheet = .profile }
            Divider()
            if profile.policy.tcp.usesTor {
                detail("Tor bridges", profile.bridges.rawValue) { model.destination = .bridges }
                Divider()
            }
            detail("Kill switch", "Not tested") { model.destination = .inspector }
        }
        Button("View checks") { model.destination = .inspector }
            .buttonStyle(.link)
            .tint(colorScheme == .dark ? .mint : .teal)
    }

    private var compactRouteView: some View {
        VStack(spacing: 16) {
            Image(systemName: cities.isEmpty ? "hand.raised" : "point.3.connected.trianglepath.dotted")
                .font(.largeTitle)
                .foregroundStyle(colorScheme == .dark ? Color.mint : Color.teal)
            Text(cities.isEmpty ? "Blocked by profile" : cities.joined(separator: "  →  "))
                .font(.headline)
                .multilineTextAlignment(.center)
                .textSelection(.enabled)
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
