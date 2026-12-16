import SwiftUI

struct WorkspaceView: View {
    @Bindable var model: Workspace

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
                        Image(nsImage: image).resizable().frame(width: 26, height: 26)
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
        Text(page.rawValue).font(.largeTitle.bold())
            .accessibilityAddTraits(.isHeader)
        switch page {
        case .overview:
            EmptyView()
        case .identities:
            Text("Each identity keeps its own preview profile.").foregroundStyle(.secondary)
            ForEach(model.preferences.identities) { identity in
                Button {
                    model.selectIdentity(identity.id)
                } label: {
                    LabeledContent(identity.name, value: identity.id == model.identity.id ? "Selected" : identity.profile.policy.title)
                        .padding(.vertical, 8)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                Divider()
            }
            Button("New identity") { model.sheet = .identity }.buttonStyle(.borderedProminent)
        case .profiles:
            ForEach(Preset.allCases, id: \.self) { preset in
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(preset.rawValue).font(.headline)
                        Text(preset.summary).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Select") { model.applyPreset(preset) }
                        .accessibilityLabel("Select \(preset.rawValue)")
                }
                Divider()
            }
            HStack {
                Button("Edit current profile") { model.sheet = .profile }
                Button("Import profile…") { model.sheet = .importProfile }
            }
        case .servers:
            ImportedServers(identity: model.identity)
            Text("Sample locations for the globe preview.").foregroundStyle(.secondary)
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
                Divider()
            }
        case .routing:
            PolicyRows(policy: model.identity.profile.policy)
            Button("Edit routes…") { model.sheet = .profile }
        case .bridges:
            TorBridgeSettings(model: model).id(model.identity.id)
        case .inspector:
            #if HIDE_PACKET_LAB
            PacketLabView()
            Divider()
            #endif
            Text("Tunnel inactive. Live checks require an active system tunnel.").foregroundStyle(.secondary)
            Text("Configured policy").font(.headline)
            PolicyRows(policy: model.identity.profile.policy)
            Text("System observations").font(.headline)
            ForEach(["IPv4 and IPv6 egress", "DNS resolution", "UDP reachability", "Kill switch on tunnel loss", "Identity transitions"], id: \.self) { check in
                LabeledContent(check, value: "Not tested")
                Divider()
            }
        case .settings:
            Picker("Appearance", selection: $model.preferences.appearance) {
                ForEach(Appearance.allCases, id: \.self) { choice in
                    Text(choice.rawValue).tag(choice)
                }
            }
            .pickerStyle(.segmented)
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
