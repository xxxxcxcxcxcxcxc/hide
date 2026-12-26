import SwiftUI

@main
struct HideApp: App {
    @State private var model = Workspace()

    var body: some Scene {
        WindowGroup("Hide!", id: "main") {
            WorkspaceView(model: model)
                .preferredColorScheme(model.preferences.appearance.scheme)
        }
        .defaultSize(width: 1050, height: 690)
        .commands {
            CommandGroup(after: .newItem) {
                Button("New Identity") { model.sheet = .identity }
                    .disabled(model.keychainAccess != .ready || model.connection.busy || model.removingIdentity)
                    .keyboardShortcut("i", modifiers: [.command, .shift])
            }
        }

        MenuBarExtra("Hide!", systemImage: "point.3.connected.trianglepath.dotted") {
            MenuControls(model: model)
        }
    }
}

private struct MenuControls: View {
    @Bindable var model: Workspace
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text(model.connection.title)
        if model.connection.busy {
            Button("Disconnect") { model.connection.disconnect() }
                .disabled(model.connection.phase == .stopping)
        }
        if model.connection.phase == .blocked || model.connection.phase == .failed {
            Button("Unlock Internet") { model.connection.unlock() }
        }
        Picker("Identity", selection: model.identityBinding) {
            ForEach(model.preferences.identities) { identity in
                Text(identity.name).tag(identity.id)
            }
        }
        .disabled(model.keychainAccess != .ready || model.removingIdentity || (model.connection.busy && !model.connection.active) || model.connection.switchingIdentity)
        Button("New Identity…") {
            model.sheet = .identity
            openMainWindow()
        }
        .disabled(model.keychainAccess != .ready || model.connection.busy || model.removingIdentity)
        Divider()
        Button("Open Hide!") { openMainWindow() }
    }

    private func openMainWindow() {
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
    }
}

extension Appearance {
    var scheme: ColorScheme? {
        switch self {
        case .system: .dark
        case .light: .light
        case .dark: .dark
        }
    }

    var accent: Color {
        switch self {
        case .system: Color(white: 0.83)
        case .light: Color(red: 0.04, green: 0.39, blue: 0.27)
        case .dark: Color(red: 0.57, green: 0.94, blue: 0.71)
        }
    }

    var accentInk: Color { self == .light ? .white : Color(white: 0.08) }

    var sidebarSurface: Color {
        switch self {
        case .system: Color(white: 0.20)
        case .light: Color(white: 0.94)
        case .dark: Color(white: 0.105)
        }
    }

    var sidebarSelection: Color {
        self == .system ? Color.white.opacity(0.13) : accent.opacity(self == .light ? 0.12 : 0.16)
    }

    var surface: Color {
        switch self {
        case .system: Color(white: 0.16)
        case .light: Color(white: 0.98)
        case .dark: Color(white: 0.045)
        }
    }
}
