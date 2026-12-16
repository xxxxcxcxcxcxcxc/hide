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
        Text("Design preview · Tunnel inactive")
        Picker("Identity", selection: model.identityBinding) {
            ForEach(model.preferences.identities) { identity in
                Text(identity.name).tag(identity.id)
            }
        }
        Button("New Identity…") {
            model.sheet = .identity
            openMainWindow()
        }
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
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }
}
