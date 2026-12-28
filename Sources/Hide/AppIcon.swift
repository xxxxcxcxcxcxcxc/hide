import SwiftUI

enum AppIcon: String, CaseIterable, Codable {
    case alias = "Alias", ink = "Ink", ember = "Ember", frost = "Frost", mono = "Mono"

    @MainActor private static func load(_ name: String) -> NSImage? {
        #if SWIFT_PACKAGE
        let bundle = Bundle.module
        #else
        let bundle = Bundle.main
        #endif
        guard let url = bundle.url(forResource: name, withExtension: "svg") else { return nil }
        return NSImage(contentsOf: url)
    }

    @MainActor static let lightWordmark = load("LightWordmark")
    @MainActor static let wordmark = load("Wordmark")
    @MainActor private static let artwork = Dictionary(uniqueKeysWithValues: allCases.map { ($0, load($0.rawValue)) })
        .compactMapValues { $0 }

    @MainActor var image: NSImage? { Self.artwork[self] }
}

struct AppIconPicker: View {
    @Binding var selection: AppIcon

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(tr("Dock icon")).font(.headline)
            HStack(spacing: 8) {
                ForEach(AppIcon.allCases, id: \.self) { icon in
                    if let image = icon.image {
                        let selected = selection == icon
                        Button { selection = icon } label: {
                            VStack(spacing: 2) {
                                Image(nsImage: image).resizable().frame(width: 58, height: 58)
                                Text(icon.rawValue).font(.callout.weight(selected ? .semibold : .regular))
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.top, 4).padding(.bottom, 10)
                            .background(.tint.opacity(selected ? 0.1 : 0), in: RoundedRectangle(cornerRadius: 5))
                            .overlay {
                                if selected {
                                    RoundedRectangle(cornerRadius: 5).strokeBorder(.tint, lineWidth: 2)
                                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.tint)
                                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topTrailing)
                                        .padding(6)
                                }
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(icon.rawValue)
                        .accessibilityAddTraits(selected ? .isSelected : [])
                    }
                }
            }
            Text(tr("Applies to the Dock and sidebar. Finder keeps the Alias icon."))
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}
