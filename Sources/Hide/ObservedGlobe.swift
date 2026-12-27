import SwiftUI

struct ObservedRoute: Equatable {
    enum Kind { case origin, carrier, circuit, exit }
    let title: String
    let places: [GeoPlace?]
    var kind: Kind = .circuit

    var summary: String {
        places.map { $0?.title ?? "Unknown" }.joined(separator: kind == .circuit ? " → " : " · ")
    }
}

/// Shared map presentation, including its truthful disconnected state.
struct ObservedGlobe: View {
    let routes: [ObservedRoute]
    let accent: Color
    var emptyMessage = "Connect to see observed locations"

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Globe(routes: routes, accent: accent, emptyMessage: emptyMessage)
            if !routes.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(Array(routes.enumerated()), id: \.offset) { _, route in
                        HStack(alignment: .firstTextBaseline, spacing: 10) {
                            Image(systemName: route.kind == .origin ? "location.fill" : route.kind == .exit ? "circle" : route.kind == .circuit ? "point.3.connected.trianglepath.dotted" : "circle.fill")
                                .font(.caption2.weight(.semibold)).foregroundStyle(accent)
                                .accessibilityHidden(true)
                            Text(route.title).font(.caption.weight(.medium)).lineLimit(1).help(route.title)
                            Spacer(minLength: 4)
                            Text(route.summary).font(.caption).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true).multilineTextAlignment(.trailing).help(route.summary)
                        }
                    }
                    GeolocationAttribution().frame(maxWidth: .infinity, alignment: .trailing)
                }
                .padding(.horizontal, 12).padding(.bottom, 10)
            }
        }
        .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12))
    }
}

struct GeolocationAttribution: View {
    @Environment(\.openURL) private var openURL

    var body: some View {
        Button {
            openURL(URL(string: "https://db-ip.com")!)
        } label: {
            Text(GeoLocation.attribution).font(.caption2).foregroundStyle(.secondary)
        }
        .buttonStyle(.plain)
        .help("Open DB-IP data attribution")
    }
}
