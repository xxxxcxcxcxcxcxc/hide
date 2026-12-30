import Foundation
import SwiftUI

struct ServerPresentation {
    let title: String
    let country: String?
    let regionCode: String?
    let endpointEstimate: Bool
    let protocolName: String

    var countryLabel: String {
        guard let country else { return "Country unknown" }
        return endpointEstimate ? country + " (endpoint)" : country
    }

    var summary: String {
        guard let country, !title.localizedCaseInsensitiveContains(country) || endpointEstimate else { return title }
        return title + " · " + countryLabel
    }

    var subtitle: String { countryLabel + " · " + protocolName }

    @MainActor var localizedCountry: String {
        guard let name = regionCode.flatMap({ InterfaceLanguage.shared.locale.localizedString(forRegionCode: $0) }) ?? country
        else { return tr("Country unknown") }
        return endpointEstimate ? tr("%@ (endpoint)", name) : name
    }

    @MainActor var localizedSummary: String {
        let name = localizedCountry
        return country == nil || title.localizedCaseInsensitiveContains(name) ? title : title + " · " + name
    }

    var help: String {
        let origin = endpointEstimate ? "Country estimated from the server endpoint using the local IP database."
            : country == nil ? "No country label or local endpoint location is available." : "Country advertised in the provider’s server label."
        return title + "\n" + origin
    }

    init(_ node: ImportedNode, place: GeoPlace?) {
        let providerCode = Self.providerCountry(in: node.name)
        let code = providerCode ?? place?.countryCode
        regionCode = code
        let flag = code.flatMap(Self.flag)
        title = flag.map { node.name.contains($0) ? node.name : $0 + " " + node.name } ?? node.name
        country = providerCode.flatMap(Self.english.localizedString(forRegionCode:))
            ?? place.flatMap { $0.country.isEmpty ? nil : $0.country }
        endpointEstimate = providerCode == nil && country != nil
        protocolName = node.protocolName
    }

    private static let english = Locale(identifier: "en")
    private static let regions = Set(Locale.Region.isoRegions.map(\.identifier))
    private static let countryNames: [(name: String, code: String)] = {
        let locales = [english, Locale(identifier: "ru")]
        return regions.flatMap { code in
            locales.compactMap { locale in locale.localizedString(forRegionCode: code).map { (name: $0, code: code) } }
        }.sorted { $0.name.count > $1.name.count }
    }()

    private static func providerCountry(in name: String) -> String? {
        let flags = Set(name.compactMap { character -> String? in
            let scalars = character.unicodeScalars
            guard scalars.count == 2, scalars.allSatisfy({ (127462...127487).contains($0.value) }) else { return nil }
            let code = String(String.UnicodeScalarView(scalars.compactMap { UnicodeScalar($0.value - 127397) }))
            return regions.contains(code) ? code : nil
        })
        if !flags.isEmpty { return flags.count == 1 ? flags.first : nil }
        let prefix = String(name.prefix(2))
        if regions.contains(prefix), let separator = name.dropFirst(2).first,
           "-_|:".contains(separator) { return prefix }
        // A country at the start of a provider title is an advertised region.
        return countryNames.first { entry in
            guard let match = name.range(of: entry.name, options: [.anchored, .caseInsensitive, .diacriticInsensitive]) else { return false }
            return match.upperBound == name.endIndex || !name[match.upperBound].isLetter
        }?.code
    }

    private static func flag(_ code: String) -> String? {
        guard code.utf8.count == 2, regions.contains(code) else { return nil }
        return String(String.UnicodeScalarView(code.unicodeScalars.compactMap { UnicodeScalar($0.value + 127397) }))
    }
}

extension ImportedNode {
    func presentation(in locations: [String: GeoPlace]) -> ServerPresentation {
        ServerPresentation(self, place: locations[server])
    }

    var displayName: String { presentation(in: GeoLocation.lookup([server])).summary }
}

struct ImportedServerLabel: View {
    let presentation: ServerPresentation

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(presentation.title).font(.body.weight(.medium)).lineLimit(1).truncationMode(.tail)
            Text(presentation.localizedCountry + " · " + presentation.protocolName).font(.caption).foregroundStyle(.secondary).lineLimit(1)
        }
        .accessibilityElement(children: .combine)
        .help(presentation.help)
    }
}

struct ImportedServerPreview: View {
    let nodes: [ImportedNode]

    var body: some View {
        let locations = GeoLocation.lookup(nodes.map(\.server))
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                ForEach(nodes) { node in
                    ImportedServerLabel(presentation: node.presentation(in: locations))
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }.padding(10)
        }
        .frame(height: min(160, CGFloat(nodes.count) * 40 + 16))
        .background(.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
    }
}
