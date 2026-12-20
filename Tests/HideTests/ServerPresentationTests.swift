import Foundation
import Testing
@testable import Hide

@Test func serverLabelsUseProviderCountryAndOfflineEndpointEvidence() {
    let node = ImportedNode(name: "🇫🇮 Финляндия · Helsinki", kind: .vless, server: "relay.example", port: 443,
                            options: ["network": .text("xhttp")])
    let endpoint = GeoPlace(city: "Frankfurt", country: "Germany", latitude: 50.11, longitude: 8.68, countryCode: "DE")
    let provider = ServerPresentation(node, place: endpoint)
    #expect(provider.title == node.name)
    #expect(provider.country == "Finland")
    #expect(!provider.endpointEstimate)
    var generic = node
    generic.name = "unlim-x-2"
    let estimated = ServerPresentation(generic, place: endpoint)
    #expect(estimated.title == "🇩🇪 unlim-x-2")
    #expect(estimated.countryLabel == "Germany (endpoint)")
    #expect(estimated.summary == "🇩🇪 unlim-x-2 · Germany (endpoint)")
    generic.name = "Netherlands · Amsterdam"
    #expect(ServerPresentation(generic, place: nil).country == "Netherlands")
    generic.name = "SE-01"
    #expect(ServerPresentation(generic, place: nil).country == "Sweden")
    generic.name = "Unknown relay"
    #expect(ServerPresentation(generic, place: nil).country == nil)
}

@Test func subscriptionTitlesKeepUnicodeAndIgnoreHappFragmentMetadata() throws {
    let title = "🇳🇱 Нидерланды · Amsterdam"
    let encoded = try #require(title.addingPercentEncoding(withAllowedCharacters: .urlFragmentAllowed))
    let source = "vless://8fa00acf-56a2-42d2-8e90-27720be0f052@192.0.2.14:443?security=tls#\(encoded)?serverDescription=VGVzdA=="
    for input in [Data(source.utf8), Data(source.utf8).base64EncodedData()] {
        let result = try ProxyLinkSubscription.decode(input)
        #expect(result.nodes.first?.name == title)
    }
    let long = title + " " + String(repeating: "д", count: 100)
    let normalized = try #require(ImportedNode.normalizedName(long))
    #expect(normalized.hasPrefix(title))
    #expect(normalized.utf8.count <= 160)
    #expect(ImportedNode.normalizedName("Bad\nname") == nil)
    #expect(ImportedNode.normalizedName("👨‍💻 Amsterdam") == "👨‍💻 Amsterdam")
}

#if os(macOS)
import AppKit
import SwiftUI

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_SERVER_SCREENSHOT"] != nil))
@MainActor func renderServerLabels() throws {
    let directory = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_SERVER_SCREENSHOT"]))
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let nodes = [
        ImportedNode(name: "🇩🇪 Germany · Frankfurt Premium", kind: .vless, server: "192.0.2.14", port: 443,
                     options: ["network": .text("xhttp")]),
        ImportedNode(name: "🇫🇮 Финляндия · Helsinki", kind: .vless, server: "192.0.2.15", port: 443,
                     options: ["network": .text("ws")]),
        ImportedNode(name: "Relay 03", kind: .hysteria2, server: "192.0.2.16", port: 443, options: [:]),
        ImportedNode(name: "Custom server", kind: .vless, server: "relay.example", port: 443, options: [:])
    ]
    let locations = ["192.0.2.16": GeoPlace(city: "Amsterdam", country: "Netherlands", latitude: 52.37,
                                           longitude: 4.89, countryCode: "NL")]
    for (scheme, name, accent) in [(ColorScheme.dark, "dark", Appearance.dark.accent),
                                    (.light, "light", Appearance.light.accent),
                                    (.dark, "monochrome", Appearance.system.accent)] {
        let view = VStack(alignment: .leading, spacing: 14) {
            Text("Imported servers").font(.title3.bold())
            Text("Synthetic examples").font(.caption).foregroundStyle(.secondary)
            ForEach(nodes) { node in
                HStack {
                    ImportedServerLabel(presentation: node.presentation(in: locations))
                    Spacer(minLength: 10)
                    Image(systemName: "chevron.up")
                    Image(systemName: "chevron.down")
                    Image(systemName: "trash")
                }
                Divider()
            }
        }
        .padding(22).frame(width: 510, alignment: .leading)
        .background(scheme == .dark ? Color(white: 0.13) : .white)
        .environment(\.colorScheme, scheme).tint(accent)
        let renderer = ImageRenderer(content: view)
        renderer.scale = 2
        let image = try #require(renderer.nsImage)
        let tiff = try #require(image.tiffRepresentation)
        let bitmap = try #require(NSBitmapImageRep(data: tiff))
        let png = try #require(bitmap.representation(using: .png, properties: [:]))
        try png.write(to: directory.appendingPathComponent("122-server-labels-\(name).png"))
    }
}
#endif
