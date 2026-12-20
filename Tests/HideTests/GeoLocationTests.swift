import Foundation
import Testing
@testable import Hide

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_GEO_DB"] != nil))
func localCityDatabaseMapsNumericIPv4AndIPv6() throws {
    let url = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_GEO_DB"]))
    let addresses = ["8.8.8.8", "2001:4860:4860::8888", "invalid.example"]
    let places = GeoLocation.lookup(addresses, database: url)
    #expect(places["invalid.example"] == nil)
    for address in addresses.prefix(2) {
        let place = try #require(places[address])
        #expect(!place.title.isEmpty)
        #expect(place.countryCode.count == 2)
        #expect((-90...90).contains(place.latitude))
        #expect((-180...180).contains(place.longitude))
    }
}

@Test func torMapUsesOnlySuccessfulStreams() {
    #expect(TorControl.activeCircuitIDs([
        "1 SUCCEEDED 4 example.test:443",
        "2 SENTCONNECT 7 example.test:443",
        "3 SUCCEEDED 0 example.test:443",
        "4 SUCCEEDED 4 example.test:443"
    ]) == ["4"])
}

#if os(macOS)
import AppKit
import SwiftUI

@Test(.enabled(if: ProcessInfo.processInfo.environment["HIDE_TEST_GEO_SCREENSHOT"] != nil))
@MainActor func renderSyntheticObservedGlobe() throws {
    let directory = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["HIDE_TEST_GEO_SCREENSHOT"]))
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let route = ObservedRoute(title: "Synthetic route · design preview", places: [
        .init(city: "London", country: "United Kingdom", latitude: 51.5, longitude: -0.12),
        .init(city: "Frankfurt", country: "Germany", latitude: 50.11, longitude: 8.68),
        .init(city: "Stockholm", country: "Sweden", latitude: 59.33, longitude: 18.07)
    ])
    for (scheme, name, accent) in [(ColorScheme.dark, "dark", Appearance.dark.accent),
                                    (.light, "light", Appearance.light.accent),
                                    (.dark, "monochrome", Appearance.system.accent)] {
        let view = ObservedGlobe(routes: [route], accent: accent)
            .frame(width: 650).padding(18)
            .background(scheme == .dark ? Color(white: 0.09) : .white)
            .environment(\.colorScheme, scheme)
        let renderer = ImageRenderer(content: view)
        renderer.scale = 2
        let image = try #require(renderer.nsImage)
        let tiff = try #require(image.tiffRepresentation)
        let bitmap = try #require(NSBitmapImageRep(data: tiff))
        let png = try #require(bitmap.representation(using: .png, properties: [:]))
        try png.write(to: directory.appendingPathComponent("97-observed-map-\(name).png"))
    }
}
#endif
