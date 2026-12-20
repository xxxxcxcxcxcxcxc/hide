import Foundation
import HideGeo

struct GeoPlace: Equatable, Hashable, Sendable {
    let city: String
    let country: String
    let latitude: Double
    let longitude: Double
    var countryCode = ""
    var title: String { city.isEmpty ? country : city }
}

enum GeoLocation {
    static let attribution = "IP Geolocation by DB-IP · December 2026"

    static var bundled: URL? {
        Bundle.main.url(forResource: "city", withExtension: "mmdb", subdirectory: "Geo")
    }

    /// The embedded DB is opened read-only, and only numeric addresses are
    /// accepted by the C reader. No lookups leave the device.
    static func lookup(_ addresses: [String], database: URL? = bundled) -> [String: GeoPlace] {
        guard !addresses.isEmpty, let database, let reader = hide_geo_open(database.path) else { return [:] }
        defer { hide_geo_close(reader) }
        var result = [String: GeoPlace]()
        for address in Set(addresses) {
            var place = HideGeoPlace()
            guard hide_geo_lookup(reader, address, &place) else { continue }
            func text<T>(_ value: inout T) -> String {
                withUnsafeBytes(of: &value) { bytes in
                    String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
                }
            }
            result[address] = GeoPlace(city: text(&place.city), country: text(&place.country),
                latitude: place.latitude, longitude: place.longitude, countryCode: text(&place.country_code))
        }
        return result
    }
}
