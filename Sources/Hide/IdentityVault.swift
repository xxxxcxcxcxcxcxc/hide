import Foundation
import Security

enum IdentitySecret: String, CaseIterable {
    case serverLibrary = "server-library"
    case geoRoutes = "geo-routing-list"
    case vpnPreferences = "vpn-server-preferences"
    case nodes = "imported-nodes"
    case bridges = "tor-bridges"
    case subscription = "subscription-url"
    case subscriptionDeviceBinding = "subscription-device-binding"
    case dns = "dns-resolver"

    var label: String {
        switch self {
        case .serverLibrary: "Hide! — VPN subscriptions and servers"
        case .nodes: "Hide! — Saved VPN servers"
        case .subscription: "Hide! — Subscription link"
        case .subscriptionDeviceBinding: "Hide! — Subscription device preference"
        case .vpnPreferences: "Hide! — Selected VPN routes"
        case .bridges: "Hide! — Tor bridges"
        case .dns: "Hide! — DNS settings"
        case .geoRoutes: "Hide! — Geographic routing rules"
        }
    }
}

struct IdentityVault {
    static func load<Value: Decodable>(_ type: Value.Type, secret: IdentitySecret, identity: UUID) throws -> Value? {
        var query = key(for: identity, secret: secret)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else { throw VaultError.unavailable }
        return try JSONDecoder().decode(Value.self, from: data)
    }

    static func save<Value: Encodable>(_ value: Value, secret: IdentitySecret, identity: UUID) throws {
        let data = try JSONEncoder().encode(value)
        let query = key(for: identity, secret: secret)
        let attributes: [String: Any] = [kSecValueData as String: data,
                                        kSecAttrLabel as String: secret.label,
                                        kSecAttrComment as String: "Private network settings for a Hide! identity."]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            let item = query.merging(attributes) { _, value in value }
            guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw VaultError.unavailable }
        } else if status != errSecSuccess {
            throw VaultError.unavailable
        }
    }

    static func remove(_ secret: IdentitySecret, identity: UUID) throws {
        let status = SecItemDelete(key(for: identity, secret: secret) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw VaultError.unavailable }
    }

    private static func key(for identity: UUID, secret: IdentitySecret) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword as String,
            kSecAttrService as String: "org.hideclient.preview." + secret.rawValue,
            kSecAttrAccount as String: identity.uuidString
        ]
    }
}

enum VaultError: LocalizedError {
    case unavailable

    var errorDescription: String? { "Unable to access the Keychain for this identity." }
}
