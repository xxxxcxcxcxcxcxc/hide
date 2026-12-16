import Foundation
import Security

struct NodeVault {
    static func load(identity: UUID) throws -> [ImportedNode] {
        var query = key(for: identity)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess else { throw VaultError.unavailable }
        guard let data = item as? Data else { throw VaultError.unavailable }
        return try JSONDecoder().decode([ImportedNode].self, from: data)
    }

    static func save(_ nodes: [ImportedNode], identity: UUID) throws {
        let data = try JSONEncoder().encode(nodes)
        let query = key(for: identity)
        let attributes: [String: Any] = [kSecValueData as String: data]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            let item = query.merging(attributes) { _, value in value }
            guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw VaultError.unavailable }
        } else if status != errSecSuccess {
            throw VaultError.unavailable
        }
    }

    private static func key(for identity: UUID) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword as String,
            kSecAttrService as String: "org.hideclient.preview.imported-nodes",
            kSecAttrAccount as String: identity.uuidString
        ]
    }
}

enum VaultError: LocalizedError {
    case unavailable

    var errorDescription: String? { "Unable to access the Keychain for this identity." }
}
