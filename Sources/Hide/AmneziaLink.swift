import Foundation
import zlib

/// Only client-side, single-peer AWG containers. Never import management
/// credentials, remote commands, DNS settings or other server metadata.
enum AmneziaLink {
    static func decode(_ source: Data) throws -> MihomoImport {
        guard source.count <= MihomoImport.smallPayloadBytes else { throw MihomoImportError.smallPayloadTooLarge }
        do {
            let uri = String(decoding: source, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            guard uri.hasPrefix("vpn://") else { throw WireGuardImportError.invalid }
            var encoded = uri.dropFirst(6).replacingOccurrences(of: "-", with: "+")
                .replacingOccurrences(of: "_", with: "/")
            encoded += String(repeating: "=", count: (4 - encoded.utf8.count % 4) % 4)
            guard let bytes = Data(base64Encoded: encoded) else { throw WireGuardImportError.invalid }
            let payload = try bytes.first == 123 ? bytes : decompress(bytes)
            guard let root = try JSONSerialization.jsonObject(with: payload) as? [String: Any],
                  let containers = root["containers"] as? [[String: Any]], (1...32).contains(containers.count)
            else { throw WireGuardImportError.invalid }
            let matches = containers.compactMap { $0["awg"] as? [String: Any] }
            guard matches.count == 1, let json = matches.first?["last_config"] as? String,
                  let fields = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any],
                  let config = fields["config"] as? String else { throw WireGuardImportError.invalid }
            var extra: [String: String] = [:]
            for (name, value) in fields {
                let key = name.lowercased()
                guard AWGFields.aliases[key] != nil else { continue }
                guard let text = value as? String ?? (value as? NSNumber)?.stringValue,
                      extra[key] == nil, !text.isEmpty else { throw WireGuardImportError.invalid }
                extra[key] = text
            }
            let result = try WireGuardImport.decode(Data(config.utf8), extra: extra)
            guard result.nodes.first?.options["amnezia-wg-option"] != nil else {
                throw WireGuardImportError.invalid
            }
            return MihomoImport(nodes: result.nodes, rejected: containers.count - 1,
                                omittedSections: result.omittedSections + root.keys.count - 1)
        } catch {
            // Never surface JSON fragments or a private link in an error.
            throw WireGuardImportError.invalid
        }
    }

    private static func decompress(_ bytes: Data) throws -> Data {
        guard bytes.count > 4 else { throw WireGuardImportError.invalid }
        let expected = bytes.prefix(4).reduce(0) { $0 * 256 + Int($1) }
        guard (1...MihomoImport.smallPayloadBytes).contains(expected) else { throw WireGuardImportError.invalid }
        var output = Data(count: expected)
        var written = UInt(expected)
        var consumed = UInt(bytes.count - 4)
        let status = output.withUnsafeMutableBytes { dst in
            bytes.withUnsafeBytes { src in
                uncompress2(dst.bindMemory(to: UInt8.self).baseAddress, &written,
                            src.bindMemory(to: UInt8.self).baseAddress?.advanced(by: 4), &consumed)
            }
        }
        guard status == Z_OK, written == expected, consumed == bytes.count - 4 else {
            throw WireGuardImportError.invalid
        }
        return output
    }
}
