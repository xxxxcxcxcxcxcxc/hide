import Darwin
import Foundation

/// Only numeric carrier addresses, the uplink and the MTU cross the guard
/// boundary. The issuing user is determined by the helper, never this message.
package struct TunnelRequest {
    package let uplink: String
    package let mtu: Int
    package let endpoints: Set<PacketFilterPolicy.Endpoint>
    package let staged: Bool

    package init(uplink: String, mtu: Int, endpoints: Set<PacketFilterPolicy.Endpoint>, staged: Bool = false) throws {
        guard PacketFilterPolicy.supportsUplink(uplink), [1280, 1380, 1400, 1500].contains(mtu),
              (1...2).contains(endpoints.count) else { throw EngineLease.Failure.invalidRequest }
        self.uplink = uplink
        self.mtu = mtu
        self.endpoints = endpoints
        self.staged = staged
    }

    func send(to fd: Int32) throws {
        let entries = endpoints.map { "\($0.carrier.rawValue) \($0.address) \($0.port)" }.sorted()
        let data = Data((["\(staged ? "v2" : "v1") \(uplink) \(mtu)"] + entries).joined(separator: "\n").utf8)
        guard data.count <= 255 else { throw EngineLease.Failure.invalidRequest }
        let frame = Data([UInt8(data.count)]) + data
        guard frame.withUnsafeBytes({ Darwin.send(fd, $0.baseAddress, $0.count, MSG_DONTWAIT) }) == frame.count
        else { throw EngineLease.Failure.lostClient }
    }

    package static func receive(from fd: Int32) throws -> Self {
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        func readByte() throws -> UInt8 {
            var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            var byte: UInt8 = 0
            guard ContinuousClock.now < deadline, poll(&event, 1, 1000) == 1,
                  recv(fd, &byte, 1, MSG_DONTWAIT) == 1 else { throw EngineLease.Failure.lostClient }
            return byte
        }
        let size = try readByte()
        let bytes = try (0..<Int(size)).map { _ in try readByte() }
        let lines = String(decoding: bytes, as: UTF8.self).split(separator: "\n", omittingEmptySubsequences: false)
        guard (2...3).contains(lines.count) else { throw EngineLease.Failure.invalidRequest }
        let header = lines[0].split(separator: " ")
        guard header.count == 3, ["v1", "v2"].contains(header[0]), let mtu = Int(header[2]) else {
            throw EngineLease.Failure.invalidRequest
        }
        var endpoints = Set<PacketFilterPolicy.Endpoint>()
        for line in lines.dropFirst() {
            let fields = line.split(separator: " ")
            guard fields.count == 3, let carrier = PacketFilterPolicy.Carrier(rawValue: String(fields[0])),
                  let port = Int(fields[2]),
                  try endpoints.insert(.init(address: String(fields[1]), port: port, carrier: carrier)).inserted
            else { throw EngineLease.Failure.invalidRequest }
        }
        return try Self(uplink: String(header[1]), mtu: mtu, endpoints: endpoints, staged: header[0] == "v2")
    }
}
