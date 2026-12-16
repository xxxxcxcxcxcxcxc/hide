@preconcurrency import NetworkExtension
import Foundation

/// Captures only the explicit packet lab probes. This has no production forwarding path.
final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let queue = DispatchQueue(label: "org.hideclient.packetlab.provider")
    private var generation = UUID()
    private var counts = PacketProbe.Counts()

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        guard let config = protocolConfiguration as? NETunnelProviderProtocol,
              config.providerConfiguration?["mode"] as? String == PacketProbe.providerMode,
              !config.includeAllNetworks else {
            completionHandler(CocoaError(.featureUnsupported))
            return
        }

        // Completion handlers belong to the system API and are forwarded back exactly once.
        let callback = SystemCompletion(completionHandler)
        queue.async {
            let session = UUID()
            self.generation = session
            self.counts = PacketProbe.Counts()
            self.setTunnelNetworkSettings(PacketProbe.networkSettings()) { error in
                self.queue.async {
                    guard self.generation == session else {
                        callback.call(CocoaError(.userCancelled))
                        return
                    }
                    if error == nil { self.readNext(session) }
                    callback.call(error)
                }
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.sync { generation = UUID() }
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        let response = queue.sync {
            messageData == PacketProbe.request ? try? JSONEncoder().encode(counts) : nil
        }
        completionHandler?(response)
    }

    private func readNext(_ session: UUID) {
        packetFlow.readPackets { packets, _ in
            self.queue.async {
                guard self.generation == session else { return }
                for packet in packets { self.counts.record(packet) }
                self.readNext(session)
            }
        }
    }
}

private struct SystemCompletion: @unchecked Sendable {
    let call: (Error?) -> Void
    init(_ call: @escaping (Error?) -> Void) { self.call = call }
}
