import SwiftUI

/// Display only. The connection planner still requires fresh, verified routes.
struct ServerLatency: Equatable {
    enum Sample: Equatable {
        case measured(Int), timeout, unavailable

        init(_ milliseconds: Int?, timedOut: Bool) {
            if let milliseconds { self = .measured(milliseconds) }
            else { self = timedOut ? .timeout : .unavailable }
        }

        var milliseconds: Int? {
            if case let .measured(ms) = self { return ms }
            return nil
        }
    }

    var tcp: Sample?
    var udp: Sample?

    mutating func record(_ check: VPNServerHealth.Check) {
        if check.request.tcp { tcp = Sample(check.tcp?.milliseconds, timedOut: check.timedOut) }
        if check.request.udp { udp = Sample(check.udpMilliseconds, timedOut: check.timedOut) }
    }

    func sortValue(for scope: ServerScope) -> Int {
        switch scope {
        case .tcp: tcp?.milliseconds ?? .max
        case .udp: udp?.milliseconds ?? .max
        case .both: max(tcp?.milliseconds ?? .max, udp?.milliseconds ?? .max)
        }
    }
}

struct LatencyLabel: View {
    let latency: ServerLatency?
    let scope: ServerScope
    var checking = false

    var body: some View {
        VStack(alignment: .trailing, spacing: 3) {
            if scope != .udp { reading("TCP", latency?.tcp) }
            if scope != .tcp { reading("UDP", latency?.udp) }
        }
        .font(.caption.monospacedDigit())
        .fixedSize()
        .accessibilityElement(children: .combine)
        .help(tr("Last response through the VPN. TCP includes HTTPS setup. UDP measures a datagram round trip."))
    }

    private func reading(_ name: String, _ sample: ServerLatency.Sample?) -> some View {
        HStack(spacing: 5) {
            Text(name).foregroundStyle(.secondary)
            switch sample {
            case let .measured(ms):
                Text(tr("%@ ms", ms)).fontWeight(.semibold)
            case .timeout:
                Text(tr("Timeout")).foregroundStyle(.secondary)
            case .unavailable:
                Text(tr("No reply")).foregroundStyle(.secondary)
            case nil:
                Text(checking ? "…" : "—").foregroundStyle(.secondary)
                    .accessibilityLabel(checking ? tr("Checking…") : tr("Not checked"))
            }
        }
    }
}

struct LatencySortButton: View {
    @Binding var enabled: Bool
    let scope: ServerScope

    var body: some View {
        Button { enabled.toggle() } label: {
            Label(tr("Latency"), systemImage: enabled ? "arrow.up" : "arrow.up.arrow.down")
        }
        .fixedSize()
        .buttonStyle(.bordered)
        .tint(enabled ? Color.accentColor : nil)
        .accessibilityAddTraits(enabled ? .isSelected : [])
        .help(scope == .both ? tr("Lowest latency first, using the slower of TCP and UDP.") : tr("Lowest latency first"))
    }
}

extension Array where Element: Identifiable, Element.ID == UUID {
    func sortedByLatency(_ results: [UUID: ServerLatency], for scope: ServerScope) -> Self {
        sorted {
            (results[$0.id]?.sortValue(for: scope) ?? .max) < (results[$1.id]?.sortValue(for: scope) ?? .max)
        }
    }
}
