// Iris — an iOS port of Visor (github.com/macedonga/visor) by macedonga. AGPL-3.0.
import SwiftUI

struct ProbeView: View {
    @EnvironmentObject var probe: GlassesProbe

    var body: some View {
        NavigationStack {
            List {
                Section("Status") {
                    Text(probe.state).font(.headline)
                    check("Bluetooth channel", probe.channelOpen)
                    check("Encrypted handshake", probe.handshakeOk)
                    check("Decrypted a reply", probe.decryptedOk)
                    if probe.channelOpen {
                        Text("Bytes received: \(probe.bytesIn)")
                        Button("Disconnect", role: .destructive) { probe.disconnect() }
                    }
                }
                Section("Glasses") {
                    if probe.found.isEmpty {
                        Text("None yet. Open the case or put the glasses on, then tap Scan.")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(probe.found) { g in
                        Button {
                            probe.connect(g)
                        } label: {
                            VStack(alignment: .leading) {
                                Text(g.name)
                                Text(g.alreadyConnected ? "Linked to iOS" : "Advertising")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                Section("Log") {
                    ForEach(Array(probe.log.enumerated()), id: \.offset) { _, line in
                        Text(line).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    }
                }
            }
            .navigationTitle("Iris · Link test")
            .toolbar {
                Button("Scan") { probe.refresh() }
                ShareLink(item: probe.logText) { Image(systemName: "square.and.arrow.up") }
            }
        }
    }

    private func check(_ label: String, _ ok: Bool) -> some View {
        Label(label, systemImage: ok ? "checkmark.circle.fill" : "circle")
            .foregroundStyle(ok ? .green : .secondary)
    }
}
