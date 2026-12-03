// Iris — an iOS port of Visor (github.com/macedonga/visor) by macedonga. AGPL-3.0.
import SwiftUI

struct ProbeView: View {
    @EnvironmentObject var probe: GlassesProbe

    var body: some View {
        NavigationStack {
            List {
                Section("Status") {
                    Text(probe.state).font(.headline)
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
                ShareLink(item: probe.log.reversed().joined(separator: "\n")) { Image(systemName: "square.and.arrow.up") }
            }
        }
    }
}
