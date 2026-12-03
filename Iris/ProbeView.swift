// Iris — an iOS port of Visor (github.com/macedonga/visor) by macedonga. AGPL-3.0.
import SwiftUI

struct ProbeView: View {
    @EnvironmentObject var probe: GlassesProbe
    @EnvironmentObject var login: MetaLogin
    @State private var showingLogin = false

    var body: some View {
        NavigationStack {
            List {
                Section("Meta account") {
                    metaAccountRow
                }
                Section("Ownership") {
                    ownershipRows
                }
                if probe.ready {
                    Section("Device") {
                        if let battery = probe.batteryPercent {
                            LabeledContent("Battery") { Text("\(battery)%\(probe.batteryCharging ? " ⚡️" : "")") }
                        } else {
                            Text("Waiting for status…").font(.caption).foregroundStyle(.secondary)
                        }
                        if let worn = probe.worn { LabeledContent("Worn", value: worn ? "Yes" : "No") }
                        if let caseBattery = probe.caseBatteryPercent { LabeledContent("Case battery", value: "\(caseBattery)%") }
                    }
                }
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
            .sheet(isPresented: $showingLogin) {
                MetaLoginView().environmentObject(login)
            }
            .onAppear { probe.loginSource = login.source }
        }
    }

    @ViewBuilder private var ownershipRows: some View {
        if OwnerStore.isOwner {
            Label(probe.ready ? "Connected as owner ✅" : "Iris owns these glasses",
                  systemImage: probe.ready ? "bolt.horizontal.circle.fill" : "checkmark.seal.fill")
                .foregroundStyle(.green)
            if !probe.sessionState.isEmpty && !probe.ready {
                Text(probe.sessionState).font(.caption).foregroundStyle(.secondary)
            }
            ForEach(probe.found) { glasses in
                Button("Connect as owner · \(glasses.name)") { probe.connectAsOwner(glasses) }
                    .disabled(probe.ready)
            }
            if let model = probe.glassesModel {
                LabeledContent("Model", value: model)
                if let serial = probe.glassesSerial, !serial.isEmpty { LabeledContent("Serial", value: serial) }
                if let firmware = probe.glassesFirmware, !firmware.isEmpty { LabeledContent("Firmware", value: firmware) }
            }
        }
        if let step = probe.ownerStep {
            HStack { ProgressView(); Text(step).foregroundStyle(.secondary) }
        }
        if let result = probe.ownerResult {
            Text(result).textSelection(.enabled)
        }
        if login.status == .loggedIn {
            if probe.found.isEmpty {
                Text("Scan for your glasses first.").font(.caption).foregroundStyle(.secondary)
            }
            ForEach(probe.found) { glasses in
                Button("Make Iris the owner of \(glasses.name)") { probe.makeOwner(glasses) }
                    .disabled(probe.ownerStep != nil)
            }
        } else {
            Text("Sign in to Meta above to transfer ownership.").font(.caption).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder private var metaAccountRow: some View {
        switch login.status {
        case .loggedIn:
            check("Signed in to Meta", true)
            Button("Sign out", role: .destructive) { login.logOut() }
        case .working:
            HStack { ProgressView(); Text("Signing in…").foregroundStyle(.secondary) }
        default:
            if !login.tokenConfigured {
                Label("No Meta token in this build", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
                Text("This build was made without the AR| client token, so Meta sign-in is disabled.")
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                Button("Sign in to Meta") { showingLogin = true }
                if case .failed(let why) = login.status {
                    Text(why).font(.caption).foregroundStyle(.red).textSelection(.enabled)
                }
            }
        }
    }

    private func check(_ label: String, _ ok: Bool) -> some View {
        Label(label, systemImage: ok ? "checkmark.circle.fill" : "circle")
            .foregroundStyle(ok ? .green : .secondary)
    }
}
