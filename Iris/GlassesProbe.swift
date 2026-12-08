// Iris — an iOS port of Visor (github.com/macedonga/visor) by macedonga. AGPL-3.0.
// Link test, step 2: open the LE L2CAP channel (BluetoothLeTransport.kt), run the AirShield handshake
// (SecureLink.kt), send EndLinkSetup, and decrypt what the glasses answer. No ownership change, no Meta login.
import CoreBluetooth
import Foundation
import IrisCore

let metaLeService = CBUUID(string: "FD5F")
let metaPsmCharacteristic = CBUUID(string: "05ACBE9F-6F61-4CA9-80BF-C8BBB52991C0")
let metaDefaultPsm: CBL2CAPPSM = 0x80

/// Port of parsePsm: 16-bit little-endian words (e.g. `00 00 80 00`); the word in the LE dynamic range, else the fixed one.
func parsePsm(_ value: [UInt8]) -> CBL2CAPPSM? {
    let words = stride(from: 0, to: value.count / 2 * 2, by: 2).map { CBL2CAPPSM(value[$0]) | (CBL2CAPPSM(value[$0 + 1]) << 8) }
    return words.first { (0x80...0xFF).contains($0) } ?? words.first { (0x01...0x7F).contains($0) }
}

struct FoundGlasses: Identifiable {
    let id: UUID
    let name: String
    let alreadyConnected: Bool
    let peripheral: CBPeripheral
}

final class GlassesProbe: NSObject, ObservableObject {
    @Published var state = "Starting Bluetooth…"
    @Published var found: [FoundGlasses] = []
    @Published var log: [String] = []
    @Published var bytesIn = 0
    @Published var channelOpen = false
    @Published var handshakeOk = false
    @Published var decryptedOk = false
    @Published var ownerStep: String?
    @Published var ownerResult: String?
    @Published var ready = false
    @Published var sessionState = ""
    @Published var glassesModel: String?
    @Published var glassesSerial: String?
    @Published var glassesFirmware: String?
    @Published var batteryPercent: Int?
    @Published var batteryCharging = false
    @Published var worn: Bool?
    @Published var caseBatteryPercent: Int?
    private var deviceState = DeviceState()
    // Touched only on the pump thread: the last values pushed to the UI, so we only re-publish on a real change.
    private var lastPublished: (battery: Int?, charging: Bool, worn: Bool?, caseBattery: Int?) = (nil, false, nil, nil)

    /// Set by the app so ownership setup can get a Meta token. When nil, ownership is disabled.
    var loginSource: WebLoginSource?
    private var ownershipMode = false
    private var sessionMode = false
    private var bleLink: BleGlassesLink?
    /// While an owner session is wanted, an unexpected drop (case, sleep, range) re-arms the connection instead of
    /// giving up. Cleared only when the user disconnects. iOS holds central.connect pending until the glasses wake.
    private var autoReconnect = false
    private var reconnectTarget: FoundGlasses?

    private var central: CBCentralManager!
    private var target: CBPeripheral?
    /// The PSM last used to open the L2CAP channel, so a drop can reopen it on the held LE link without re-reading GATT.
    private var lastPsm: CBL2CAPPSM?
    private var pendingConnect: FoundGlasses?
    private var channel: CBL2CAPChannel?
    private var triedDefaultPsm = false

    private var link: SecureLink?
    private let assembler = SduAssembler()
    private var outbox: [UInt8] = []
    private var endSent = false
    // After READY, the glasses push device-state at high rate. Process those frames off the main thread so they can't
    // freeze the UI. Setup (handshake/trust/EndLinkSetup) stays on main — moving it off-main delayed sends and the
    // glasses dropped the link. link/bleLink/assembler are touched on main pre-READY, on this queue post-READY.
    private let processingQueue = DispatchQueue(label: "com.rudradave15.iris.ble")
    // Heartbeat: logs every 2s regardless of traffic, and re-subscribes if the glasses go silent.
    private var heartbeat: Timer?
    private var sessionMsgCount = 0
    // Constellation-manifest (svc10) sync state, reset each session. Installing the manifest persists ownership so a
    // later cold reconnect's svc36 trust is accepted instead of refused (0x1043).
    private var manifestStarted = false
    private var manifestInstallSent = false
    private var manifestDone = false
    private var glassesProduct: Int?

    override init() {
        super.init()
        // nil queue: callbacks on main, so @Published updates are safe.
        central = CBCentralManager(delegate: self, queue: nil)
    }

    func note(_ line: String) {
        let t = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        // Callable from the background processing queue (post-READY), so touch the @Published log on main.
        DispatchQueue.main.async {
            self.log.insert("\(t)  \(line)", at: 0)
            // Cap the log so a long-running session doesn't grow it without bound (which freezes the List).
            if self.log.count > 200 { self.log.removeLast(self.log.count - 200) }
        }
    }

    var logText: String { log.reversed().joined(separator: "\n") }

    func refresh() {
        guard central.state == .poweredOn else { return }
        // Glasses already linked to iOS don't advertise; ask iOS for them.
        for p in central.retrieveConnectedPeripherals(withServices: [metaLeService]) { add(p, connected: true) }
        central.scanForPeripherals(withServices: [metaLeService], options: nil)
        state = "Scanning for glasses…"
    }

    func connect(_ g: FoundGlasses) {
        central.stopScan()
        // A channel from an earlier try still holds the PSM: drop it and the LE link first, then connect fresh.
        if let p = target, p.state != .disconnected || channel != nil {
            note("Closing the earlier link first…")
            pendingConnect = g
            closeChannel()
            central.cancelPeripheralConnection(p)
            return
        }
        start(g)
    }

    private func start(_ g: FoundGlasses) {
        target = g.peripheral
        g.peripheral.delegate = self
        triedDefaultPsm = false
        handshakeOk = false
        decryptedOk = false
        note("Connecting to \(g.name)…")
        central.connect(g.peripheral, options: nil)
    }

    func disconnect() {
        // A user-initiated disconnect: stop the session and don't auto-reconnect.
        autoReconnect = false
        reconnectTarget = nil
        sessionMode = false
        closeChannel()
        if let p = target { central.cancelPeripheralConnection(p) }
    }

    /// An unexpected session drop — the glasses closed the L2CAP channel (cased, slept, idle) but, like the Meta app
    /// and Visor, we KEEP the BLE/LE link held and just reopen the L2CAP channel on it. A full BLE teardown+reconnect
    /// seems to make the glasses evict Iris's ownership (trust then refused, 0x1043); holding the LE link avoids that
    /// and lets the session resume — and survive the case — the way Visor does. Only if the BLE link itself is gone
    /// do we fall back to a full reconnect.
    private func onUnexpectedDrop() {
        guard autoReconnect, sessionMode, pendingConnect == nil else { return }
        if let p = target, p.state == .connected, let psm = lastPsm {
            note("Link dropped — reopening L2CAP on the held LE connection…")
            sessionState = "Reconnecting…"
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
                guard let self, self.autoReconnect, self.sessionMode, self.channel == nil,
                      let p = self.target, p.state == .connected else { return }
                self.handshakeOk = false
                self.decryptedOk = false
                self.openChannel(psm)
            }
            return
        }
        // The BLE link is gone — reconnect from scratch (iOS holds central.connect pending until the glasses wake).
        guard let g = reconnectTarget else { return }
        note("Link dropped — reconnecting when the glasses are available…")
        sessionState = "Reconnecting…"
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) { [weak self] in
            guard let self, self.autoReconnect, self.sessionMode, self.pendingConnect == nil else { return }
            self.connectAsOwner(g)
        }
    }

    private func add(_ p: CBPeripheral, connected: Bool) {
        guard !found.contains(where: { $0.id == p.identifier }) else { return }
        found.append(FoundGlasses(id: p.identifier, name: p.name ?? "Unnamed glasses", alreadyConnected: connected, peripheral: p))
        note("Found \(p.name ?? p.identifier.uuidString)\(connected ? " (already linked to iOS)" : "")")
    }

    private func openChannel(_ psm: CBL2CAPPSM) {
        guard let p = target else { return }
        lastPsm = psm
        note(String(format: "Opening L2CAP channel on PSM 0x%02X…", psm))
        p.openL2CAPChannel(psm)
    }

    private func closeChannel() {
        if let channel {
            channel.inputStream.close()
            channel.outputStream.close()
            channel.inputStream.remove(from: .main, forMode: .default)
            channel.outputStream.remove(from: .main, forMode: .default)
        }
        channel = nil
        channelOpen = false
        outbox = []
        heartbeat?.invalidate()
        heartbeat = nil
        // link/bleLink/assembler are owned by whichever thread processes frames: main pre-READY, the queue post-READY.
        // Tear them down there to avoid racing an in-flight received().
        let wasReady = ready
        ready = false
        let teardown = {
            self.bleLink?.fail(ProvisioningError("the link to the glasses closed"))
            self.bleLink = nil
            self.link = nil
            self.endSent = false
            self.assembler.encrypted = false
            while self.assembler.next() != nil {}
        }
        if wasReady { processingQueue.async(execute: teardown) } else { teardown() }
    }

    // MARK: AirShield

    private func beginHandshake() {
        let l = SecureLink()
        link = l
        note("→ RequestEncryption + EnableEncryption (our ECDH key, P-256)")
        l.start().forEach(send)
    }

    private func send(_ sdu: [UInt8]) {
        outbox += sdu
        flush()
    }

    private func flush() {
        guard let out = channel?.outputStream, out.hasSpaceAvailable, !outbox.isEmpty else { return }
        let n = outbox.withUnsafeBufferPointer { out.write($0.baseAddress!, maxLength: $0.count) }
        if n > 0 { outbox.removeFirst(n) }
    }

    private func received(_ bytes: [UInt8]) {
        assembler.push(bytes)
        while let sdu = assembler.next() {
            guard let link else { return }
            do {
                for output in try link.handle(sdu) { handle(output) }
            } catch {
                note("✗ \(error) on a \(sdu.count) byte frame: \(Array(sdu.prefix(16)).hex)")
            }
        }
    }

    private func handle(_ output: SecureLink.Output) {
        switch output {
        case .handshakeDone(let what):
            assembler.encrypted = true
            handshakeOk = true
            state = "Encrypted link up ✅"
            note("Handshake done: \(what)")
            if ownershipMode {
                startOwnership()
            } else if sessionMode {
                startOwnerSession()
            } else if let link, !endSent {
                // Link test: Visor runs svc36 trust here; this skips it and sends EndLinkSetup, which Visor also
                // sends when trust fails. The glasses answer with their own.
                endSent = true
                note("→ EndLinkSetup (encrypted)")
                link.endLinkSetup().forEach(send)
            }
        case .message(let info, let payload, let raw):
            if (ownershipMode || sessionMode), let bleLink {
                bleLink.ingest(raw: raw)
                return
            }
            if !decryptedOk {
                decryptedOk = true
                state = "Decrypted the glasses' reply ✅"
            }
            var line = String(format: "← decrypted: channel 0x%04X svc %d type 0x%X", info.channelId, info.serviceId, info.messageType)
            if info.hasError { line += String(format: " error 0x%X", info.errorId) }
            if info.messageType == LinkSetupMsgType.endLinkSetup { line += " (their EndLinkSetup)" }
            line += ", \(payload.count) bytes: \(Array(payload.prefix(20)).hex)\(payload.count > 20 ? " …" : "")"
            note(line)
        case .command(let code):
            note("← command frame, code \(code)")
        case .substream(let sdu):
            note("← relay sub-stream frame, \(sdu.count) bytes")
        }
    }

    // MARK: ownership (change owner)

    /// Connect and run the change-owner flow so the glasses treat Iris as their owner.
    func makeOwner(_ g: FoundGlasses) {
        ownershipMode = true
        ownerResult = nil
        ownerStep = "Connecting…"
        connect(g)
    }

    private func startOwnership() {
        guard let link else { return }
        guard let source = loginSource, source.hasCachedLogin else {
            ownerStep = nil
            ownerResult = "Sign in to Meta first."
            ownershipMode = false
            return
        }
        let ble = BleGlassesLink(link: link) { frame in
            DispatchQueue.main.async { self.send(frame) }
        }
        bleLink = ble
        note("Starting change-owner over svc36…")
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                self.setStep("Getting your Meta token…")
                let token = try source.get()
                let backend = PairingBackend(hwAppToken: MetaTokens.hw, userToken: token.value)
                let key = OwnerStore.loadKey() ?? generateOwnerKey()
                let changed = try runChangeOwner(link: ble, backend: backend, appPubkey: key.publicKey64) { step in
                    self.setStep(self.describe(step))
                }
                OwnerStore.saveKey(key)
                OwnerStore.serial = changed.identity.serial
                // Capture the glasses' device EC key from the receipt — needed to build the constellation manifest
                // that persists ownership. Log the outcome so we can see the receipt shape if it is not where expected.
                if let deviceKey = changed.receipt.deviceEcPublicKey() {
                    OwnerStore.deviceKey = deviceKey
                    self.note("Device key captured: \(deviceKey.count) bytes")
                } else {
                    self.note("Device key NOT found; all receipt keys: \(changed.receipt.allKeys())")
                }
                DispatchQueue.main.async {
                    self.ownerStep = nil
                    self.ownerResult = "Iris now owns \(changed.identity.serial) ✅"
                    self.note("Change-owner complete for \(changed.identity.serial)")
                    self.ownershipMode = false
                    self.disconnect()
                }
            } catch {
                DispatchQueue.main.async {
                    self.ownerStep = nil
                    self.ownerResult = "✗ \(error)"
                    self.note("Change-owner failed: \(error)")
                    self.ownershipMode = false
                }
            }
        }
    }

    private func setStep(_ text: String) { DispatchQueue.main.async { self.ownerStep = text } }

    private func describe(_ step: ProvisionStep) -> String {
        switch step {
        case .token: return "Getting your Meta token…"
        case .connect: return "Connecting…"
        case .secureLink: return "Securing the link…"
        case .identity: return "Reading the glasses' identity…"
        case .skipChallenge: return "Starting the change of owner…"
        case .pairRequest: return "Asking Meta for an ownership receipt…"
        case .startChangeOwner: return "Handing the receipt to the glasses…"
        case .pressButton: return "Press and hold the glasses' button…"
        case .pair: return "Getting the final receipt from Meta…"
        case .finishChangeOwner: return "Finishing up…"
        }
    }

    // MARK: owner session (connect once Iris owns the glasses)

    /// Connect as the owner: handshake, prove ownership with the stored key, finish link setup, stay ready.
    func connectAsOwner(_ g: FoundGlasses) {
        sessionMode = true
        autoReconnect = true
        reconnectTarget = g
        ready = false
        sessionState = "Connecting…"
        connect(g)
    }

    private func startOwnerSession() {
        guard let link, let key = OwnerStore.loadKey(), let binding = link.binding else {
            sessionState = "Iris isn't the owner yet — run ownership setup first."
            sessionMode = false
            return
        }
        manifestStarted = false
        manifestInstallSent = false
        manifestDone = false
        let ble = BleGlassesLink(link: link) { frame in
            DispatchQueue.main.async { self.send(frame) }
        }
        bleLink = ble
        let txChallenge = handshakeTxChallenge(glChallenge: binding.glChallenge, mySeed: binding.mySeed,
                                               glReqPub: binding.glReqPub, myPub: binding.myPub)
        setSession("Proving ownership…")
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let trust = try runTrustExchange(link: ble, txChallenge: txChallenge,
                                                 credentials: TrustCredentials(privateKeyPem: key.pem, appPublicKey64: key.publicKey64))
                DispatchQueue.main.async {
                    self.note("Trust: tx=\(trust.txOk) rx=\(trust.rxOk) refusal=\(trust.refusal.map { "0x\(String($0, radix: 16))" } ?? "none")")
                    // Our EndLinkSetup, sent on the main thread where the output stream lives.
                    if let l = self.link { l.endLinkSetup().forEach(self.send) }
                }
                self.setSession("Finishing link setup…")
                // Best-effort, like Visor: a refused trust is not fatal — go to READY either way.
                if !self.answerTheirEndLinkSetup(ble) {
                    self.note("No EndLinkSetup from the glasses (trust \(trust.complete ? "ok" : "refused")) — continuing like Visor")
                }
                DispatchQueue.main.async {
                    self.ready = true
                    self.sessionState = "Connected as owner ✅"
                    self.note("Session READY")
                    self.startHeartbeat(ble)
                }
                // From now on, keep the link alive (answer svc4, refuse svc30/79).
                ble.sessionReady = true
                // As Visor's onReady, in order: ask for the glasses' build info (svc100 GET_INFO), subscribe to svc28
                // device-state, and sync the clock (svc22) the way the Meta app does on every connect.
                try? ble.send(serviceId: svcPeerBuildInfo, messageType: peerGetInfoType, payload: [])
                try? ble.send(serviceId: svcStatus, messageType: mtStatusInit, payload: deviceStateSubscribePayload())
                try? ble.send(serviceId: svcDeviceInfo, messageType: mtDeviceInfoRequest, payload: clockSyncPayload())
                // Kick off the constellation-manifest sync immediately (don't wait for the glasses' build info):
                // read their authority version, then install/re-send in the pump as VERSION_INFO comes back.
                if OwnerStore.isOwner, OwnerStore.deviceKey != nil {
                    self.manifestStarted = true
                    self.note("Manifest: reading the glasses' authority version…")
                    try? ble.send(serviceId: ConstellationManifest.service, messageType: ConstellationManifest.getVersion, payload: [])
                }
                self.pumpSession(ble)
            } catch {
                DispatchQueue.main.async {
                    self.ready = false
                    self.sessionState = "✗ \(error)"
                    self.note("Owner session failed: \(error)")
                    // While auto-reconnect is armed, keep the session wanted so the drop handler reconnects.
                    if !self.autoReconnect { self.sessionMode = false }
                }
            }
        }
    }

    /// Answer the glasses' EndLinkSetup if it arrives within a few seconds — best-effort, exactly as Visor's
    /// answerTheirEndLinkSetup. After a refused trust (0x1043, e.g. a cold reconnect after the glasses slept) they
    /// may never send it, yet the session still works: Visor goes to READY regardless ("the glasses decide") and the
    /// glasses keep pushing device-state. Aborting here was why Iris had to re-own the glasses after every sleep.
    /// Returns whether their EndLinkSetup arrived.
    @discardableResult
    private func answerTheirEndLinkSetup(_ ble: BleGlassesLink) -> Bool {
        let deadline = Date().addingTimeInterval(5)
        while true {
            let remainingMs = Int(deadline.timeIntervalSinceNow * 1000)
            guard remainingMs > 0, let message = try? ble.receive(timeoutMs: remainingMs, onSlow: nil) else { return false }
            let info = message.info
            if info.messageType == LinkSetupMsgType.endLinkSetup && !info.hasError {
                try? ble.sendStatus(channelId: DataXConnection.mirror(info.channelId), errorId: IdentityStatus.success)
                return true
            }
            // Ignore anything else that arrives before their EndLinkSetup.
        }
    }

    /// The READY message loop. Feature handlers hook in here; the heartbeat timer reports liveness.
    private func pumpSession(_ ble: BleGlassesLink) {
        note("Session pump started")
        while true {
            let message: DataXMessage
            do { message = try ble.receive(timeoutMs: 600_000, onSlow: nil) }
            catch { note("Session pump ended: \(error)"); break }
            let info = message.info
            sessionMsgCount += 1
            // svc100 peer_build_info: the glasses push their identity. Surface model/serial/firmware.
            if info.serviceId == svcPeerBuildInfo, info.messageType == peerDeviceInfoType,
               let deviceInfo = try? decodePeerDeviceInfo(message.payload) {
                let firmware = parseBuild(deviceInfo.build)?.firmware
                let product = productId(deviceInfo.build)
                DispatchQueue.main.async {
                    self.glassesModel = productName(product) ?? (deviceInfo.model.isEmpty ? "Meta glasses" : deviceInfo.model)
                    self.glassesSerial = deviceInfo.serial
                    self.glassesFirmware = (firmware?.isEmpty == false ? firmware : deviceInfo.wearablesRelease)
                }
                glassesProduct = product
            }
            // svc10 VERSION_INFO: the glasses' manifest version + salt, driving the manifest install.
            if info.messageType == ConstellationManifest.versionInfo, let v = try? ConstellationManifest.version(message.payload) {
                handleManifestVersion(ble, v)
            }
            // svc28 device-state pushes (types 2005-2044) carry battery, wear, case, etc. Merge into the running state.
            if isDeviceStateType(info.messageType), let merged = try? decodeDeviceStatePush(message.payload, display: false, base: deviceState) {
                deviceState = merged
                // The glasses push device-state many times a second, often unchanged. Only touch the UI on a real
                // change, or SwiftUI re-renders constantly and the main thread locks up.
                let next = (merged.battery.map { $0.percent }, merged.battery?.charging ?? false, merged.worn, merged.caseBattery?.percent)
                if next != lastPublished {
                    lastPublished = next
                    DispatchQueue.main.async {
                        self.batteryPercent = next.0
                        self.batteryCharging = next.1
                        self.worn = next.2
                        self.caseBatteryPercent = next.3
                    }
                }
            }
        }
    }

    /// Drive the svc10 manifest install off the glasses' reported version/salt. First VERSION_INFO decides whether to
    /// install (or re-send) the manifest; the second confirms the glasses took it.
    private func handleManifestVersion(_ ble: BleGlassesLink, _ v: ConstellationManifest.Version) {
        if manifestDone { return }
        if manifestInstallSent {
            // Second VERSION_INFO: did the glasses take the manifest we just sent?
            manifestDone = true
            if ManifestStore.salt == v.salt {
                note("Manifest: installed ✅ — ownership should now persist across sleeps.")
            } else {
                note("Manifest: the glasses did not take it (they hold v\(v.version), salt mismatch).")
            }
            return
        }
        // First VERSION_INFO: decide whether to install.
        if ManifestStore.salt == v.salt {
            manifestDone = true
            note("Manifest: the glasses already hold ours ✅")
            return
        }
        // Install immediately — the glasses sleep within a few seconds when idle, and their build-info message
        // (for the product) often never arrives, so don't wait for it; use whatever product we already have.
        installManifest(ble, reportedVersion: v.version)
    }

    /// Build the manifest locally (cheap, no Meta) and install it over svc10, then GET_VERSION again to confirm.
    private func installManifest(_ ble: BleGlassesLink, reportedVersion: UInt64) {
        guard !manifestInstallSent, !manifestDone else { return }
        guard let built = try? buildManifest(reportedVersion: reportedVersion) else {
            manifestDone = true
            note("Manifest: could not build (no device/owner key?) — skipping.")
            return
        }
        ManifestStore.version = reportedVersion + 1
        manifestInstallSent = true
        note("Manifest: installing v\(reportedVersion + 1) (\(built.blob.count)B)…")
        try? ble.send(serviceId: ConstellationManifest.service, messageType: ConstellationManifest.setAuthorityKey,
                      payload: ConstellationManifest.authorityKeyMessage(ManifestStore.authorityKey().publicKey64))
        for (type, payload) in ConstellationManifest.chunks(built.blob) {
            try? ble.send(serviceId: ConstellationManifest.service, messageType: type, payload: payload)
        }
        try? ble.send(serviceId: ConstellationManifest.service, messageType: ConstellationManifest.getVersion, payload: [])
    }

    private func buildManifest(reportedVersion: UInt64) throws -> (blob: [UInt8], salt: [UInt8]) {
        guard let deviceKey = OwnerStore.deviceKey else { throw ProvisioningError("no device key captured") }
        // The manifest lists the phone by the OWNER key — the same key the svc36 trust signs with — so installing
        // it persists the exact identity the glasses must recognise on a later reconnect.
        guard let owner = OwnerStore.loadKey() else { throw ProvisioningError("no owner key") }
        let authority = ManifestStore.authorityKey()
        let device = ConstellationManifest.Device(
            publicKey: deviceKey,
            vendorData: ConstellationManifest.vendorData(product: glassesProduct ?? 0),
            bleAddress: target?.identifier.uuidString ?? "")
        let appEntry = ConstellationManifest.App(publicKey: owner.publicKey64,
                                                 bundleId: Bundle.main.bundleIdentifier ?? "com.rudradave15.iris")
        return try ConstellationManifest.build(
            authorityPem: authority.pem, authorityPublic64: authority.publicKey64,
            devices: [device], apps: [appEntry], version: reportedVersion + 1,
            groupId: ManifestStore.groupId, salt: ManifestStore.salt)
    }

    /// A 2-second heartbeat (on the main run loop): reports liveness — bytes in, messages decoded, current state.
    private func startHeartbeat(_ ble: BleGlassesLink) {
        heartbeat?.invalidate()
        var lastBytes = bytesIn
        heartbeat = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            guard let self, self.ready else { return }
            let msgs = self.sessionMsgCount
            let newBytes = self.bytesIn - lastBytes
            lastBytes = self.bytesIn
            let worn = self.worn.map { $0 ? "Y" : "N" } ?? "?"
            self.note("hb: +\(newBytes)B \(msgs) msgs | worn=\(worn) batt=\(self.batteryPercent.map(String.init) ?? "?") chg=\(self.batteryCharging ? "Y" : "N")")
            self.sessionMsgCount = 0
            // Proactive keepalive: iOS can't raise the BLE connection priority/PHY the way Visor does on Android, so
            // the glasses see the link idle and close it after ~6s. Re-ask svc28 device-state each tick — it both
            // keeps the link active (so the glasses don't drop/evict us) and refreshes the stats, even in the case.
            try? ble.send(serviceId: svcStatus, messageType: mtStatusInit, payload: deviceStateSubscribePayload())
        }
    }

    private func setSession(_ text: String) { DispatchQueue.main.async { self.sessionState = text } }
}

extension GlassesProbe: CBCentralManagerDelegate {
    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        switch central.state {
        case .poweredOn: state = "Bluetooth on"; refresh()
        case .unauthorized: state = "Bluetooth permission denied — allow it in Settings"
        case .poweredOff: state = "Bluetooth is off"
        case .unsupported: state = "Bluetooth LE not supported"
        default: state = "Bluetooth not ready"
        }
    }

    func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                        advertisementData: [String: Any], rssi RSSI: NSNumber) {
        add(peripheral, connected: false)
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        state = "Connected over LE"
        note("LE connected. Reading the PSM from GATT…")
        peripheral.discoverServices([metaLeService])
    }

    func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        state = "Connect failed"
        note("Connect failed: \(error?.localizedDescription ?? "unknown")")
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        state = "Disconnected"
        note("Disconnected\(error.map { ": \($0.localizedDescription)" } ?? "")")
        closeChannel()
        if let next = pendingConnect {
            pendingConnect = nil
            DispatchQueue.main.asyncAfter(deadline: .now() + 1) { self.start(next) }
        } else {
            onUnexpectedDrop()
        }
    }
}

extension GlassesProbe: CBPeripheralDelegate {
    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard let s = peripheral.services?.first(where: { $0.uuid == metaLeService }) else {
            note("Service FD5F not found\(error.map { ": \($0.localizedDescription)" } ?? ""). Trying default PSM.")
            triedDefaultPsm = true
            openChannel(metaDefaultPsm)
            return
        }
        peripheral.discoverCharacteristics([metaPsmCharacteristic], for: s)
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        if let c = service.characteristics?.first(where: { $0.uuid == metaPsmCharacteristic }) {
            peripheral.readValue(for: c)
        } else {
            note("PSM characteristic missing. Trying default PSM.")
            triedDefaultPsm = true
            openChannel(metaDefaultPsm)
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard characteristic.uuid == metaPsmCharacteristic else { return }
        if let error {
            note("PSM read failed: \(error.localizedDescription). Trying default PSM.")
            triedDefaultPsm = true
            openChannel(metaDefaultPsm)
            return
        }
        let bytes = [UInt8](characteristic.value ?? Data())
        note("PSM characteristic: \(bytes.hex)")
        openChannel(parsePsm(bytes) ?? metaDefaultPsm)
    }

    func peripheral(_ peripheral: CBPeripheral, didOpen channel: CBL2CAPChannel?, error: Error?) {
        guard let channel, error == nil else {
            note("L2CAP open failed: \(error?.localizedDescription ?? "unknown")")
            if !triedDefaultPsm { triedDefaultPsm = true; openChannel(metaDefaultPsm) }
            return
        }
        self.channel = channel
        channelOpen = true
        state = "L2CAP channel open"
        note(String(format: "L2CAP channel open on PSM 0x%02X.", channel.psm))
        channel.inputStream.delegate = self
        channel.outputStream.delegate = self
        channel.inputStream.schedule(in: .main, forMode: .default)
        channel.outputStream.schedule(in: .main, forMode: .default)
        channel.inputStream.open()
        channel.outputStream.open()
        beginHandshake()
    }
}

extension GlassesProbe: StreamDelegate {
    func stream(_ aStream: Stream, handle eventCode: Stream.Event) {
        switch eventCode {
        case .hasBytesAvailable:
            guard let input = aStream as? InputStream else { return }
            var buf = [UInt8](repeating: 0, count: 4096)
            while input.hasBytesAvailable {
                let n = input.read(&buf, maxLength: buf.count)
                guard n > 0 else { break }
                bytesIn += n
                let chunk = Array(buf[0..<n])
                // Pre-READY (setup) on main; post-READY (high-rate session) off the main thread.
                if ready { processingQueue.async { self.received(chunk) } } else { received(chunk) }
            }
        case .hasSpaceAvailable:
            flush()
        case .errorOccurred:
            note("Stream error: \(aStream.streamError?.localizedDescription ?? "unknown")")
            closeChannel()
            onUnexpectedDrop()
        case .endEncountered:
            note("Glasses closed the channel")
            closeChannel()
            onUnexpectedDrop()
        default:
            break
        }
    }
}
