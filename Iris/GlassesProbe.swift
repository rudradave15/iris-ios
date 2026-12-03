// Iris — an iOS port of Visor (github.com/macedonga/visor) by macedonga. AGPL-3.0.
// Phase 1 hardware check: can an iPhone find the glasses and open the same LE L2CAP channel Visor uses on Android?
// Mirrors core/transport/BluetoothLeTransport.kt: GATT service FD5F holds the PSM, default PSM 0x80.
import CoreBluetooth
import Foundation

let metaLeService = CBUUID(string: "FD5F")
let metaPsmCharacteristic = CBUUID(string: "05ACBE9F-6F61-4CA9-80BF-C8BBB52991C0")
let metaDefaultPsm: CBL2CAPPSM = 0x80

/// Port of parsePsm: 16-bit little-endian words (e.g. `00 00 81 00`); the word in the LE dynamic range, else the fixed one.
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

    private var central: CBCentralManager!
    private var target: CBPeripheral?
    private var channel: CBL2CAPChannel?
    private var triedDefaultPsm = false

    override init() {
        super.init()
        // nil queue: callbacks on main, so @Published updates are safe.
        central = CBCentralManager(delegate: self, queue: nil)
    }

    func note(_ line: String) {
        let t = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        log.insert("\(t)  \(line)", at: 0)
    }

    func refresh() {
        guard central.state == .poweredOn else { return }
        // Glasses already linked to iOS (as an audio device or by the Meta app) don't advertise; ask iOS for them.
        for p in central.retrieveConnectedPeripherals(withServices: [metaLeService]) {
            add(p, connected: true)
        }
        central.scanForPeripherals(withServices: [metaLeService], options: nil)
        state = "Scanning for glasses…"
    }

    func connect(_ g: FoundGlasses) {
        central.stopScan()
        target = g.peripheral
        g.peripheral.delegate = self
        triedDefaultPsm = false
        note("Connecting to \(g.name)…")
        central.connect(g.peripheral, options: nil)
    }

    func disconnect() {
        if let p = target { central.cancelPeripheralConnection(p) }
        closeChannel()
    }

    private func add(_ p: CBPeripheral, connected: Bool) {
        guard !found.contains(where: { $0.id == p.identifier }) else { return }
        found.append(FoundGlasses(id: p.identifier, name: p.name ?? "Unnamed glasses", alreadyConnected: connected, peripheral: p))
        note("Found \(p.name ?? p.identifier.uuidString)\(connected ? " (already linked to iOS)" : "")")
    }

    private func openChannel(_ psm: CBL2CAPPSM) {
        guard let p = target else { return }
        note(String(format: "Opening L2CAP channel on PSM 0x%02X…", psm))
        p.openL2CAPChannel(psm)
    }

    private func closeChannel() {
        channel?.inputStream.close()
        channel?.outputStream.close()
        channel = nil
        channelOpen = false
    }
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
        note("PSM characteristic: \(bytes.map { String(format: "%02X", $0) }.joined(separator: " "))")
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
        state = "L2CAP channel open ✅"
        note(String(format: "L2CAP channel open on PSM 0x%02X — the link Iris needs works on iPhone.", channel.psm))
        channel.inputStream.delegate = self
        channel.outputStream.delegate = self
        channel.inputStream.schedule(in: .main, forMode: .default)
        channel.outputStream.schedule(in: .main, forMode: .default)
        channel.inputStream.open()
        channel.outputStream.open()
    }
}

extension GlassesProbe: StreamDelegate {
    func stream(_ aStream: Stream, handle eventCode: Stream.Event) {
        switch eventCode {
        case .hasBytesAvailable:
            guard let input = aStream as? InputStream else { return }
            var buf = [UInt8](repeating: 0, count: 4096)
            let n = input.read(&buf, maxLength: buf.count)
            if n > 0 {
                bytesIn += n
                let head = buf.prefix(min(n, 24)).map { String(format: "%02X", $0) }.joined(separator: " ")
                note("← \(n) bytes: \(head)\(n > 24 ? " …" : "")")
            }
        case .errorOccurred:
            note("Stream error: \(aStream.streamError?.localizedDescription ?? "unknown")")
        case .endEncountered:
            note("Glasses closed the channel")
            closeChannel()
        default:
            break
        }
    }
}
