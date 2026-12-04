// Iris — an iOS port of Visor (github.com/macedonga/visor) by macedonga. AGPL-3.0.
// Adapts an open, handshaked SecureLink to IrisCore's GlassesLink: the ownership flow runs on a background queue
// and blocks in receive(); the BLE stream delegate (main thread) feeds decrypted svc36 messages in and signals it.
import Foundation
import IrisCore

final class BleGlassesLink: GlassesLink {
    private let connection: DataXConnection
    private let write: ([UInt8]) -> Void
    // One lock guards DataXConnection, whose tx (send) and rx (ingest) run on different threads.
    private let connectionLock = NSLock()

    private let condition = NSCondition()
    private var inbox: [DataXMessage] = []
    private var failure: Error?
    private var firstSendChannels: Set<Int> = []
    /// Keepalive/refuse replies only run once the session is READY — exactly like Visor, which answers these only in
    /// its message pump. Responding during trust/EndLinkSetup setup disrupts it and the glasses drop the link.
    var sessionReady = false

    init(link: SecureLink, write: @escaping ([UInt8]) -> Void) {
        self.connection = DataXConnection(link: link)
        self.write = write
    }

    // MARK: fed by the BLE stream delegate (main thread)

    /// Decode one decrypted frame's raw plaintext (`SecureLink.Output.message` raw) and enqueue its svc36 messages.
    func ingest(raw: [UInt8]) {
        connectionLock.lock()
        let messages = (try? connection.ingest(raw)) ?? []
        // Keep the link alive and refuse the peer services the glasses open toward every companion, exactly as
        // Visor's GlassesSession does — otherwise the glasses drop the link after a few seconds. Only after READY,
        // though: doing it during trust/EndLinkSetup setup disrupts it.
        var replyFrames: [[UInt8]] = []
        for message in messages where sessionReady {
            let channel = message.info.channelId
            guard DataXConnection.hasOriginatorBit(channel), !message.info.hasError else { continue }
            let service = message.info.serviceId != 0 ? message.info.serviceId : connection.registry.serviceForInbound(channel)
            if service == 30 || service == 79 {
                // svc30 device-peer trust, svc79 constellation auth: SERVICE_NOT_FOUND.
                replyFrames += connection.sendStatus(DataXConnection.mirror(channel), errorId: 0xC001)
            } else if service == 4, !message.info.isClosed {
                // svc4 connection_monitor: confirm the delivery check with a bare OK.
                replyFrames += connection.sendStatus(DataXConnection.mirror(channel), errorId: 0)
            }
        }
        connectionLock.unlock()
        for frame in replyFrames { write(frame) }
        guard !messages.isEmpty else { return }
        condition.lock()
        inbox += messages
        condition.signal()
        condition.unlock()
    }

    /// Diagnostic: the DataX reassembly carry (count + head), read under the lock so it can't tear.
    var carryState: (count: Int, head: [UInt8]) {
        connectionLock.lock(); defer { connectionLock.unlock() }
        return (connection.carriedBytes, connection.carriedHead)
    }

    /// The link dropped; unblock any waiting receive with this error.
    func fail(_ error: Error) {
        condition.lock()
        failure = failure ?? error
        condition.signal()
        condition.unlock()
    }

    // MARK: GlassesLink (driven by the flow on a background queue)

    func openIdentityChannel() -> Int {
        connectionLock.lock(); defer { connectionLock.unlock() }
        return connection.openChannel(ServiceIds.identity)
    }

    func send(channelId: Int, messageType: Int, payload: [UInt8]) throws {
        connectionLock.lock()
        let first = !firstSendChannels.contains(channelId)
        firstSendChannels.insert(channelId)
        let frames: [[UInt8]]
        do {
            frames = try connection.send(channelId, payload, messageType: messageType,
                                         serviceId: first ? ServiceIds.identity : nil)
        } catch {
            connectionLock.unlock()
            throw error
        }
        connectionLock.unlock()
        for frame in frames { write(frame) }
    }

    /// Send a message on a service's own channel (opening it the first time). Used to subscribe to svc28.
    func send(serviceId: Int, messageType: Int, payload: [UInt8]) throws {
        connectionLock.lock()
        let frames: [[UInt8]]
        do { frames = try connection.sendOnService(serviceId, messageType: messageType, payload) }
        catch { connectionLock.unlock(); throw error }
        connectionLock.unlock()
        for frame in frames { write(frame) }
    }

    func sendStatus(channelId: Int, errorId: Int) throws {
        connectionLock.lock()
        let frames = connection.sendStatus(channelId, errorId: errorId)
        connectionLock.unlock()
        for frame in frames { write(frame) }
    }

    func receive(timeoutMs: Int, onSlow: (() -> Void)?) throws -> DataXMessage {
        let deadline = Date().addingTimeInterval(Double(timeoutMs) / 1000)
        let slowAt = Date().addingTimeInterval(3)
        var slowFired = false

        condition.lock()
        defer { condition.unlock() }
        while inbox.isEmpty {
            if let failure { throw failure }
            let now = Date()
            if now >= deadline { throw ProvisioningError("timed out waiting for the glasses") }
            if !slowFired, let onSlow, now >= slowAt {
                slowFired = true
                condition.unlock()
                onSlow()
                condition.lock()
                continue
            }
            // Wait until the slow mark only while an onSlow callback is still pending; otherwise until the real
            // deadline. Waiting on a slowAt already in the past returns at once and busy-spins, starving ingest's
            // lock so no message is ever delivered — the cause of the post-snapshot stall (and the on-main freeze).
            let waitUntil = (onSlow != nil && !slowFired) ? min(deadline, slowAt) : deadline
            condition.wait(until: waitUntil)
        }
        return inbox.removeFirst()
    }
}
