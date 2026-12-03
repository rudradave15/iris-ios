// Port of core/protocol/Constants.kt (the svc36 subset) and Binding.kt.
import CryptoKit
import Foundation

/// Field 3 of identity.EnableTrust and EnableTrustEC is `provisioningCapabilities`, a varint.
public let resignProvisioningCapabilities = 2

/// svc36 message types. Names and values match Visor's IdentityMsgType.
public enum IdentityMsgType {
    public static let enableTrust = 0x1000
    public static let enableTrustEc = 0x1001
    public static let skipChallenge = 0x2000
    public static let skipChallengeAck = 0x2001
    public static let startChangeOwnerReq = 0x2002
    public static let startChangeOwnerResp = 0x2003
    public static let finishChangeOwnerReq = 0x2004
    public static let finishChangeOwnerResp = 0x2005
    public static let identityRequest = 0x3000
    public static let identityResponse = 0x3001
    public static let manifestKey = 0x5000
    public static let enableEcAuth = 0x5001
}

/// svc36 channel STATUS and verdict codes.
public enum IdentityStatus {
    public static let success = 0x1000
    public static let failure = 0x1001
    public static let notSupported = 0x1002
    public static let unavailable = 0x1003
    public static let keyNotFound = 0x1010
    public static let invalidReceipt = 0x1040
    public static let invalidNonce = 0x1041
    public static let invalidUserId = 0x1042
    public static let invalidAppIdentity = 0x1043
    public static let invalidSignature = 0x1044
    public static let invalidTime = 0x1045
}

/// The reconnect channel binding svc36 trust signs:
/// `SHA256(SHA256(glChallenge ‖ glReqPub) ‖ SHA256(mySeed ‖ myPub))`.
/// Feed it `SecureLink.binding`.
public func handshakeTxChallenge(glChallenge: [UInt8], mySeed: [UInt8], glReqPub: [UInt8], myPub: [UInt8]) -> [UInt8] {
    func sha(_ parts: [UInt8]...) -> [UInt8] {
        var hasher = SHA256()
        for part in parts { hasher.update(data: Data(part)) }
        return Array(hasher.finalize())
    }
    return sha(sha(glChallenge, glReqPub), sha(mySeed, myPub))
}
