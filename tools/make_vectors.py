# Test vectors for IrisCore, written to follow Visor's Kotlin (core/protocol Ecdh.kt, Kdf.kt, Cipher.kt) step by step.
import hashlib, hmac, json, struct, sys
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def sha(*p):
    h = hashlib.sha256()
    for x in p: h.update(x)
    return h.digest()
def mac(k, d): return hmac.new(k, d, hashlib.sha256).digest()
INFO = b"AirShield"
QCS7 = INFO + bytes(128 - len(INFO)) + bytes([32,0,0,0,0,1,0,0])
def derive(secret, nonce, seed, iv, multikey=True, quirks=0):
    info = QCS7 if quirks == 1 else INFO
    aes = mac(mac(sha(nonce, seed), secret), info + b"\x01")
    if not multikey: return aes, aes, iv
    hm = mac(mac(sha(seed, nonce, b"hmac_derive"), secret), info + b"\x01")
    return aes, hm, iv
def pad(d):
    n = 16 - len(d) % 16
    return d + bytes([(n + 0xC0) & 0xFF]) * n
class FC:
    def __init__(s, aes, hm, iv, seq, quirks):
        s.aes, s.hm, s.iv, s.seq = aes, hm, iv, seq & 0xFFFFFFFF
        s.prefix = struct.pack("<I", 0x202 | ((quirks & 0xFF) << 24))
    def seal(s, pt):
        e = Cipher(algorithms.AES(s.aes), modes.CBC(s.iv)).encryptor()
        ct = e.update(pad(pt)) + e.finalize()
        bc = len(ct) // 16 - 1
        tag = mac(s.hm, s.prefix + struct.pack("<I", s.seq) + bytes([bc]) + ct)[:8]
        s.iv = ct[-16:]; s.seq = (s.seq + 1) & 0xFFFFFFFF
        return tag + bytes([bc]) + ct
def pub64(k):
    n = k.public_key().public_numbers()
    return n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")

h = lambda b: b.hex()
a = ec.derive_private_key(0x1F2E3D4C5B6A79881F2E3D4C5B6A79881F2E3D4C5B6A79881F2E3D4C5B6A7988, ec.SECP256R1())
b = ec.derive_private_key(0x0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20, ec.SECP256R1())
shared = a.exchange(ec.ECDH(), b.public_key())
nonce, seed, iv = bytes(range(16)), bytes(range(100, 132)), bytes(range(200, 216))
out = {
  "ecdh": {"a": h(a.private_numbers().private_value.to_bytes(32, "big")), "aPub": h(pub64(a)),
           "bPub": h(pub64(b)), "shared": h(shared)},
  "kdf": [], "frames": [],
}
for mk, q in [(True, 0), (True, 1), (False, 0)]:
    aes, hm, _ = derive(shared, nonce, seed, iv, mk, q)
    out["kdf"].append({"secret": h(shared), "nonce": h(nonce), "seed": h(seed), "iv": h(iv), "multikey": mk,
                       "quirks": q, "aes": h(aes), "hmac": h(hm)})
for q, seq in [(0, 0xFFFFFFFE), (1, 7)]:
    aes, hm, _ = derive(shared, nonce, seed, iv, True, q)
    fc = FC(aes, hm, iv, seq, q)
    pts = [b"", b"A" * 15, b"B" * 16, bytes(range(40))]
    out["frames"].append({"aes": h(aes), "hmac": h(hm), "iv": h(iv), "seq": seq, "quirks": q,
                          "plaintexts": [h(p) for p in pts], "sealed": [h(fc.seal(p)) for p in pts]})
json.dump(out, open(sys.argv[1], "w"), indent=1)
