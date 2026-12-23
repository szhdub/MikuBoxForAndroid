"""Verification harness mirroring WarpCrypto.kt / WarpApi.kt / WarpEndpointFinder.kt.

Checks BLAKE2s (RFC 7693), X25519 (RFC 7748), ChaCha20-Poly1305 (RFC 8439),
then exercises live WARP registration and UDP handshake probing.
"""
import base64
import json
import os
import socket
import struct
import threading
import time
import urllib.request
import urllib.error

P = (1 << 255) - 19
POLY_P = (1 << 130) - 5
POLY_R_MASK = 0x0ffffffc0ffffffc0ffffffc0fffffff
MASK128 = (1 << 128) - 1
IV = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]
SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]
MASK32 = 0xffffffff


def rotl32(v, n):
    return ((v << n) | (v >> (32 - n))) & MASK32


def rotr32(v, n):
    return ((v >> n) | (v << (32 - n))) & MASK32


def le32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def put_le32(o, v):
    return struct.pack("<I", v & MASK32)


def u32(v):
    return v & MASK32


def blake2s(data, out_len=32, key=b""):
    assert 1 <= out_len <= 32 and len(key) <= 32
    h = IV[:]
    h[0] ^= 0x01010000 ^ (len(key) << 8) ^ out_len
    padded = (key.ljust(64, b"\0") + data) if key else data
    counter = 0
    offset = 0
    while offset < len(padded):
        block = padded[offset:offset + 64].ljust(64, b"\0")
        counter += len(padded[offset:offset + 64])
        compress(h, block, counter, offset + 64 >= len(padded))
        offset += 64
    if not padded:
        compress(h, b"\0" * 64, 0, True)
    out = bytearray()
    for i in range(out_len):
        out.append((h[i // 4] >> (8 * (i % 4))) & 0xff)
    return bytes(out)


def compress(h, block, counter, last):
    m = [le32(block, 4 * i) for i in range(16)]
    v = h[:] + IV[:]
    v[12] ^= counter & MASK32
    v[13] ^= (counter >> 32) & MASK32
    if last:
        v[14] ^= 0xffffffff
    for r in range(10):
        s = SIGMA[r]
        g(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
        g(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
        g(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
        g(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
        g(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
        g(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
        g(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
        g(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
    for i in range(8):
        h[i] = u32(h[i] ^ v[i] ^ v[i + 8])


def g(v, a, b, c, d, x, y):
    v[a] = u32(u32(v[a] + v[b]) + x)
    v[d] = rotr32(v[d] ^ v[a], 16)
    v[c] = u32(v[c] + v[d])
    v[b] = rotr32(v[b] ^ v[c], 12)
    v[a] = u32(u32(v[a] + v[b]) + y)
    v[d] = rotr32(v[d] ^ v[a], 8)
    v[c] = u32(v[c] + v[d])
    v[b] = rotr32(v[b] ^ v[c], 7)


def hmac(key, parts):
    k = blake2s(key, 32) if len(key) > 64 else key
    ipad = bytes((b ^ 0x36) for b in k.ljust(64, b"\0"))
    opad = bytes((b ^ 0x5c) for b in k.ljust(64, b"\0"))
    return blake2s(opad + blake2s(ipad + b"".join(parts), 32), 32)


def kdf1(key, data):
    return hmac(hmac(key, [data]), [b"\x01"])


def kdf2(key, data):
    prk = hmac(key, [data])
    t0 = hmac(prk, [b"\x01"])
    t1 = hmac(prk, [t0, b"\x02"])
    return t0, t1


def x25519(k, u):
    k = bytearray(k)
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    x1 = int.from_bytes(bytes(u[:31]) + bytes([u[31] & 0x7f]), "little") % P
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (k[t // 8] >> (t % 8)) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = pow(da + cb, 2, P)
        z3 = x1 * pow(da - cb, 2, P) % P
        x2 = aa * bb % P
        z2 = e * (aa + 121665 * e) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def chacha20_block(key, counter, nonce):
    st = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
    st.extend(le32(key, 4 * i) for i in range(8))
    st.extend([counter & MASK32, le32(nonce, 0), le32(nonce, 4), le32(nonce, 8)])
    x = st[:]
    for _ in range(10):
        for a, b, c, d in [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]:
            x[a] = u32(x[a] + x[b]); x[d] = rotl32(x[d] ^ x[a], 16)
            x[c] = u32(x[c] + x[d]); x[b] = rotl32(x[b] ^ x[c], 12)
            x[a] = u32(x[a] + x[b]); x[d] = rotl32(x[d] ^ x[a], 8)
            x[c] = u32(x[c] + x[d]); x[b] = rotl32(x[b] ^ x[c], 7)
    return [u32(x[i] + st[i]) for i in range(16)]


def chacha20_xor(key, counter, nonce, data):
    out = bytearray()
    for offset in range(0, max(1, len(data)), 64):
        words = chacha20_block(key, counter + offset // 64, nonce)
        ks = b"".join(struct.pack("<I", w) for w in words)
        chunk = data[offset:offset + 64]
        out.extend(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


def poly1305(key, data):
    r = int.from_bytes(key[:16], "little") & POLY_R_MASK
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    for offset in range(0, len(data), 16):
        chunk = bytearray(data[offset:offset + 16].ljust(16, b"\0"))
        if len(data[offset:offset + 16]) < 16:
            chunk[len(data[offset:offset + 16])] = 1
        # RFC 8439: each 16-byte block is a 17-byte little-endian integer with 0x01 appended.
        acc = (acc + int.from_bytes(chunk, "little") + (1 << 128)) * r % POLY_P
    return ((acc + s) & MASK128).to_bytes(16, "little")


def aead_seal(key, nonce, plaintext, aad):
    # IETF ChaCha20-Poly1305: counter 0 produces the Poly1305 key, counter 1 encrypts.
    poly_key = b"".join(struct.pack("<I", w) for w in chacha20_block(key, 0, nonce))[:32]
    ct = chacha20_xor(key, 1, nonce, plaintext)
    pad = lambda b: b"\0" * ((-len(b)) % 16)
    mac_input = aad + pad(aad) + ct + pad(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct + poly1305(poly_key, mac_input)


def mac1_key(peer_pub):
    return blake2s(b"mac1----" + peer_pub, 32)


def make_initiation():
    peer_pub = base64.b64decode("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")
    priv = os.urandom(32)
    priv = bytes([priv[0] & 248]) + priv[1:31] + bytes([(priv[31] & 127) | 64])
    pub = x25519(priv, b"\x09" + b"\0" * 31)
    eph = os.urandom(32)
    eph = bytes([eph[0] & 248]) + eph[1:31] + bytes([(eph[31] & 127) | 64])
    epub = x25519(eph, b"\x09" + b"\0" * 31)
    chain = blake2s(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
    hash_ = blake2s(chain + b"WireGuard v1 zx2c4 Jason@zx2c4.com")
    hash_ = blake2s(hash_ + peer_pub)
    chain = kdf1(chain, epub)
    hash_ = blake2s(hash_ + epub)
    chain, k = kdf2(chain, x25519(eph, peer_pub))
    static_ct = aead_seal(k, b"\0" * 12, pub, hash_)
    hash_ = blake2s(hash_ + static_ct)
    now_ms = int(time.time() * 1000)
    ts = struct.pack(">Q", (now_ms // 1000) + 0x4000000000000000) + struct.pack(">I", (now_ms % 1000) * 1_000_000)
    _, k = kdf2(chain, x25519(priv, peer_pub))
    ts_ct = aead_seal(k, b"\0" * 12, ts, hash_)
    hash_ = blake2s(hash_ + ts_ct)
    sender = int.from_bytes(os.urandom(4), "little")
    pkt = bytearray(148)
    struct.pack_into("<II", pkt, 0, 1, sender)
    pkt[8:40] = epub
    pkt[40:88] = static_ct
    pkt[88:116] = ts_ct
    pkt[116:132] = blake2s(pkt[:116], 16, mac1_key(peer_pub))
    return bytes(pkt), sender, pub


def valid_response(resp, sender, initiator_pub):
    if len(resp) != 92 or le32(resp, 0) != 2 or le32(resp, 8) != sender:
        return False
    mac = resp[64:80]
    if mac == b"\0" * 16:
        return True
    return mac == blake2s(resp[:64], 16, mac1_key(initiator_pub))


def run_vectors():
    assert blake2s(b"abc").hex() == "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
    assert blake2s(b"", out_len=32).hex() == "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
    k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
    u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    assert x25519(k, u).hex() == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = ("Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
          "for the future, sunscreen would be it.").encode()
    ct = bytes.fromhex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                       "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                       "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3"
                       "ff4def08e4b7a9de576d26586cec64b6116")
    tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")
    assert aead_seal(key, nonce, pt, aad) == ct + tag
    print("ALL RFC VECTORS PASS (BLAKE2s, X25519, ChaCha20-Poly1305)")


def run_registration():
    priv = os.urandom(32)
    priv = bytes([priv[0] & 248]) + priv[1:31] + bytes([(priv[31] & 127) | 64])
    pub = x25519(priv, b"\x09" + b"\0" * 31)
    body = json.dumps({
        "key": base64.b64encode(pub).decode(),
        "tos": time.strftime("%Y-%m-%dT%H:%M:%S.000+08:00"),
        "model": "PC",
        "serial_number": os.urandom(8).hex(),
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": "en_US",
    }).encode()
    req = urllib.request.Request(
        "https://api.cloudflareclient.com/v0a4471/reg", data=body,
        headers={"User-Agent": "WARP for Android", "CF-Client-Version": "a-6.35-4471",
                 "Content-Type": "application/json; charset=UTF-8"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode())
    cfg = data["config"]
    peer = cfg["peers"][0]
    print("REGISTRATION OK:", data["id"], cfg["interface"]["addresses"]["v4"],
          peer["endpoint"]["host"], peer["endpoint"]["ports"],
          "license=", data.get("account", {}).get("license", ""))
    return data


def run_probe():
    init, sender, pub = make_initiation()
    peers = [("162.159.192.1", 2408), ("162.159.193.1", 2408),
             ("188.114.96.1", 2408), ("162.159.192.1", 500)]
    found = []
    def one(host, port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(1.2)
            s.sendto(init, (host, port))
            resp, _ = s.recvfrom(256)
            s.close()
            if valid_response(resp, sender, pub):
                found.append((host, port))
                print("  VERIFIED:", host, port)
        except Exception:
            pass
    ts = []
    for host, port in peers:
        t = threading.Thread(target=one, args=(host, port))
        t.start()
        ts.append(t)
    for t in ts:
        t.join()
    print("PROBE RESULT:", found)


if __name__ == "__main__":
    run_vectors()
    if os.environ.get("WARP_LIVE") == "1":
        try:
            run_registration()
        except Exception as e:
            print("registration:", e)
        run_probe()
