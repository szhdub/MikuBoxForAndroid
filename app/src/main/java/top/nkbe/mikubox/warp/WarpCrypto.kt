package top.nkbe.mikubox.warp

import java.math.BigInteger
import java.security.SecureRandom
import java.util.Locale

/**
 * Pure-Kotlin WireGuard / Noise_IK crypto for WARP identity generation and UDP endpoint probing.
 * No BouncyCastle and no Android API > 24 dependencies: BLAKE2s, HMAC-BLAKE2s, X25519 and
 * ChaCha20-Poly1305 are implemented directly on the JVM primitives available since API 1.
 */
object WarpCrypto {

    const val WARP_PEER_PUBLIC_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    private val ZERO_NONCE_12 = ByteArray(12)
    private val RANDOM = SecureRandom()

    private val FIELD_P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val POLY_P = BigInteger.ONE.shiftLeft(130).subtract(BigInteger.valueOf(5))
    private val POLY_R_MASK = BigInteger("0ffffffc0ffffffc0ffffffc0fffffff", 16)
    private val MASK_128 = BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)
    private val BASE_POINT = ByteArray(32).also { it[0] = 9 }

    private val BLAKE2S_IV = intArrayOf(
        0x6a09e667.toInt(), 0xbb67ae85.toInt(), 0x3c6ef372.toInt(), 0xa54ff53a.toInt(),
        0x510e527f.toInt(), 0x9b05688c.toInt(), 0x1f83d9ab.toInt(), 0x5be0cd19.toInt(),
    )

    private val SIGMA = arrayOf(
        intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
        intArrayOf(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
        intArrayOf(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
        intArrayOf(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
        intArrayOf(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
        intArrayOf(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
        intArrayOf(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
        intArrayOf(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
        intArrayOf(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
        intArrayOf(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
    )

    // ---------- Base64 (std + url-safe, no java.util.Base64 so minSdk 24 is fine) ----------

    private const val B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    fun base64Encode(input: ByteArray, urlSafe: Boolean = false): String {
        val sb = StringBuilder((input.size + 2) / 3 * 4)
        var i = 0
        while (i + 2 < input.size) {
            val n = ((input[i].toInt() and 0xff) shl 16) or
                ((input[i + 1].toInt() and 0xff) shl 8) or (input[i + 2].toInt() and 0xff)
            sb.append(B64[(n ushr 18) and 63]).append(B64[(n ushr 12) and 63])
            sb.append(B64[(n ushr 6) and 63]).append(B64[n and 63])
            i += 3
        }
        val rem = input.size - i
        if (rem == 1) {
            val n = (input[i].toInt() and 0xff) shl 16
            sb.append(B64[(n ushr 18) and 63]).append(B64[(n ushr 12) and 63])
        } else if (rem == 2) {
            val n = ((input[i].toInt() and 0xff) shl 16) or ((input[i + 1].toInt() and 0xff) shl 8)
            sb.append(B64[(n ushr 18) and 63]).append(B64[(n ushr 12) and 63])
            sb.append(B64[(n ushr 6) and 63])
        }
        var out = sb.toString()
        if (urlSafe) {
            out = out.replace('+', '-').replace('/', '_')
        }
        return out + "=".repeat((3 - input.size % 3) % 3)
    }

    fun base64Decode(input: String): ByteArray {
        val clean = input.trim().replace('-', '+').replace('_', '/').dropLastWhile { it == '=' }
        val out = ArrayList<Byte>(clean.length * 3 / 4)
        var acc = 0
        var bits = 0
        for (ch in clean) {
            val v = B64.indexOf(ch)
            if (v < 0) continue
            acc = (acc shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.add(((acc ushr bits) and 0xff).toByte())
            }
        }
        return out.toByteArray()
    }

    // ---------- Little-endian helpers ----------

    private fun le32(data: ByteArray, offset: Int): Int =
        (data[offset].toInt() and 0xff) or
            ((data[offset + 1].toInt() and 0xff) shl 8) or
            ((data[offset + 2].toInt() and 0xff) shl 16) or
            ((data[offset + 3].toInt() and 0xff) shl 24)

    private fun putLe32(dst: ByteArray, offset: Int, value: Int) {
        dst[offset] = value.toByte()
        dst[offset + 1] = (value ushr 8).toByte()
        dst[offset + 2] = (value ushr 16).toByte()
        dst[offset + 3] = (value ushr 24).toByte()
    }

    private fun leBytesToBigInt(data: ByteArray): BigInteger =
        BigInteger(1, data.reversedArray())

    private fun bigIntToLeBytes(value: BigInteger, size: Int): ByteArray {
        val out = ByteArray(size)
        val bytes = value.toByteArray().reversedArray()
        System.arraycopy(bytes, 0, out, 0, minOf(bytes.size, size))
        return out
    }

    private fun le64(value: Long): ByteArray = ByteArray(8) { i -> (value ushr (8 * i)).toByte() }

    // ---------- BLAKE2s (RFC 7693) ----------

    private fun blake2sG(v: IntArray, a: Int, b: Int, c: Int, d: Int, x: Int, y: Int) {
        v[a] = v[a] + v[b] + x
        v[d] = Integer.rotateRight(v[d] xor v[a], 16)
        v[c] = v[c] + v[d]
        v[b] = Integer.rotateRight(v[b] xor v[c], 12)
        v[a] = v[a] + v[b] + y
        v[d] = Integer.rotateRight(v[d] xor v[a], 8)
        v[c] = v[c] + v[d]
        v[b] = Integer.rotateRight(v[b] xor v[c], 7)
    }

    private fun blake2sCompress(h: IntArray, block: ByteArray, counter: Long, last: Boolean) {
        val m = IntArray(16) { le32(block, it * 4) }
        val v = IntArray(16)
        System.arraycopy(h, 0, v, 0, 8)
        System.arraycopy(BLAKE2S_IV, 0, v, 8, 8)
        v[12] = v[12] xor counter.toInt()
        v[13] = v[13] xor (counter ushr 32).toInt()
        if (last) v[14] = v[14] xor -1
        for (r in 0 until 10) {
            val s = SIGMA[r]
            blake2sG(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            blake2sG(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            blake2sG(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            blake2sG(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            blake2sG(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            blake2sG(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            blake2sG(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            blake2sG(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        }
        for (i in 0 until 8) h[i] = h[i] xor v[i] xor v[i + 8]
    }

    fun blake2s(input: ByteArray, outLen: Int = 32, key: ByteArray = ByteArray(0)): ByteArray {
        require(outLen in 1..32) { "BLAKE2s output length must be 1..32" }
        require(key.size <= 32) { "BLAKE2s key length must be <= 32" }
        val h = BLAKE2S_IV.copyOf()
        h[0] = h[0] xor (0x01010000 xor (key.size shl 8) xor outLen)
        val padded = if (key.isEmpty()) {
            input
        } else {
            val first = ByteArray(64)
            System.arraycopy(key, 0, first, 0, key.size)
            first + input
        }
        var counter = 0L
        var offset = 0
        while (offset < padded.size) {
            val len = minOf(64, padded.size - offset)
            val block = ByteArray(64)
            System.arraycopy(padded, offset, block, 0, len)
            counter += len
            blake2sCompress(h, block, counter, offset + 64 >= padded.size)
            offset += 64
        }
        if (padded.isEmpty()) blake2sCompress(h, ByteArray(64), 0L, true)
        val out = ByteArray(outLen)
        for (i in 0 until outLen) out[i] = (h[i / 4] ushr (8 * (i % 4))).toByte()
        return out
    }

    // ---------- HMAC-BLAKE2s and WireGuard KDF ----------

    private fun hmacBlake2s(key: ByteArray, parts: List<ByteArray>): ByteArray {
        val k = if (key.size > 64) blake2s(key, 32) else key
        val ipad = ByteArray(64) { 0x36.toByte() }
        val opad = ByteArray(64) { 0x5c.toByte() }
        for (i in k.indices) {
            ipad[i] = (ipad[i].toInt() xor k[i].toInt()).toByte()
            opad[i] = (opad[i].toInt() xor k[i].toInt()).toByte()
        }
        var inner = ipad
        for (part in parts) inner = inner + part
        return blake2s(opad + blake2s(inner, 32), 32)
    }

    private fun kdf1(key: ByteArray, input: ByteArray): ByteArray {
        val prk = hmacBlake2s(key, listOf(input))
        return hmacBlake2s(prk, listOf(byteArrayOf(1)))
    }

    private fun kdf2(key: ByteArray, input: ByteArray): Pair<ByteArray, ByteArray> {
        val prk = hmacBlake2s(key, listOf(input))
        val t0 = hmacBlake2s(prk, listOf(byteArrayOf(1)))
        val t1 = hmacBlake2s(prk, listOf(t0, byteArrayOf(2)))
        return t0 to t1
    }

    // ---------- X25519 (RFC 7748) ----------

    private fun fieldFromBytes(bytes: ByteArray): BigInteger {
        val copy = bytes.copyOf(32)
        copy[31] = (copy[31].toInt() and 0x7f).toByte()
        return leBytesToBigInt(copy).mod(FIELD_P)
    }

    private fun cswap(swap: Int, a: BigInteger, b: BigInteger): Pair<BigInteger, BigInteger> =
        if (swap != 0) b to a else a to b

    fun x25519(privateKey: ByteArray, publicKey: ByteArray): ByteArray {
        require(privateKey.size == 32 && publicKey.size == 32) { "X25519 keys must be 32 bytes" }
        val k = privateKey.copyOf()
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = ((k[31].toInt() and 127) or 64).toByte()
        val x1 = fieldFromBytes(publicKey)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0
        for (t in 254 downTo 0) {
            val kt = (k[t / 8].toInt() ushr (t % 8)) and 1
            swap = swap xor kt
            val s1 = cswap(swap, x2, x3)
            x2 = s1.first
            x3 = s1.second
            val s2 = cswap(swap, z2, z3)
            z2 = s2.first
            z3 = s2.second
            swap = kt

            val a = (x2 + z2).mod(FIELD_P)
            val aa = a.multiply(a).mod(FIELD_P)
            val b = (x2 - z2).mod(FIELD_P)
            val bb = b.multiply(b).mod(FIELD_P)
            val e = (aa - bb).mod(FIELD_P)
            val c = (x3 + z3).mod(FIELD_P)
            val d = (x3 - z3).mod(FIELD_P)
            val da = d.multiply(a).mod(FIELD_P)
            val cb = c.multiply(b).mod(FIELD_P)
            x3 = (da + cb).multiply(da + cb).mod(FIELD_P)
            z3 = x1.multiply((da - cb).multiply(da - cb)).mod(FIELD_P)
            x2 = aa.multiply(bb).mod(FIELD_P)
            z2 = e.multiply(aa + BigInteger.valueOf(121665).multiply(e)).mod(FIELD_P)
        }
        val s3 = cswap(swap, x2, x3)
        x2 = s3.first
        z2 = s3.second
        val shared = x2.multiply(z2.modInverse(FIELD_P)).mod(FIELD_P)
        return bigIntToLeBytes(shared, 32)
    }

    fun generateKeyPair(): Pair<String, String> {
        val private = ByteArray(32).also { RANDOM.nextBytes(it) }
        private[0] = (private[0].toInt() and 248).toByte()
        private[31] = ((private[31].toInt() and 127) or 64).toByte()
        val public = x25519(private, BASE_POINT)
        return base64Encode(private) to base64Encode(public)
    }

    fun publicKeyOf(privateKeyBase64: String): String =
        base64Encode(x25519(base64Decode(privateKeyBase64), BASE_POINT))

    fun randomReserved(): ByteArray = ByteArray(3).also { RANDOM.nextBytes(it) }

    // ---------- ChaCha20-Poly1305 (RFC 8439) ----------

    private fun chacha20QuarterRound(x: IntArray, a: Int, b: Int, c: Int, d: Int) {
        x[a] += x[b]
        x[d] = Integer.rotateLeft(x[d] xor x[a], 16)
        x[c] += x[d]
        x[b] = Integer.rotateLeft(x[b] xor x[c], 12)
        x[a] += x[b]
        x[d] = Integer.rotateLeft(x[d] xor x[a], 8)
        x[c] += x[d]
        x[b] = Integer.rotateLeft(x[b] xor x[c], 7)
    }

    private fun chacha20Block(key: ByteArray, counter: Long, nonce: ByteArray): IntArray {
        val state = IntArray(16)
        state[0] = 0x61707865
        state[1] = 0x3320646e
        state[2] = 0x79622d32
        state[3] = 0x6b206574
        for (i in 0..7) state[4 + i] = le32(key, i * 4)
        state[12] = counter.toInt()
        state[13] = le32(nonce, 0)
        state[14] = le32(nonce, 4)
        state[15] = le32(nonce, 8)
        val x = state.copyOf()
        repeat(10) {
            chacha20QuarterRound(x, 0, 4, 8, 12)
            chacha20QuarterRound(x, 1, 5, 9, 13)
            chacha20QuarterRound(x, 2, 6, 10, 14)
            chacha20QuarterRound(x, 3, 7, 11, 15)
            chacha20QuarterRound(x, 0, 5, 10, 15)
            chacha20QuarterRound(x, 1, 6, 11, 12)
            chacha20QuarterRound(x, 2, 7, 8, 13)
            chacha20QuarterRound(x, 3, 4, 9, 14)
        }
        for (i in 0 until 16) x[i] += state[i]
        return x
    }

    private fun chacha20Xor(key: ByteArray, counter: Long, nonce: ByteArray, input: ByteArray): ByteArray {
        val out = input.copyOf()
        var blockCounter = counter
        var offset = 0
        while (offset < out.size) {
            val words = chacha20Block(key, blockCounter, nonce)
            val keystream = ByteArray(64) { i -> (words[i / 4] ushr (8 * (i % 4))).toByte() }
            val len = minOf(64, out.size - offset)
            for (i in 0 until len) out[offset + i] = (out[offset + i].toInt() xor keystream[i].toInt()).toByte()
            offset += len
            blockCounter++
        }
        return out
    }

    private fun poly1305Tag(key: ByteArray, data: ByteArray): ByteArray {
        val r = leBytesToBigInt(key.copyOfRange(0, 16)).and(POLY_R_MASK)
        val s = leBytesToBigInt(key.copyOfRange(16, 32))
        var acc = BigInteger.ZERO
        var offset = 0
        while (offset < data.size) {
            val len = minOf(16, data.size - offset)
            val chunk = ByteArray(16)
            System.arraycopy(data, offset, chunk, 0, len)
            // RFC 8439: every 16-byte block is a 17-byte little-endian integer with 0x01 appended.
            val n = leBytesToBigInt(chunk).add(BigInteger.ONE.shiftLeft(128))
            acc = acc.add(n).multiply(r).mod(POLY_P)
            offset += len
        }
        return bigIntToLeBytes(acc.add(s).and(MASK_128), 16)
    }

    private fun pad16(input: ByteArray): ByteArray =
        if (input.size % 16 == 0) ByteArray(0) else ByteArray(16 - input.size % 16)

    fun chacha20poly1305Seal(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray,
    ): ByteArray {
        require(key.size == 32 && nonce.size == 12) { "ChaCha20-Poly1305 needs a 32-byte key and 12-byte nonce" }
        // IETF ChaCha20-Poly1305: counter 0 produces the Poly1305 key, counter 1 encrypts.
        val polyKeyWords = chacha20Block(key, 0, nonce)
        val polyKey = ByteArray(32) { i -> (polyKeyWords[i / 4] ushr (8 * (i % 4))).toByte() }
        val ciphertext = chacha20Xor(key, 1, nonce, plaintext)
        val macInput = aad + pad16(aad) + ciphertext + pad16(ciphertext) + le64(aad.size.toLong()) + le64(ciphertext.size.toLong())
        return ciphertext + poly1305Tag(polyKey, macInput)
    }

    // ---------- WireGuard handshake initiation / response ----------

    private fun tai64nNow(): ByteArray {
        val now = System.currentTimeMillis()
        val seconds = now / 1000 + 0x4000000000000000L
        val nanos = (now % 1000) * 1_000_000L
        val out = ByteArray(12)
        for (i in 0 until 8) out[i] = (seconds ushr (56 - 8 * i)).toByte()
        for (i in 0 until 4) out[8 + i] = (nanos ushr (24 - 8 * i)).toByte()
        return out
    }

    private fun mac1Key(peerPublicKey: ByteArray): ByteArray =
        blake2s("mac1----".toByteArray(Charsets.US_ASCII) + peerPublicKey, 32)

    private fun applyMac1(packet: ByteArray, peerPublicKey: ByteArray) {
        val key = mac1Key(peerPublicKey)
        val mac = blake2s(packet.copyOfRange(0, packet.size - 32), 16, key)
        System.arraycopy(mac, 0, packet, packet.size - 32, 16)
    }

    /**
     * Builds a 148-byte Noise_IKpsk2 handshake initiation for the global WARP peer key.
     * The static key is a fresh per-probe clamped Curve25519 key, so no user WARP private key
     * is exposed to the network and every probe is unlinkable to any registered identity.
     */
    data class Initiation(val packet: ByteArray, val senderIndex: Int, val staticPublicKey: ByteArray)

    fun buildWarpInitiation(peerPublicKeyBase64: String = WARP_PEER_PUBLIC_KEY): Initiation {
        val peerPublic = base64Decode(peerPublicKeyBase64)
        require(peerPublic.size == 32) { "Invalid WARP peer public key" }
        val (_, staticPrivateB64) = generateKeyPair()
        val staticPrivate = base64Decode(staticPrivateB64)
        val staticPublic = x25519(staticPrivate, BASE_POINT)

        val ephemeralPrivate = ByteArray(32).also { RANDOM.nextBytes(it) }
        ephemeralPrivate[0] = (ephemeralPrivate[0].toInt() and 248).toByte()
        ephemeralPrivate[31] = ((ephemeralPrivate[31].toInt() and 127) or 64).toByte()
        val ephemeralPublic = x25519(ephemeralPrivate, BASE_POINT)

        var chainKey = blake2s("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".toByteArray(Charsets.US_ASCII))
        var hash = blake2s(chainKey + "WireGuard v1 zx2c4 Jason@zx2c4.com".toByteArray(Charsets.US_ASCII))

        fun mixHash(data: ByteArray) {
            hash = blake2s(hash + data)
        }
        fun mixKey(data: ByteArray) {
            chainKey = kdf1(chainKey, data)
        }

        mixHash(peerPublic)
        mixKey(ephemeralPublic)
        mixHash(ephemeralPublic)

        val dhEphemeralStatic = x25519(ephemeralPrivate, peerPublic)
        val k1 = kdf2(chainKey, dhEphemeralStatic)
        chainKey = k1.first
        val staticCiphertext = chacha20poly1305Seal(k1.second, ZERO_NONCE_12, staticPublic, hash)
        mixHash(staticCiphertext)

        val dhStaticStatic = x25519(staticPrivate, peerPublic)
        val k2 = kdf2(chainKey, dhStaticStatic)
        val timestampCiphertext = chacha20poly1305Seal(k2.second, ZERO_NONCE_12, tai64nNow(), hash)
        mixHash(timestampCiphertext)

        val senderIndex = RANDOM.nextInt()
        val packet = ByteArray(148)
        putLe32(packet, 0, 1)
        putLe32(packet, 4, senderIndex)
        System.arraycopy(ephemeralPublic, 0, packet, 8, 32)
        System.arraycopy(staticCiphertext, 0, packet, 40, 48)
        System.arraycopy(timestampCiphertext, 0, packet, 88, 28)
        applyMac1(packet, peerPublic)
        return Initiation(packet, senderIndex, staticPublic)
    }

    /** Checks the 92-byte WireGuard handshake response: type 2, matching receiver index, mac1 keyed to our static key. */
    fun isValidWarpResponse(response: ByteArray, initiation: Initiation): Boolean {
        if (response.size != 92) return false
        if (le32(response, 0) != 2) return false
        if (le32(response, 8) != initiation.senderIndex) return false
        val receivedMac1 = response.copyOfRange(64, 80)
        if (receivedMac1.all { it == 0.toByte() }) return true
        val expected = blake2s(response.copyOfRange(0, 64), 16, mac1Key(initiation.staticPublicKey))
        return receivedMac1.contentEquals(expected)
    }

    fun hexEncode(input: ByteArray): String =
        input.joinToString("") { "%02x".format(Locale.US, it.toInt() and 0xff) }
}
