package top.nkbe.mikubox.warp

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Cloudflare WARP device registration (POST /v0a4471/reg), ported from Throne's
 * core/internal/warp/{api,register,keygen}.go so MikuBox can mint its own WARP
 * identity without any external core / root / VpnService dependency.
 */
data class WarpIdentity(
    val privateKey: String,
    val publicKey: String,
    val reserved: ByteArray,
    val license: String,
    val deviceId: String,
    val token: String,
    val ipv4: String,
    val ipv6: String,
    val endpointHost: String,
    val endpointPort: Int,
    val peerPublicKey: String = WarpCrypto.WARP_PEER_PUBLIC_KEY,
) {
    val endpoint: String get() = "$endpointHost:$endpointPort"

    fun reservedBase64(): String = WarpCrypto.base64Encode(reserved)

    fun toWireGuardConfig(): String = buildString {
        appendLine("[Interface]")
        appendLine("PrivateKey = $privateKey")
        appendLine(listOfNotNull(ipv4.ifEmpty { null }, ipv6.ifEmpty { null }).joinToString(", ").let { "Address = $it" })
        appendLine("DNS = 1.1.1.1, 2606:4700:4700::1111")
        appendLine("MTU = 1280")
        appendLine("# Reserved = ${reservedBase64()}")
        appendLine("# License = $license")
        appendLine("# DeviceID = $deviceId")
        appendLine()
        appendLine("[Peer]")
        appendLine("PublicKey = $peerPublicKey")
        appendLine("AllowedIPs = 0.0.0.0/0, ::/0")
        appendLine("Endpoint = $endpoint")
        appendLine("PersistentKeepalive = 25")
    }
}

object WarpApi {

    private const val API_VERSION = "v0a4471"
    private const val CLIENT_VERSION = "a-6.35-4471"
    private const val USER_AGENT = "WARP for Android"
    private const val DEFAULT_ENDPOINT_HOST = "engage.cloudflareclient.com"
    private const val DEFAULT_ENDPOINT_PORT = 2408
    private const val TIMEOUT_MS = 10_000

    private val API_HOSTS = listOf("api.cloudflareclient.com", "api.devices.cloudflare.com")

    fun generateIdentity(onLog: (String) -> Unit = {}): WarpIdentity {
        val (privateKey, publicKey) = WarpCrypto.generateKeyPair()
        onLog("已生成本地 Curve25519 密钥对")

        val tos = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSXXX", Locale.US).apply {
            timeZone = TimeZone.getDefault()
        }.format(Date())
        val serialBytes = ByteArray(8)
        java.security.SecureRandom().nextBytes(serialBytes)
        val serial = WarpCrypto.hexEncode(serialBytes)

        val body = buildString {
            append('{')
            append("\"key\":").append(WarpJson.quote(publicKey)).append(',')
            append("\"tos\":").append(WarpJson.quote(tos)).append(',')
            append("\"model\":").append(WarpJson.quote("PC")).append(',')
            append("\"serial_number\":").append(WarpJson.quote(serial)).append(',')
            append("\"key_type\":").append(WarpJson.quote("curve25519")).append(',')
            append("\"tunnel_type\":").append(WarpJson.quote("wireguard")).append(',')
            append("\"locale\":").append(WarpJson.quote("en_US"))
            append('}')
        }

        var lastError: Exception? = null
        for (host in API_HOSTS) {
            onLog("正在向 $host 注册 WARP 身份…")
            try {
                val response = post("$host/$API_VERSION/reg", body)
                return parseIdentity(response, privateKey, publicKey).also {
                    onLog("注册成功：$it")
                }
            } catch (e: RegistrationRejectedException) {
                throw e
            } catch (e: IOException) {
                lastError = e
                onLog("连接 $host 失败：${e.message}")
            } catch (e: Exception) {
                throw e
            }
        }
        throw IOException("连接所有 WARP 注册接口失败：${lastError?.message}", lastError)
    }

    private class RegistrationRejectedException(message: String) : Exception(message)

    private fun post(path: String, body: String): String {
        val conn = URL("https://$path").openConnection() as HttpURLConnection
        conn.requestMethod = "POST"
        conn.connectTimeout = TIMEOUT_MS
        conn.readTimeout = TIMEOUT_MS
        conn.instanceFollowRedirects = true
        conn.setRequestProperty("User-Agent", USER_AGENT)
        conn.setRequestProperty("CF-Client-Version", CLIENT_VERSION)
        conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8")
        conn.doOutput = true
        try {
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.use { readAll(it) }.orEmpty()
            if (code == 429) throw RegistrationRejectedException("WARP 注册接口返回 429：请求过于频繁，请稍后重试")
            if (code !in 200..299) throw RegistrationRejectedException("WARP 注册接口返回 HTTP $code：$text")
            return text
        } finally {
            conn.disconnect()
        }
    }

    private fun readAll(input: java.io.InputStream): String =
        ByteArrayOutputStream().use { out ->
            val buf = ByteArray(4096)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
            }
            out.toString("UTF-8")
        }

    @Suppress("UNCHECKED_CAST")
    private fun parseIdentity(json: String, privateKey: String, publicKey: String): WarpIdentity {
        val root = WarpJson.parse(json) as? Map<*, *> ?: throw IOException("注册响应不是 JSON 对象")
        val config = WarpJson.obj(root, "config")
        val peer = WarpJson.array(WarpJson.obj(config, "peers"), "peers").firstOrNull() as? Map<*, *>
        val endpoint = WarpJson.obj(peer, "endpoint")
        val addresses = WarpJson.obj(WarpJson.obj(config, "interface"), "addresses")

        val id = WarpJson.string(root, "id")
        val token = WarpJson.string(root, "token")
        val peerPublicKey = WarpJson.string(peer, "public_key")
        val ipv4 = WarpJson.string(addresses, "v4")
        val ipv6 = WarpJson.string(addresses, "v6")
        if (id.isEmpty() || token.isEmpty() || peerPublicKey.isEmpty() || (ipv4.isEmpty() && ipv6.isEmpty())) {
            throw IOException("注册响应缺少必要字段：$json")
        }

        val reserved = WarpCrypto.base64Decode(WarpJson.string(WarpJson.obj(config, "client_id")))
            .takeIf { it.size == 3 } ?: WarpCrypto.randomReserved()
        val hostAndPort = WarpJson.string(endpoint, "host")
        val host = hostAndPort.substringBeforeLast(':')
            .ifEmpty { DEFAULT_ENDPOINT_HOST }
            .trim('[', ']')
        val ports = WarpJson.array(endpoint, "ports")
        val port = WarpJson.string(endpoint, "port").toIntOrNull()
            ?: (ports.firstOrNull() as? Double)?.toInt()
            ?: hostAndPort.substringAfterLast(':', "").toIntOrNull()
            ?: DEFAULT_ENDPOINT_PORT
        val license = WarpJson.string(WarpJson.obj(root, "account"), "license")

        return WarpIdentity(
            privateKey = privateKey,
            publicKey = publicKey,
            reserved = reserved,
            license = license,
            deviceId = id,
            token = token,
            ipv4 = ipv4,
            ipv6 = ipv6,
            endpointHost = host,
            endpointPort = port,
            peerPublicKey = peerPublicKey,
        )
    }
}

/** Minimal JSON parser so WARP code has zero Android/framework-specific dependencies. */
object WarpJson {

    fun parse(text: String): Any? {
        var pos = 0
        fun skip() {
            while (pos < text.length && text[pos] in " \t\r\n") pos++
        }
        fun fail(): Nothing = throw IOException("Invalid JSON at offset $pos")
        fun parseString(): String {
            if (pos >= text.length || text[pos] != '"') fail()
            pos++
            val sb = StringBuilder()
            while (pos < text.length) {
                val c = text[pos++]
                if (c == '"') return sb.toString()
                if (c == '\\') {
                    if (pos >= text.length) fail()
                    when (val esc = text[pos++]) {
                        '"' -> sb.append('"')
                        '\\' -> sb.append('\\')
                        '/' -> sb.append('/')
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000c')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (pos + 4 > text.length) fail()
                            sb.append(text.substring(pos, pos + 4).toInt(16).toChar())
                            pos += 4
                        }
                        else -> fail()
                    }
                } else {
                    sb.append(c)
                }
            }
            fail()
        }
        fun parseValue(): Any? {
            skip()
            if (pos >= text.length) fail()
            return when (text[pos]) {
                '{' -> {
                    pos++
                    val map = LinkedHashMap<String, Any?>()
                    skip()
                    if (pos < text.length && text[pos] == '}') {
                        pos++
                        return map
                    }
                    while (true) {
                        skip()
                        val key = parseString()
                        skip()
                        if (pos >= text.length || text[pos] != ':') fail()
                        pos++
                        map[key] = parseValue()
                        skip()
                        if (pos >= text.length) fail()
                        when (text[pos++]) {
                            ',' -> continue
                            '}' -> return map
                            else -> fail()
                        }
                    }
                }
                '[' -> {
                    pos++
                    val list = ArrayList<Any?>()
                    skip()
                    if (pos < text.length && text[pos] == ']') {
                        pos++
                        return list
                    }
                    while (true) {
                        list.add(parseValue())
                        skip()
                        if (pos >= text.length) fail()
                        when (text[pos++]) {
                            ',' -> continue
                            ']' -> return list
                            else -> fail()
                        }
                    }
                }
                '"' -> parseString()
                't' -> {
                    if (text.startsWith("true", pos)) { pos += 4; true } else fail()
                }
                'f' -> {
                    if (text.startsWith("false", pos)) { pos += 5; false } else fail()
                }
                'n' -> {
                    if (text.startsWith("null", pos)) { pos += 4; null } else fail()
                }
                else -> {
                    val start = pos
                    while (pos < text.length && (text[pos] in "0123456789+-.eE")) pos++
                    if (pos == start) fail()
                    text.substring(start, pos).toDoubleOrNull() ?: fail()
                }
            }
        }
        return parseValue().also { skip() }
    }

    fun quote(value: String): String = buildString {
        append('"')
        for (ch in value) {
            when (ch) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (ch < ' ') append("\\u%04x".format(Locale.US, ch.code)) else append(ch)
            }
        }
        append('"')
    }

    @Suppress("UNCHECKED_CAST")
    fun obj(parent: Map<*, *>?, key: String): Map<*, *> =
        (parent?.get(key) as? Map<*, *>) ?: emptyMap<Any, Any>()

    @Suppress("UNCHECKED_CAST")
    fun array(parent: Map<*, *>?, key: String): List<*> =
        parent?.get(key) as? List<*> ?: emptyList<Any>()

    fun string(parent: Map<*, *>?, key: String): String =
        (parent?.get(key) as? String) ?: ""
}
