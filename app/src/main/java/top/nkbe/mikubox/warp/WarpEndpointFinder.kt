package top.nkbe.mikubox.warp

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.max
import kotlin.random.Random

/**
 * Active WARP endpoint discovery (Throne Scanner::WarpWorker / WarpFinderRun port).
 * Sends a stateless Noise_IK WireGuard handshake initiation to Cloudflare /24 seed
 * ranges and accepts only endpoints that return a valid mac1-authenticated handshake
 * response. No VPN, root, or libcore is required.
 */
data class WarpEndpoint(
    val address: String,
    val port: Int,
    val latencyMs: Long,
    val lossPercent: Int,
) {
    val display: String get() = "$address:$port"
}

object WarpEndpointFinder {

    val DEFAULT_RANGES: List<String> = listOf(
        "162.159.192.0/24",
        "162.159.193.0/24",
        "162.159.195.0/24",
        "188.114.96.0/22",
        "2606:4700:d0::/64",
        "2606:4700:d1::/64",
    )

    val DEFAULT_PORTS: List<Int> = listOf(2408, 500, 1701, 4500)

    val ALL_PORTS: List<Int> = listOf(
        500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946,
        955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1701, 1843, 2371, 2408, 2506, 3138,
        3476, 3581, 3854, 4177, 4198, 4233, 4500, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886,
    )

    private const val MAX_POOLS = 256
    private const val MAX_PER_PREFIX = 64

    private val stopped = AtomicBoolean(false)
    private val openSockets = ConcurrentHashMap.newKeySet<DatagramSocket>()

    @Volatile
    var isRunning: Boolean = false
        private set

    fun stop() {
        stopped.set(true)
        for (socket in openSockets) runCatching { socket.close() }
        openSockets.clear()
    }

    private class Pool(
        val v6: Boolean,
        val v4First: Long,
        val v4Count: Long,
        val v6Net: ByteArray,
        val v6Prefix: Int,
        val port: Int,
    ) {
        val used = HashSet<String>()
        var exhausted = false
    }

    fun find(
        ipList: List<String> = DEFAULT_RANGES,
        ports: List<Int> = DEFAULT_PORTS,
        rounds: Int = 3,
        concurrency: Int = 48,
        timeoutMs: Int = 1200,
        attempts: Int = 2,
        perPoolPerRound: Int = 16,
        junkFallback: Boolean = true,
        onLog: (String) -> Unit = {},
        onProgress: (tested: Int, total: Int, found: Int) -> Unit = { _, _, _ -> },
        onFound: (WarpEndpoint) -> Unit = {},
    ): List<WarpEndpoint> {
        if (isRunning) return emptyList()
        stopped.set(false)
        isRunning = true
        val pools = buildPools(ipList)
        if (pools.isEmpty()) {
            isRunning = false
            onLog("IP 列表为空或格式不正确")
            return emptyList()
        }
        val poolPorts = ports.filter { it in 1..65535 }.distinct().ifEmpty { DEFAULT_PORTS }
        val targets = buildTargets(pools, poolPorts, rounds, perPoolPerRound)
        val total = targets.size
        val tested = AtomicInteger(0)
        val hits = ConcurrentHashMap<String, WarpEndpoint>()
        onLog("开始探测：${pools.size} 个网段 × ${poolPorts.size} 个端口，共 $total 个目标，并发 $concurrency")

        try {
            runPass(targets, concurrency, timeoutMs, attempts, junkMode = false, tested, total, hits, onProgress, onFound)
            if (junkFallback && hits.isEmpty() && !stopped.get()) {
                onLog("普通 WireGuard 无响应，尝试 AmneziaWG junk (Jc=4, 40-70B) 模式")
                runPass(targets, concurrency, timeoutMs, attempts, junkMode = true, tested, total * 2, hits, onProgress, onFound)
            }
            val sorted = hits.values.sortedWith(compareBy<WarpEndpoint> { it.lossPercent }.thenBy { it.latencyMs })
            onLog(if (stopped.get()) "已停止，确认 ${sorted.size} 个可用端点" else "探测完成，确认 ${sorted.size} 个可用端点")
            return sorted
        } finally {
            isRunning = false
        }
    }

    private fun runPass(
        targets: List<Target>,
        concurrency: Int,
        timeoutMs: Int,
        attempts: Int,
        junkMode: Boolean,
        tested: AtomicInteger,
        total: Int,
        hits: ConcurrentHashMap<String, WarpEndpoint>,
        onProgress: (tested: Int, total: Int, found: Int) -> Unit,
        onFound: (WarpEndpoint) -> Unit,
    ) {
        val workers = Executors.newFixedThreadPool(concurrency.coerceIn(1, 128))
        val tasks = targets.map { target -> Callable { probe(target, timeoutMs, attempts, junkMode) } }
        try {
            val futures = tasks.map { workers.submit(it) }
            for (future in futures) {
                val result = runCatching { future.get() }.getOrNull()
                val done = tested.incrementAndGet()
                if (result != null) {
                    val key = "${result.address}:${result.port}"
                    val prev = hits[key]
                    if (prev == null || better(result, prev)) {
                        hits[key] = result
                        onFound(result)
                    }
                }
                if (done % 16 == 0 || done == total) onProgress(done, total, hits.size)
                if (stopped.get()) {
                    futures.forEach { it.cancel(true) }
                    break
                }
            }
        } finally {
            workers.shutdownNow()
            workers.awaitTermination(2, TimeUnit.SECONDS)
            openSockets.forEach { runCatching { it.close() } }
            openSockets.clear()
        }
    }

    private fun better(a: WarpEndpoint, b: WarpEndpoint): Boolean =
        if (a.lossPercent != b.lossPercent) a.lossPercent < b.lossPercent else a.latencyMs < b.latencyMs

    private data class Target(val address: String, val port: Int)

    private fun probe(target: Target, timeoutMs: Int, attempts: Int, junkMode: Boolean): WarpEndpoint? {
        if (stopped.get()) return null
        var answered = 0
        var bestLatency = Long.MAX_VALUE
        val effectiveAttempts = attempts.coerceIn(1, 5)
        val socket = DatagramSocket()
        openSockets.add(socket)
        try {
            socket.soTimeout = timeoutMs.coerceIn(200, 5000)
            repeat(effectiveAttempts) {
                if (stopped.get()) return null
                val initiation = WarpCrypto.buildWarpInitiation()
                val address = InetAddress.getByName(target.address)
                val start = System.nanoTime()
                if (junkMode) {
                    // AmneziaWG Jc=4, Jmin=40, Jmax=70: random junk datagrams precede the initiation.
                    repeat(4) {
                        val junk = ByteArray(40 + Random.nextInt(31))
                        Random.nextBytes(junk)
                        socket.send(DatagramPacket(junk, junk.size, address, target.port))
                    }
                }
                socket.send(DatagramPacket(initiation.packet, initiation.packet.size, address, target.port))
                val buffer = ByteArray(256)
                val packet = DatagramPacket(buffer, buffer.size)
                val maxDatagrams = if (junkMode) 8 else 3
                for (i in 0 until maxDatagrams) {
                    try {
                        socket.receive(packet)
                        val latency = (System.nanoTime() - start) / 1_000_000L
                        val data = packet.data.copyOfRange(packet.offset, packet.offset + packet.length)
                        if (WarpCrypto.isValidWarpResponse(data, initiation)) {
                            answered++
                            if (latency < bestLatency) bestLatency = latency
                            break
                        }
                    } catch (_: java.net.SocketTimeoutException) {
                        // Silent or non-WARP endpoint.
                        break
                    }
                }
            }
        } catch (_: Exception) {
            return null
        } finally {
            openSockets.remove(socket)
            runCatching { socket.close() }
        }
        if (answered == 0) return null
        val loss = (100.0 * (effectiveAttempts - answered) / effectiveAttempts).toInt()
        return WarpEndpoint(target.address, target.port, bestLatency, loss)
    }

    private fun buildPools(lines: List<String>): List<Pool> {
        val pools = ArrayList<Pool>()
        for (raw in lines.map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith('#') }) {
            val token = raw.substringBefore('#').trim()
            val explicitPort = token.substringAfterLast(':', "").takeIf { it.toIntOrNull() in 1..65535 }?.toInt()
            val host = if (explicitPort != null) token.substringBeforeLast(':') else token
            val cidr = if (host.contains('/')) host else host + if (host.contains(':')) "/128" else "/32"
            val slash = cidr.indexOf('/')
            val ipPart = cidr.substring(0, slash)
            val prefix = cidr.substring(slash + 1).toIntOrNull() ?: continue
            val bytes = try {
                InetAddress.getByName(ipPart).address
            } catch (_: Exception) {
                continue
            }
            val port = explicitPort ?: 0
            if (bytes.size == 16) {
                val bits = prefix.coerceIn(0, 128)
                pools.add(Pool(true, 0, 0, maskV6(bytes, bits), bits, port))
                continue
            }
            val bits = prefix.coerceIn(0, 32)
            val mask = if (bits == 0) 0L else (0xFFFFFFFFL shl (32 - bits)) and 0xFFFFFFFFL
            val network = v4ToLong(bytes) and mask
            if (bits > 24) {
                val size = 1L shl (32 - bits)
                pools.add(Pool(false, if (size > 2) network + 1 else network, if (size > 2) size - 2 else size, ByteArray(16), 0, port))
                continue
            }
            val blocks = 1L shl (24 - bits)
            val picked: List<Long> = if (blocks <= MAX_POOLS) {
                (0 until blocks).toList()
            } else {
                val chosen = HashSet<Long>()
                while (chosen.size < MAX_POOLS) chosen.add(Random.nextLong(blocks))
                chosen.sorted()
            }
            for (block in picked) {
                pools.add(Pool(false, network + (block shl 8) + 1, 254, ByteArray(16), 0, port))
            }
        }
        return if (pools.size > MAX_POOLS) pools.shuffled().take(MAX_POOLS) else pools
    }

    private fun buildTargets(pools: List<Pool>, ports: List<Int>, rounds: Int, perPoolPerRound: Int): List<Target> {
        val result = ArrayList<Target>()
        val localPools = pools.map { pool ->
            Pool(pool.v6, pool.v4First, pool.v4Count, pool.v6Net.copyOf(), pool.v6Prefix, pool.port)
        }
        repeat(rounds.coerceIn(1, 10)) {
            for (pool in localPools) {
                if (pool.exhausted) continue
                repeat(perPoolPerRound.coerceIn(1, MAX_PER_PREFIX)) {
                    val address = nextAddress(pool) ?: return@repeat
                    val targetPorts = if (pool.port in 1..65535) listOf(pool.port) else ports
                    for (port in targetPorts) result.add(Target(address, port))
                }
            }
        }
        return result.distinctBy { "${it.address}:${it.port}" }
    }

    private fun nextAddress(pool: Pool): String? {
        if (pool.exhausted) return null
        if (pool.v6 && pool.v6Prefix < 120) {
            val bytes = pool.v6Net.copyOf()
            for (i in 0 until 16) {
                val keep = (pool.v6Prefix - i * 8).coerceIn(0, 8)
                if (keep == 8) continue
                val mask = (0xFF shl (8 - keep)) and 0xFF
                bytes[i] = ((bytes[i].toInt() and mask) or (Random.nextInt(256) and mask.inv() and 0xFF)).toByte()
            }
            val address = formatV6(bytes)
            return address.takeIf { pool.used.add(it) }
        }
        val count = if (pool.v6) 1L shl (128 - pool.v6Prefix) else pool.v4Count
        fun addressAt(offset: Long): String {
            if (!pool.v6) return formatV4(pool.v4First + offset)
            val bytes = pool.v6Net.copyOf()
            bytes[15] = (bytes[15].toInt() or offset.toInt()).toByte()
            return formatV6(bytes)
        }
        if (pool.used.size >= count) {
            pool.exhausted = true
            return null
        }
        repeat(64) {
            val address = addressAt(Random.nextLong(max(1L, count)))
            if (pool.used.add(address)) return address
        }
        for (offset in 0 until count) {
            val address = addressAt(offset)
            if (pool.used.add(address)) return address
        }
        pool.exhausted = true
        return null
    }

    private fun v4ToLong(bytes: ByteArray): Long =
        bytes.fold(0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xFF) }

    private fun formatV4(value: Long): String =
        "${(value ushr 24) and 0xFF}.${(value ushr 16) and 0xFF}.${(value ushr 8) and 0xFF}.${value and 0xFF}"

    private fun maskV6(source: ByteArray, prefix: Int): ByteArray {
        val bytes = source.copyOf()
        for (i in 0 until 16) {
            val keep = (prefix - i * 8).coerceIn(0, 8)
            bytes[i] = (bytes[i].toInt() and (0xFF shl (8 - keep)) and 0xFF).toByte()
        }
        return bytes
    }

    private fun formatV6(bytes: ByteArray): String =
        (0 until 8).joinToString(":") { i ->
            Integer.toHexString(((bytes[2 * i].toInt() and 0xFF) shl 8) or (bytes[2 * i + 1].toInt() and 0xFF))
        }

    fun parseIpList(text: String): List<String> =
        text.lineSequence().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith('#') }.toList()

    fun formatEndpoint(endpoint: WarpEndpoint): String =
        String.format(Locale.US, "%s  %dms  丢包%d%%", endpoint.display, endpoint.latencyMs, endpoint.lossPercent)
}
