package com.freedom.network

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.net.URLDecoder
import java.security.SecureRandom
import java.util.Locale

/**
 * Freedom Cloud transport layer on top of Xray-core (MPL-2.0).
 *
 * The control panel hands every Pro/Max device its own credentials as share links
 * (`xray_uris` in the provision ticket): VLESS + REALITY + Vision on 443, VLESS + XHTTP and
 * Trojan over WebSocket behind nginx, and Hysteria2 over QUIC when the server has it.
 *
 * At tunnel start the app runs Xray in-process (gomobile `fxcore.aar`), with one SOCKS5
 * inbound on 127.0.0.1 guarded by a random user and password, and every link as an outbound
 * behind one balancer. Xray's observatory keeps probing the links and sends traffic through the
 * fastest one that works. The Rust TUN engine then uses `socks5://user:pass@127.0.0.1:port` as
 * its relay, exactly as it does for a custom SOCKS5 relay (TCP CONNECT and UDP ASSOCIATE).
 *
 * If the aar is missing, no links were provisioned, Xray fails to start, or the first health
 * probe fails, nothing changes: the app keeps the original `freedom://` route.
 *
 * The bridge is reached by reflection so the app still compiles and runs before the aar is in
 * `app/libs`; the build thread adds the aar (see Docs/Xray_Transport.md).
 */
object XrayEngine {
    private const val TAG = "XrayEngine"
    private const val BRIDGE_CLASS = "fxcore.Fxcore"
    private const val PROTECTOR_CLASS = "fxcore.Protector"
    private const val PROBE_HOST = "www.gstatic.com"
    private const val PROBE_TIMEOUT_MS = 7000

    // Spelled out instead of geoip:private so the core needs no geoip.dat on the device.
    private val PRIVATE_NETS = listOf(
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
    )

    private val lock = Any()
    private val random = SecureRandom()

    /** Local relay URI while Xray runs and passed its first probe; null otherwise. */
    @Volatile
    private var localRelayUri: String? = null

    @Volatile
    private var runningFor: List<String> = emptyList()

    // After a failed start or probe, wait before trying the same links again, so frequent live
    // setting updates don't each pay for a full probe.
    private var failedFor: List<String> = emptyList()
    private var failedAt: Long = 0L
    // A quick off-and-on must be able to try again; this only stops a tight loop of failures.
    private const val RETRY_AFTER_MS = 5_000L

    /** Raised by [cancel]: a start that sees it change stops at its next step. */
    private val epoch = java.util.concurrent.atomic.AtomicInteger(0)

    /** Calls off a start in progress without waiting for it (the turn-off button must never wait). */
    fun cancel() {
        epoch.incrementAndGet()
    }

    /** Last state, for logs and the route label. */
    @Volatile
    var lastStatus: String = "idle"
        private set

    private val bridge: Class<*>? by lazy { runCatching { Class.forName(BRIDGE_CLASS) }.getOrNull() }

    fun isBundled(): Boolean = bridge != null

    fun version(): String = runCatching {
        bridge?.getMethod("version")?.invoke(null) as? String
    }.getOrNull().orEmpty()

    /**
     * Starts Xray for the provisioned links and returns the local SOCKS5 relay URI when the
     * first probe through it succeeds. Blocking (up to ~10 s); call it off the main thread.
     *
     * @param protect VpnService.protect(fd) when the app could not exclude itself from the VPN,
     *   or null when it is self-excluded.
     */
    fun prepare(
        context: Context,
        uris: List<String>,
        protect: ((Int) -> Boolean)?,
        guard: NetProbe.Guard? = null,
    ): String? {
        val clean = uris.map { it.trim() }.filter { it.isNotEmpty() }
        val my = epoch.get()
        synchronized(lock) {
            if (epoch.get() != my) {
                lastStatus = "called off"
                return null
            }
            if (clean.isEmpty()) {
                stopLocked()
                lastStatus = "no links"
                return null
            }
            val cls = bridge
            if (cls == null) {
                lastStatus = "core not bundled"
                return null
            }
            val existing = localRelayUri
            if (existing != null && runningFor == clean && isRunningLocked(cls)) return existing
            stopLocked()
            val now = android.os.SystemClock.elapsedRealtime()
            if (failedFor == clean && now - failedAt < RETRY_AFTER_MS) return null
            failedFor = clean
            failedAt = now

            val startedAt = now
            attempts++
            // Look at the network first, then keep and order the routes it can carry.
            val links = NetProbe.parseLinks(clean)
            val net = cachedProbe(context, clean, links, guard)
            CrashLogger.log(TAG, "adım: ağ kontrolü ${android.os.SystemClock.elapsedRealtime() - startedAt} ms")
            if (epoch.get() != my) {
                failedFor = emptyList()
                lastStatus = "called off"
                return null
            }
            lastProbe = net
            val outbounds = ArrayList<JSONObject>()
            for (p in net.plan) {
                CrashLogger.log(TAG, "yol ${p.link.name}: ${if (p.kept) "kullanılacak" else "atlandı"} (${p.reason})")
                if (!p.kept) continue
                val o = parseShareUri(p.link.uri, "p${p.link.index}") ?: continue
                if (net.intercepted) NetProbe.applyShield(o, net.pins)
                if (net.helloBlocked) NetProbe.applyFragment(o)
                outbounds.add(o)
            }
            CrashLogger.log(
                TAG,
                "ağ: DNS ${if (net.dnsPoisoned) "değiştiriliyor" else "temiz"}, HTTPS ${if (net.intercepted) "açılıyor (${net.tls?.issuer})" else "temiz"}, " +
                    "UDP ${net.udpOk}, REALITY ${net.realityOk}, ad engeli ${net.helloBlocked}, açık port ${net.ports.count { it.ok }}/${net.ports.size}",
            )
            firstRoute = net.plan.firstOrNull { it.kept }?.link?.name.orEmpty()
            if (outbounds.isEmpty()) {
                lastStatus = if (net.intercepted) "network inspects HTTPS, no shielded route" else "no usable links"
                lastConnectMs = (android.os.SystemClock.elapsedRealtime() - startedAt).toInt()
                return null
            }
            val port = freeLoopbackPort() ?: run {
                lastStatus = "no free port"
                return null
            }
            val user = randomToken(12)
            val pass = randomToken(24)
            val config = buildClientConfig(outbounds, port, user, pass)
            val started = runCatching {
                val protectorIface = Class.forName(PROTECTOR_CLASS)
                val protector = if (protect == null) {
                    null
                } else {
                    java.lang.reflect.Proxy.newProxyInstance(
                        protectorIface.classLoader,
                        arrayOf(protectorIface),
                    ) { _, method, args ->
                        when (method.name) {
                            "protect" -> {
                                val fd = (args?.getOrNull(0) as? Number)?.toInt() ?: -1
                                fd >= 0 && runCatching { protect(fd) }.getOrDefault(false)
                            }
                            "hashCode" -> System.identityHashCode(this)
                            "equals" -> false
                            "toString" -> "FreedomProtector"
                            else -> null
                        }
                    }
                }
                cls.getMethod("start", String::class.java, String::class.java, protectorIface)
                    .invoke(null, config, context.filesDir.absolutePath, protector)
                true
            }.getOrElse { e ->
                val cause = (e as? java.lang.reflect.InvocationTargetException)?.targetException ?: e
                CrashLogger.log(TAG, "Xray başlatılamadı: ${cause.javaClass.simpleName}: ${cause.message?.take(160)}")
                false
            }
            if (!started) {
                lastStatus = "start failed"
                return null
            }
            val relay = "socks5://$user:$pass@127.0.0.1:$port"
            CrashLogger.log(TAG, "adım: Xray açıldı ${android.os.SystemClock.elapsedRealtime() - startedAt} ms")
            if (epoch.get() != my) {
                stopLocked()
                failedFor = emptyList()
                lastStatus = "called off"
                return null
            }
            if (!probe(port, user, pass) || epoch.get() != my) {
                CrashLogger.log(TAG, "Xray ilk sağlık denemesi başarısız; freedom:// kullanılacak")
                stopLocked()
                lastStatus = "probe failed"
                return null
            }
            lastConnectMs = (android.os.SystemClock.elapsedRealtime() - startedAt).toInt()
            CrashLogger.log(TAG, "adım: ilk cevap $lastConnectMs ms")
            localRelayUri = relay
            runningFor = clean
            failedFor = emptyList()
            lastStatus = "ok"
            CrashLogger.log(TAG, "Xray ${version()} hazır, ${outbounds.size} yol")
            return relay
        }
    }

    /** What the last network check saw; null before the first one. */
    @Volatile
    var lastProbe: NetProbe.Result? = null
        private set

    /** Name of the route Xray tries first, for the report. */
    @Volatile
    var firstRoute: String = ""
        private set

    @Volatile
    var lastConnectMs: Int = 0
        private set

    /** Counts real start attempts (not cached answers), so each one is reported once. */
    @Volatile
    var attempts: Int = 0
        private set

    private var probeFor: List<String> = emptyList()
    private var probeAt: Long = 0L
    private var probeNet: String = ""
    private const val PROBE_TTL_MS = 180_000L

    /** Network check, reused for three minutes on the same network and links. */
    private fun cachedProbe(context: Context, clean: List<String>, links: List<NetProbe.Link>, guard: NetProbe.Guard?): NetProbe.Result {
        val now = android.os.SystemClock.elapsedRealtime()
        val netId = runCatching {
            context.getSystemService(android.net.ConnectivityManager::class.java)?.activeNetwork?.toString()
        }.getOrNull().orEmpty()
        val cached = lastProbe
        if (cached != null && probeFor == clean && probeNet == netId && now - probeAt < PROBE_TTL_MS) return cached
        val r = runCatching { NetProbe.run(context, links, guard) }.getOrElse {
            CrashLogger.log(TAG, "ağ denetimi yapılamadı: ${it.javaClass.simpleName}")
            NetProbe.Result().also { e -> e.plan = NetProbe.plan(links, e) }
        }
        probeFor = clean
        probeAt = now
        probeNet = netId
        return r
    }

    /** The relay the Rust engine should use for Freedom Cloud: Xray's when it runs, else [fallback]. */
    fun effectiveCloudUri(fallback: String): String = localRelayUri ?: fallback

    fun isActive(): Boolean = localRelayUri != null

    /** Stops the core; the next [prepare] tries again at once. */
    fun stop() {
        synchronized(lock) {
            stopLocked()
            failedFor = emptyList()
        }
    }

    private fun stopLocked() {
        localRelayUri = null
        runningFor = emptyList()
        val cls = bridge ?: return
        runCatching { cls.getMethod("stop").invoke(null) }
    }

    private fun isRunningLocked(cls: Class<*>): Boolean =
        runCatching { cls.getMethod("isRunning").invoke(null) as? Boolean }.getOrNull() == true

    // ---------------------------------------------------------------- config

    internal fun buildClientConfig(outbounds: List<JSONObject>, port: Int, user: String, pass: String): String {
        val tags = JSONArray()
        val obs = JSONArray()
        for (o in outbounds) {
            tags.put(o.getString("tag"))
            obs.put(o)
        }
        obs.put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
        val root = JSONObject()
            .put("log", JSONObject().put("loglevel", "warning").put("access", "none").put("dnsLog", false))
            .put(
                "inbounds",
                JSONArray().put(
                    JSONObject()
                        .put("tag", "in")
                        .put("listen", "127.0.0.1")
                        .put("port", port)
                        .put("protocol", "socks")
                        .put(
                            "settings",
                            JSONObject()
                                .put("auth", "password")
                                .put("accounts", JSONArray().put(JSONObject().put("user", user).put("pass", pass)))
                                .put("udp", true)
                                .put("ip", "127.0.0.1"),
                        )
                        .put(
                            "sniffing",
                            JSONObject()
                                .put("enabled", true)
                                .put("destOverride", JSONArray().put("http").put("tls").put("quic"))
                                .put("routeOnly", true),
                        ),
                ),
            )
            .put("outbounds", obs)
        if (outbounds.size > 1) {
            root.put(
                "observatory",
                JSONObject()
                    .put("subjectSelector", tags)
                    .put("probeURL", "https://$PROBE_HOST/generate_204")
                    .put("probeInterval", "45s")
                    .put("enableConcurrency", true),
            )
        }
        val rules = JSONArray()
            .put(
                JSONObject().put("type", "field")
                    .put("ip", JSONArray(PRIVATE_NETS))
                    .put("outboundTag", "block"),
            )
        val routing = JSONObject().put("domainStrategy", "AsIs")
        if (outbounds.size > 1) {
            routing.put(
                "balancers",
                JSONArray().put(
                    JSONObject()
                        .put("tag", "best")
                        .put("selector", tags)
                        .put("strategy", JSONObject().put("type", "leastPing"))
                        .put("fallbackTag", tags.getString(0)),
                ),
            )
            rules.put(JSONObject().put("type", "field").put("inboundTag", JSONArray().put("in")).put("balancerTag", "best"))
        } else {
            rules.put(JSONObject().put("type", "field").put("inboundTag", JSONArray().put("in")).put("outboundTag", tags.getString(0)))
        }
        routing.put("rules", rules)
        root.put("routing", routing)
        return root.toString()
    }

    /** vless://, trojan:// and hysteria2:// share links to one Xray outbound; null when unusable. */
    internal fun parseShareUri(raw: String, tag: String): JSONObject? = runCatching {
        val uri = URI(raw.trim())
        val scheme = uri.scheme?.lowercase(Locale.US) ?: return null
        val host = uri.host?.trim('[', ']')?.takeIf { it.isNotEmpty() } ?: return null
        val port = uri.port.takeIf { it in 1..65535 } ?: 443
        val secret = uri.rawUserInfo?.let { URLDecoder.decode(it, "UTF-8") }?.takeIf { it.isNotEmpty() } ?: return null
        val q = query(uri.rawQuery)
        val sni = q["sni"].orEmpty().ifEmpty { host }
        val fp = q["fp"].orEmpty().ifEmpty { "chrome" }
        when (scheme) {
            "vless" -> {
                val user = JSONObject().put("id", secret).put("encryption", q["encryption"] ?: "none")
                q["flow"]?.takeIf { it.isNotEmpty() }?.let { user.put("flow", it) }
                val settings = JSONObject().put(
                    "vnext",
                    JSONArray().put(
                        JSONObject().put("address", host).put("port", port).put("users", JSONArray().put(user)),
                    ),
                )
                val stream = streamSettings(q, host, sni, fp) ?: return null
                JSONObject().put("tag", tag).put("protocol", "vless").put("settings", settings).put("streamSettings", stream)
            }
            "trojan" -> {
                val settings = JSONObject().put(
                    "servers",
                    JSONArray().put(JSONObject().put("address", host).put("port", port).put("password", secret)),
                )
                val stream = streamSettings(q, host, sni, fp) ?: return null
                JSONObject().put("tag", tag).put("protocol", "trojan").put("settings", settings).put("streamSettings", stream)
            }
            "hysteria2", "hy2" -> {
                val settings = JSONObject().put("version", 2).put("address", host).put("port", port)
                val stream = JSONObject()
                    .put("network", "hysteria")
                    .put("security", "tls")
                    .put("tlsSettings", JSONObject().put("serverName", sni).put("alpn", JSONArray().put("h3")))
                    .put("hysteriaSettings", JSONObject().put("version", 2).put("auth", secret))
                JSONObject().put("tag", tag).put("protocol", "hysteria").put("settings", settings).put("streamSettings", stream)
            }
            else -> null
        }
    }.getOrNull()

    private fun streamSettings(q: Map<String, String>, host: String, sni: String, fp: String): JSONObject? {
        val type = q["type"].orEmpty().ifEmpty { "tcp" }.lowercase(Locale.US)
        val stream = JSONObject()
        when (type) {
            "tcp", "raw" -> stream.put("network", "raw")
            "xhttp" -> {
                stream.put("network", "xhttp")
                val xs = JSONObject()
                    .put("host", q["host"].orEmpty().ifEmpty { sni })
                    .put("path", q["path"].orEmpty().ifEmpty { "/" })
                    .put("mode", q["mode"].orEmpty().ifEmpty { "auto" })
                stream.put("xhttpSettings", xs)
            }
            "ws" -> {
                stream.put("network", "ws")
                stream.put(
                    "wsSettings",
                    JSONObject()
                        .put("path", q["path"].orEmpty().ifEmpty { "/" })
                        .put("host", q["host"].orEmpty().ifEmpty { sni }),
                )
            }
            else -> return null
        }
        when (q["security"].orEmpty().lowercase(Locale.US)) {
            "reality" -> {
                val pbk = q["pbk"].orEmpty().ifEmpty { return null }
                val rs = JSONObject()
                    .put("serverName", sni)
                    .put("fingerprint", fp)
                    .put("password", pbk)
                    .put("publicKey", pbk)
                    .put("shortId", q["sid"].orEmpty())
                q["spx"]?.takeIf { it.isNotEmpty() }?.let { rs.put("spiderX", it) }
                stream.put("security", "reality").put("realitySettings", rs)
            }
            "tls" -> {
                val ts = JSONObject().put("serverName", sni).put("fingerprint", fp)
                q["alpn"]?.takeIf { it.isNotEmpty() }?.let { a ->
                    val arr = JSONArray()
                    a.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.put(it) }
                    ts.put("alpn", arr)
                }
                stream.put("security", "tls").put("tlsSettings", ts)
            }
            else -> return null // never send these links in the clear
        }
        return stream
    }

    private fun query(raw: String?): Map<String, String> {
        if (raw.isNullOrEmpty()) return emptyMap()
        val out = HashMap<String, String>()
        for (kv in raw.split('&')) {
            val eq = kv.indexOf('=')
            if (eq <= 0) continue
            val k = URLDecoder.decode(kv.substring(0, eq), "UTF-8")
            val v = URLDecoder.decode(kv.substring(eq + 1), "UTF-8")
            out[k] = v
        }
        return out
    }

    // ---------------------------------------------------------------- helpers

    private fun freeLoopbackPort(): Int? = runCatching {
        ServerSocket().use { s ->
            s.reuseAddress = false
            s.bind(InetSocketAddress("127.0.0.1", 0))
            s.localPort
        }
    }.getOrNull()

    private fun randomToken(len: Int): String {
        val alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        val sb = StringBuilder(len)
        repeat(len) { sb.append(alphabet[random.nextInt(alphabet.length)]) }
        return sb.toString()
    }

    /** One HTTP request through the local SOCKS5 inbound; true on an HTTP 204/200 answer. */
    internal fun probe(port: Int, user: String, pass: String): Boolean {
        repeat(2) { attempt ->
            val ok = runCatching {
                Socket().use { s ->
                    s.soTimeout = PROBE_TIMEOUT_MS
                    s.connect(InetSocketAddress("127.0.0.1", port), 2000)
                    val out = s.getOutputStream()
                    val inp = s.getInputStream()
                    out.write(byteArrayOf(0x05, 0x01, 0x02))
                    val g = readN(inp, 2)
                    if (g[0] != 0x05.toByte() || g[1] != 0x02.toByte()) return@use false
                    val u = user.toByteArray()
                    val p = pass.toByteArray()
                    out.write(byteArrayOf(0x01, u.size.toByte()) + u + byteArrayOf(p.size.toByte()) + p)
                    val a = readN(inp, 2)
                    if (a[1] != 0x00.toByte()) return@use false
                    val h = PROBE_HOST.toByteArray()
                    out.write(byteArrayOf(0x05, 0x01, 0x00, 0x03, h.size.toByte()) + h + byteArrayOf(0x00, 0x50))
                    val r = readN(inp, 4)
                    if (r[1] != 0x00.toByte()) return@use false
                    when (r[3].toInt()) {
                        0x01 -> readN(inp, 6)
                        0x04 -> readN(inp, 18)
                        0x03 -> readN(inp, (readN(inp, 1)[0].toInt() and 0xff) + 2)
                        else -> return@use false
                    }
                    out.write("GET /generate_204 HTTP/1.1\r\nHost: $PROBE_HOST\r\nConnection: close\r\n\r\n".toByteArray())
                    out.flush()
                    val head = ByteArray(16)
                    val n = inp.read(head)
                    val line = if (n > 0) String(head, 0, n) else ""
                    line.startsWith("HTTP/1.1 204") || line.startsWith("HTTP/1.1 200") ||
                        line.startsWith("HTTP/1.0 204") || line.startsWith("HTTP/1.0 200")
                }
            }.getOrDefault(false)
            if (ok) return true
            if (attempt == 0) Thread.sleep(1200)
        }
        return false
    }

    private fun readN(inp: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = inp.read(buf, off, n - off)
            if (r < 0) throw java.io.EOFException()
            off += r
        }
        return buf
    }
}
