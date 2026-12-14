package com.freedom.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Looks at the network before Xray starts: which of the server's ports open, whether DNS
 * answers are rewritten, whether HTTPS comes back with the network's own certificate, whether
 * the REALITY name gets through and whether UDP gets out. [plan] then keeps the routes this
 * network can carry and orders them, and Xray's own health checks pick among the kept ones, so
 * no single rule decides alone.
 *
 * Nothing is sent over these test connections after the TLS handshake. The report built from
 * them ([toReport]) holds network facts only: no address, no visited sites, no account details.
 */
object NetProbe {
    private const val HEX = "0123456789abcdef"

    /** Lets probe sockets bypass the VPN when the app is not excluded from it. */
    interface Guard {
        fun socket(s: Socket)
        fun datagram(s: DatagramSocket)
    }

    data class Link(
        val index: Int,
        val uri: String,
        val scheme: String,
        val host: String,
        val port: Int,
        val security: String,
        val type: String,
        val shielded: Boolean,
        val name: String,
        val sni: String,
    )

    data class PortResult(val host: String, val port: Int, val ok: Boolean, val ms: Int, val err: String)

    data class TlsView(
        val reached: Boolean,
        val intercepted: Boolean,
        val pins: List<String>,
        val issuer: String,
        val detail: String,
    )

    data class RoutePlan(val link: Link, val kept: Boolean, val reason: String, val cost: Int)

    class Result {
        var proxy: String = "none"
        var dnsSystemOk = false
        var dnsDohOk = false
        var dnsPoisoned = false
        val ports = ArrayList<PortResult>()
        var tls: TlsView? = null
        var tlsMs = 0
        var realityOk: Boolean? = null
        var udpOk: Boolean? = null
        /** REALITY name checks against our server, keyed by [sniKey]: true = real certificate came back. */
        val sniChecks = HashMap<String, Boolean>()
        /** Well-known names this network leaves untouched, and the ones it re-signs. */
        val sniClean = ArrayList<String>()
        val sniInspected = ArrayList<String>()
        /** Local hash of this network, and the learned cost changes for it (see [RouteMemory]). */
        var netKey: String = ""
        var learned: Map<String, Int> = emptyMap()
        /**
         * The port answers but the TLS handshake toward our server dies right after the
         * ClientHello: a filter reading the name. Routes then go with a split ClientHello.
         */
        var helloBlocked = false
        var plan: List<RoutePlan> = emptyList()
        val intercepted: Boolean get() = tls?.intercepted == true
        val pins: List<String> get() = tls?.pins.orEmpty()
    }

    /** Names schools and companies often leave uninspected; checked against the real sites. */
    private val SNI_CANDIDATES = listOf(
        "github.com", "www.microsoft.com", "www.apple.com", "dl.google.com", "www.icloud.com",
        "learn.microsoft.com", "www.bing.com", "www.google.com", "update.microsoft.com", "www.youtube.com",
    )

    /** At most this many routes go to Xray, so its health checks stay light. */
    internal const val MAX_KEPT = 10

    internal fun sniKey(l: Link) = "${l.host}|${l.port}|${l.sni}".lowercase(Locale.US)

    private val PUBLIC_ISSUERS = listOf(
        "Let's Encrypt", "Google Trust Services", "DigiCert", "Sectigo", "COMODO", "GlobalSign",
        "ZeroSSL", "Amazon", "Microsoft Corporation", "Cloudflare", "Entrust", "GoDaddy", "Starfield",
        "Buypass", "SSL Corporation", "IdenTrust", "Apple Inc.", "Certainly", "Actalis", "HARICA",
        "Hellenic Academic", "QuoVadis", "Thawte", "GeoTrust", "RapidSSL", "Network Solutions",
        "Trustwave", "SecureTrust", "Certum", "Asseco",
    )

    // ------------------------------------------------------------------ links

    fun parseLinks(uris: List<String>): List<Link> = uris.mapIndexedNotNull { i, raw ->
        runCatching {
            val u = URI(raw.trim())
            val scheme = u.scheme?.lowercase(Locale.US) ?: return@runCatching null
            val host = u.host?.trim('[', ']')?.takeIf { it.isNotEmpty() } ?: return@runCatching null
            val port = u.port.takeIf { it in 1..65535 } ?: 443
            val q = query(u.rawQuery)
            var name = u.rawFragment?.let { URLDecoder.decode(it, "UTF-8") }.orEmpty()
            if (name.startsWith("Freedom ")) name = name.removePrefix("Freedom ")
            val quic = scheme == "hysteria2" || scheme == "hy2"
            val enc = q["encryption"].orEmpty().ifEmpty { "none" }
            val security = if (quic) "quic" else q["security"].orEmpty().lowercase(Locale.US)
            val type = q["type"].orEmpty().ifEmpty { if (quic) "quic" else "tcp" }.lowercase(Locale.US)
            if (name.isEmpty()) name = "$scheme $type $port"
            Link(i, raw, scheme, host, port, security, type, scheme == "vless" && enc != "none", name.take(60), q["sni"].orEmpty().ifEmpty { host })
        }.getOrNull()
    }

    // ------------------------------------------------------------------ run

    fun run(context: Context, links: List<Link>, guard: Guard?): Result {
        val r = Result()
        val net = underlyingNetwork(context)
        val domain = links.map { it.host }.firstOrNull { !looksLikeIp(it) }.orEmpty()
        val pool = Executors.newFixedThreadPool(16)
        try {
            val dns = pool.submit(Callable { checkDns(domain, net, guard, r) })
            val targets = (links.filter { it.security != "quic" }.map { it.host to it.port } +
                listOf((domain.ifEmpty { links.firstOrNull()?.host.orEmpty() }) to 80))
                .filter { it.first.isNotEmpty() }
                .distinct()
                .take(10)
            val ports = targets.map { (h, p) -> pool.submit(Callable { checkTcp(h, p, guard) }) }
            val tlsLink = links.firstOrNull { it.security == "tls" }
            val tls = tlsLink?.let { l ->
                pool.submit(Callable {
                    val t0 = SystemClock.elapsedRealtime()
                    inspect(l.host, l.port, l.sni, guard) to (SystemClock.elapsedRealtime() - t0).toInt()
                })
            }
            // Every REALITY name the server offers, against our own server: the real site's
            // certificate means this network passes that name through untouched.
            val realityLinks = links.filter { it.security == "reality" }.distinctBy { sniKey(it) }.take(12)
            val realityChecks = realityLinks.map { l ->
                l to pool.submit(Callable { inspect(l.host, l.port, l.sni, guard) })
            }
            // Well-known names against the real sites, for the report and the server's target list.
            val nameChecks = SNI_CANDIDATES.map { n -> n to pool.submit(Callable { inspect(n, 443, n, guard, 5000) }) }
            val udp = pool.submit(Callable { checkUdp(guard) })

            val deadline = SystemClock.elapsedRealtime() + 12_000
            fun left() = (deadline - SystemClock.elapsedRealtime()).coerceAtLeast(1)
            runCatching { dns.get(left(), TimeUnit.MILLISECONDS) }
            for (p in ports) runCatching { r.ports.add(p.get(left(), TimeUnit.MILLISECONDS)) }
            tls?.let { f -> runCatching { f.get(left(), TimeUnit.MILLISECONDS) }.getOrNull()?.let { (v, ms) -> r.tls = v; r.tlsMs = ms } }
            val unreached = ArrayList<Link>()
            for ((l, f) in realityChecks) {
                val v = runCatching { f.get(left(), TimeUnit.MILLISECONDS) }.getOrNull() ?: continue
                r.sniChecks[sniKey(l)] = v.reached && !v.intercepted
                if (!v.reached) unreached.add(l)
            }
            fun portOpen(l: Link) = r.ports.any { it.host == l.host && it.port == l.port && it.ok }
            r.helloBlocked = (tlsLink != null && r.tls?.reached == false && portOpen(tlsLink)) || unreached.any { portOpen(it) }
            realityLinks.firstOrNull()?.let { r.realityOk = r.sniChecks[sniKey(it)] }
            for ((name, f) in nameChecks) {
                val v = runCatching { f.get(left(), TimeUnit.MILLISECONDS) }.getOrNull() ?: continue
                if (!v.reached) continue
                (if (v.intercepted) r.sniInspected else r.sniClean).add(name)
            }
            r.udpOk = runCatching { udp.get(left(), TimeUnit.MILLISECONDS) }.getOrNull()
        } finally {
            pool.shutdownNow()
        }
        r.netKey = RouteMemory.networkKey(context)
        r.learned = RouteMemory.hints(context, r.netKey)
        r.plan = plan(links, r)
        return r
    }

    /**
     * Keeps the routes this network can carry and orders them by what the checks saw; the same
     * rules as the Windows app.
     */
    internal fun plan(links: List<Link>, r: Result): List<RoutePlan> {
        var out = links.map { l ->
            val port = r.ports.firstOrNull { it.host == l.host && it.port == l.port }
            var drop: String? = null
            var cost: Int
            if (l.security == "quic") {
                if (r.udpOk == false) drop = "UDP blocked"
                cost = if (r.intercepted) 40 else 8
            } else {
                // A REALITY name this network passes untouched beats everything else, also on a
                // network that opens HTTPS: its traffic looks like a visit to that site.
                val sni: Boolean? = if (l.security == "reality") (r.sniChecks[sniKey(l)] ?: r.realityOk) else null
                when {
                    port != null && !port.ok -> drop = "port ${l.port} closed"
                    l.security == "reality" && sni == false && !r.helloBlocked -> drop = "REALITY name ${l.sni} blocked or opened"
                    r.intercepted && !l.shielded && !(l.security == "reality" && sni == true) ->
                        drop = "HTTPS inspected: only shielded routes"
                }
                cost = when {
                    l.security == "reality" -> 0
                    r.intercepted && l.shielded && l.type == "xhttp" -> 4
                    r.intercepted && l.shielded -> 8
                    !r.intercepted && l.type == "xhttp" && !l.shielded -> 10
                    !r.intercepted && l.type == "xhttp" && l.shielded -> 14
                    !r.intercepted && !l.shielded -> 20
                    else -> 24
                }
                if (l.security == "reality" && sni == false) cost += 6 // kept only to try with a split ClientHello
                cost += when {
                    port == null -> 30
                    port.ok -> minOf(port.ms, 3000) / 25
                    else -> 0
                }
            }
            cost += r.learned[l.name] ?: 0
            RoutePlan(l, drop == null, drop ?: "kept", cost)
        }
        // Never be stricter than the network: with nothing kept and no inspection, try them all.
        if (out.none { it.kept } && !r.intercepted) {
            out = out.map { it.copy(kept = true, reason = "checks found no route, trying all") }
        }
        var kept = 0
        // Keep Xray's own health checks light: the best few go in, the rest wait as spares.
        return out.sortedWith(compareBy<RoutePlan>({ !it.kept }, { it.cost }, { it.link.index }))
            .map { p -> if (p.kept && ++kept > MAX_KEPT) p.copy(kept = false, reason = "spare (enough better routes)") else p }
    }

    // ------------------------------------------------------------------ checks

    private fun checkTcp(host: String, port: Int, guard: Guard?): PortResult {
        val t0 = SystemClock.elapsedRealtime()
        return try {
            Socket().use { s ->
                guard?.socket(s)
                s.connect(InetSocketAddress(host, port), 3500)
            }
            PortResult(host, port, true, (SystemClock.elapsedRealtime() - t0).toInt(), "")
        } catch (e: Exception) {
            PortResult(host, port, false, (SystemClock.elapsedRealtime() - t0).toInt(), errName(e))
        }
    }

    /**
     * Opens TLS to [host] and reports whether the certificate is the real one. Never sends
     * anything after the handshake.
     */
    @android.annotation.SuppressLint("TrustAllX509TrustManager", "CustomX509TrustManager")
    fun inspect(host: String, port: Int, sni: String, guard: Guard?, timeoutMs: Int = 6000): TlsView {
        val chain = ArrayList<X509Certificate>()
        val capture = object : X509TrustManager {
            override fun checkClientTrusted(c: Array<out X509Certificate>?, a: String?) = Unit
            override fun checkServerTrusted(c: Array<out X509Certificate>?, a: String?) {
                if (c != null) chain.addAll(c)
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        return try {
            val raw = Socket()
            guard?.socket(raw)
            raw.soTimeout = timeoutMs
            raw.connect(InetSocketAddress(host, port), timeoutMs)
            val ctx = SSLContext.getInstance("TLS").apply { init(null, arrayOf(capture), null) }
            val ssl = ctx.socketFactory.createSocket(raw, sni, port, true) as SSLSocket
            ssl.use {
                runCatching {
                    val params = it.sslParameters
                    params.serverNames = listOf<javax.net.ssl.SNIServerName>(javax.net.ssl.SNIHostName(sni))
                    it.sslParameters = params
                }
                it.startHandshake()
            }
            if (chain.isEmpty()) return TlsView(false, false, emptyList(), "", "no TLS answer")
            val pins = chain.map { sha256Hex(it.encoded) }.distinct()
            val issuer = issuerOrg(chain[0])
            val trusted = systemTrusts(chain, sni)
            val known = PUBLIC_ISSUERS.any { issuer.contains(it, ignoreCase = true) }
            val intercepted = !trusted || !known
            TlsView(true, intercepted, pins, issuer, if (intercepted) "certificate from '$issuer'" else "real certificate ($issuer)")
        } catch (e: Exception) {
            if (chain.isEmpty()) {
                TlsView(false, false, emptyList(), "", errName(e))
            } else {
                TlsView(true, true, chain.map { sha256Hex(it.encoded) }.distinct(), issuerOrg(chain[0]), "handshake broke after the certificate")
            }
        }
    }

    private fun systemTrusts(chain: List<X509Certificate>, sni: String): Boolean = runCatching {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        val tm = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        val auth = if (chain[0].publicKey.algorithm == "EC") "ECDHE_ECDSA" else "ECDHE_RSA"
        tm.checkServerTrusted(chain.toTypedArray(), auth)
        // Name check on the leaf: a trusted certificate for another name still means a middlebox.
        val names = runCatching { chain[0].subjectAlternativeNames }.getOrNull().orEmpty()
            .filter { it.size >= 2 && it[0] == 2 }
            .map { (it[1] as String).lowercase(Locale.US) }
        val want = sni.lowercase(Locale.US)
        names.isEmpty() || names.any { n -> n == want || (n.startsWith("*.") && want.endsWith(n.substring(1)) && want.count { it == '.' } == n.count { it == '.' }) }
    }.getOrDefault(false)

    private fun checkDns(host: String, net: Network?, guard: Guard?, r: Result) {
        if (host.isEmpty()) return
        val sys = runCatching {
            val all = net?.getAllByName(host) ?: InetAddress.getAllByName(host)
            all.filterIsInstance<Inet4Address>().map { it.hostAddress.orEmpty() }.toSet()
        }.getOrDefault(emptySet())
        r.dnsSystemOk = sys.isNotEmpty()
        var doh = emptySet<String>()
        for ((ip, path) in listOf("1.1.1.1" to "/dns-query", "8.8.8.8" to "/resolve")) {
            doh = runCatching { dohLookup(ip, path, host, guard) }.getOrDefault(emptySet())
            if (doh.isNotEmpty()) break
        }
        r.dnsDohOk = doh.isNotEmpty()
        r.dnsPoisoned = r.dnsDohOk && (!r.dnsSystemOk || sys.intersect(doh).isEmpty())
    }

    /** One DNS-over-HTTPS JSON question to a public resolver by IP, with the system's trust check. */
    private fun dohLookup(ip: String, path: String, host: String, guard: Guard?): Set<String> {
        val raw = Socket()
        guard?.socket(raw)
        raw.soTimeout = 4000
        raw.connect(InetSocketAddress(ip, 443), 4000)
        val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(raw, ip, 443, true) as SSLSocket
        ssl.use { s ->
            s.startHandshake()
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(ip, s.session)) return emptySet()
            val req = "GET $path?name=${URLEncoder.encode(host, "UTF-8")}&type=A HTTP/1.1\r\n" +
                "Host: $ip\r\nAccept: application/dns-json\r\nConnection: close\r\n\r\n"
            s.outputStream.write(req.toByteArray(Charsets.US_ASCII))
            s.outputStream.flush()
            val buf = ByteArrayOutputStream()
            val tmp = ByteArray(4096)
            while (buf.size() < 64 * 1024) {
                val n = s.inputStream.read(tmp)
                if (n < 0) break
                buf.write(tmp, 0, n)
            }
            val text = buf.toString("UTF-8")
            if (!text.startsWith("HTTP/1.1 200") && !text.startsWith("HTTP/1.0 200")) return emptySet()
            val start = text.indexOf('{')
            val end = text.lastIndexOf('}')
            if (start < 0 || end <= start) return emptySet()
            val ans = JSONObject(text.substring(start, end + 1)).optJSONArray("Answer") ?: return emptySet()
            val out = HashSet<String>()
            for (i in 0 until ans.length()) {
                val a = ans.optJSONObject(i) ?: continue
                if (a.optInt("type") == 1) a.optString("data").takeIf { it.isNotEmpty() }?.let { out.add(it) }
            }
            return out
        }
    }

    /** One DNS question over UDP to two public resolvers: any answer means UDP gets out. */
    private fun checkUdp(guard: Guard?): Boolean {
        val query = byteArrayOf(
            0x46, 0x4e, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            3, 'w'.code.toByte(), 'w'.code.toByte(), 'w'.code.toByte(),
            6, 'g'.code.toByte(), 'o'.code.toByte(), 'o'.code.toByte(), 'g'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(), 0, 0x00, 0x01, 0x00, 0x01,
        )
        for (server in listOf("1.1.1.1", "8.8.8.8")) {
            val ok = runCatching {
                DatagramSocket().use { u ->
                    guard?.datagram(u)
                    u.soTimeout = 2500
                    u.send(DatagramPacket(query, query.size, InetSocketAddress(server, 53)))
                    val buf = ByteArray(512)
                    val pkt = DatagramPacket(buf, buf.size)
                    u.receive(pkt)
                    pkt.length > 12 && buf[0] == 0x46.toByte() && buf[1] == 0x4e.toByte()
                }
            }.getOrDefault(false)
            if (ok) return true
        }
        return false
    }

    // ------------------------------------------------------------------ shield

    /**
     * On a network that opens HTTPS with its own certificate, a shielded route (VLESS with its
     * own inner encryption) can still run through the middlebox: pin the certificate the network
     * shows, drop ALPN so the middlebox's HTTP/2 handling stays out, and let XHTTP use plain
     * requests. The traffic stays sealed by the inner VLESS encryption.
     */
    internal fun applyShield(o: JSONObject, pins: List<String>) {
        if (pins.isEmpty() || !isShielded(o)) return
        val stream = o.optJSONObject("streamSettings") ?: return
        if (stream.optString("security") != "tls") return
        stream.optJSONObject("tlsSettings")?.let { ts ->
            ts.put("pinnedPeerCertSha256", pins.joinToString(","))
            ts.remove("alpn")
        }
        stream.optJSONObject("xhttpSettings")?.put("mode", "packet-up")
    }

    /**
     * Splits the TLS ClientHello into small pieces with short pauses (Xray's finalmask
     * "fragment"), so a filter that reads the server name from one packet misses it. Used only
     * when the network check saw handshakes die after the ClientHello.
     */
    internal fun applyFragment(o: JSONObject) {
        if (o.optString("protocol") == "hysteria") return
        val ss = o.optJSONObject("streamSettings") ?: return
        if (ss.optString("security") !in setOf("tls", "reality")) return
        ss.put(
            "finalmask",
            JSONObject().put(
                "tcp",
                JSONArray().put(
                    JSONObject().put("type", "fragment").put(
                        "settings",
                        JSONObject()
                            .put("packets", "tlshello")
                            .put("lengths", JSONArray().put("5-10").put("100-200"))
                            .put("delays", JSONArray().put("5-10")),
                    ),
                ),
            ),
        )
    }

    internal fun isShielded(o: JSONObject): Boolean {
        if (o.optString("protocol") != "vless") return false
        val enc = o.optJSONObject("settings")?.optJSONArray("vnext")?.optJSONObject(0)
            ?.optJSONArray("users")?.optJSONObject(0)?.optString("encryption").orEmpty()
        return enc.isNotEmpty() && enc != "none"
    }

    // ------------------------------------------------------------------ report

    fun toReport(context: Context, r: Result, connected: Boolean, route: String, error: String, connectMs: Int): JSONObject {
        val tcp = JSONArray()
        r.ports.take(12).forEach { p ->
            tcp.put(JSONObject().put("port", p.port).put("ok", p.ok).put("ms", p.ms).put("err", p.err))
        }
        val routes = JSONArray()
        r.plan.take(16).forEach { p ->
            routes.put(JSONObject().put("name", p.link.name).put("port", p.link.port).put("kept", p.kept).put("reason", p.reason))
        }
        val app = runCatching { context.packageManager.getPackageInfo(context.packageName, 0).versionName }.getOrNull().orEmpty()
        return JSONObject()
            .put("v", 1)
            .put("platform", "android")
            .put("app", app)
            .put("os", "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
            .put("net", netKind(context))
            .put("proxy", r.proxy)
            .put("dns_system_ok", r.dnsSystemOk)
            .put("dns_doh_ok", r.dnsDohOk)
            .put("dns_poisoned", r.dnsPoisoned)
            .put("tcp", tcp)
            .put("tls_reached", r.tls?.reached == true)
            .put("tls_intercepted", r.intercepted)
            .put("tls_issuer", r.tls?.issuer.orEmpty())
            .put("tls_ms", r.tlsMs)
            .put("tls_err", r.tls?.takeIf { !it.reached }?.detail.orEmpty())
            .put("reality_sni_ok", r.realityOk ?: JSONObject.NULL)
            .put("udp_ok", r.udpOk ?: JSONObject.NULL)
            .put("hello_blocked", r.helloBlocked)
            .put("sni_clean", JSONArray(r.sniClean.take(16)))
            .put("sni_inspected", JSONArray(r.sniInspected.take(16)))
            .put("routes", routes)
            .put("connected", connected)
            .put("route", route)
            .put("error", error)
            .put("connect_ms", connectMs)
    }

    // ------------------------------------------------------------------ helpers

    internal fun underlyingNetwork(context: Context): Network? = runCatching {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
        @Suppress("DEPRECATION")
        cm.allNetworks.firstOrNull { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@firstOrNull false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        }
    }.getOrNull()

    private fun netKind(context: Context): String = runCatching {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return "other"
        val n = underlyingNetwork(context) ?: return "none"
        val caps = cm.getNetworkCapabilities(n) ?: return "other"
        when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            else -> "other"
        }
    }.getOrDefault("other")

    private fun issuerOrg(cert: X509Certificate): String {
        val dn = cert.issuerX500Principal.getName("RFC2253")
        val m = Regex("""(?:^|,)O=("[^"]*"|(?:\\,|[^,])*)""").find(dn)
        val org = m?.groupValues?.get(1)?.trim('"', ' ')?.replace("\\,", ",").orEmpty()
        if (org.isNotEmpty()) return org.take(120)
        val cn = Regex("""(?:^|,)CN=((?:\\,|[^,])*)""").find(dn)?.groupValues?.get(1).orEmpty()
        return cn.take(120)
    }

    private fun sha256Hex(raw: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(raw).joinToString("") { b -> HEX[(b.toInt() shr 4) and 15].toString() + HEX[b.toInt() and 15] }

    private fun looksLikeIp(h: String): Boolean = h.contains(':') || h.all { it.isDigit() || it == '.' }

    private fun errName(e: Throwable): String {
        val msg = e.message.orEmpty()
        return when {
            e is java.net.SocketTimeoutException -> "timeout"
            msg.contains("ECONNREFUSED") -> "refused"
            msg.contains("ECONNRESET") -> "reset"
            msg.contains("ENETUNREACH") || msg.contains("EHOSTUNREACH") -> "unreachable"
            e is java.net.UnknownHostException -> "no DNS answer"
            else -> e.javaClass.simpleName
        }.take(60)
    }

    private fun query(raw: String?): Map<String, String> {
        if (raw.isNullOrEmpty()) return emptyMap()
        val out = HashMap<String, String>()
        for (kv in raw.split('&')) {
            val eq = kv.indexOf('=')
            if (eq <= 0) continue
            runCatching { out[URLDecoder.decode(kv.substring(0, eq), "UTF-8")] = URLDecoder.decode(kv.substring(eq + 1), "UTF-8") }
        }
        return out
    }
}

/**
 * Sends the network report after a Freedom Cloud connection attempt, when the person left
 * "Send network reports" on. A report that could not be sent waits for the next attempt.
 */
object NetReport {
    private const val PREFS = "freedom_net_report"
    private const val KEY_ENABLED = "enabled"

    @Volatile
    private var pending: JSONObject? = null

    fun isEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_ENABLED, true)

    fun setEnabled(context: Context, on: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(KEY_ENABLED, on).apply()
        if (!on) pending = null
    }

    fun send(context: Context, apiBase: String, token: String, report: JSONObject) {
        val app = context.applicationContext
        if (!isEnabled(app) || token.isBlank()) return
        val url = FreedomCloudApi.cleanBase(apiBase.ifBlank { DEFAULT_CLOUD_API_BASE }) + "/v1/diag"
        Thread({
            val queue = listOfNotNull(pending, report)
            pending = null
            for (body in queue) {
                val res = kotlinx.coroutines.runBlocking { FreedomCloudApi.requestJson("POST", url, body, token) }
                val msg = res.exceptionOrNull()?.message.orEmpty()
                // 400 and 429 mean the server read it or will not take more now: don't resend.
                if (res.isFailure && !msg.contains("HTTP 400") && !msg.contains("HTTP 429") && !msg.contains("rate", ignoreCase = true)) {
                    pending = body
                }
            }
        }, "net-report").apply { isDaemon = true }.start()
    }
}
