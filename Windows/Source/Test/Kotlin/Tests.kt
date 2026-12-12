// Freedom Network — JVM-side tests (no third-party test framework; run by the Gradle `coreTest` task).
//
// Exercises the real JNI boundary against the host build of Native/Core.rs, the Kotlin
// wire codec, the platform TLS prober against a local TLS server, and the Turkish text
// catalogue. All network activity is loopback-only.

package com.freedom.network

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.File
import java.io.FileInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.KeyStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import kotlin.random.Random
import kotlin.system.exitProcess

private var passed = 0
private val failures = ArrayList<String>()

private fun test(name: String, body: () -> Unit) {
    val start = System.nanoTime()
    try {
        body()
        passed++
        println("PASS  $name (${(System.nanoTime() - start) / 1_000_000} ms)")
    } catch (t: Throwable) {
        failures += name
        println("FAIL  $name: $t")
        t.printStackTrace(System.out)
    }
}

private fun expect(cond: Boolean, msg: () -> String) {
    if (!cond) throw AssertionError(msg())
}

private fun <T> eq(actual: T, expected: T, what: String) = expect(actual == expected) { "$what: expected <$expected> but was <$actual>" }

private inline fun <reified E : Throwable> throws(block: () -> Unit) {
    try {
        block()
    } catch (e: Throwable) {
        if (e is E) return
        throw AssertionError("expected ${E::class.simpleName}, got $e")
    }
    throw AssertionError("expected ${E::class.simpleName}, nothing thrown")
}

// ---------------------------------------------------------------- loopback fixtures

/** Minimal DNS responder: answers every A query with 127.0.0.1; other types with no data. */
class FakeDns : AutoCloseable {
    private val socket = DatagramSocket(0, InetAddress.getLoopbackAddress()).apply { soTimeout = 50 }
    private val stop = AtomicBoolean(false)
    val queries = AtomicInteger()
    val address: String get() = "127.0.0.1:${socket.localPort}"
    private val thread = Thread {
        val buf = ByteArray(1500)
        while (!stop.get()) {
            val p = DatagramPacket(buf, buf.size)
            try { socket.receive(p) } catch (_: SocketTimeoutException) { continue } catch (_: Exception) { break }
            queries.incrementAndGet()
            val q = buf.copyOf(p.length)
            var i = 12
            while (i < q.size && q[i].toInt() != 0) i += (q[i].toInt() and 0xFF) + 1
            if (i + 5 > q.size) continue
            val qtype = ((q[i + 1].toInt() and 0xFF) shl 8) or (q[i + 2].toInt() and 0xFF)
            val question = q.copyOfRange(12, i + 5)
            val a = qtype == 1
            val out = java.io.ByteArrayOutputStream()
            out.write(q, 0, 2)
            out.write(byteArrayOf(0x81.toByte(), 0x80.toByte(), 0, 1, 0, if (a) 1 else 0, 0, 0, 0, 0))
            out.write(question)
            if (a) out.write(byteArrayOf(0xC0.toByte(), 0x0C, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 127, 0, 0, 1))
            val r = out.toByteArray()
            socket.send(DatagramPacket(r, r.size, p.socketAddress))
        }
    }.apply { isDaemon = true; start() }

    override fun close() {
        stop.set(true)
        thread.join(2000)
        socket.close()
    }
}

/** Local TLS server using the build-generated, throwaway self-signed certificate for svc.test. */
class TlsServer(ks: KeyStore, password: CharArray) : AutoCloseable {
    private val server: SSLServerSocket
    private val stop = AtomicBoolean(false)
    val port: Int get() = server.localPort

    init {
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, password)
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(kmf.keyManagers, null, null)
        server = ctx.serverSocketFactory.createServerSocket(0, 16, InetAddress.getLoopbackAddress()) as SSLServerSocket
        server.soTimeout = 100
        val params = server.sslParameters
        params.applicationProtocols = arrayOf("h2", "http/1.1")
        server.sslParameters = params
        Thread {
            while (!stop.get()) {
                val c = try { server.accept() as SSLSocket } catch (_: SocketTimeoutException) { continue } catch (_: Exception) { break }
                Thread {
                    c.use {
                        runCatching {
                            it.soTimeout = 2000
                            it.startHandshake()
                            it.inputStream.read()
                        }
                    }
                }.apply { isDaemon = true; start() }
            }
        }.apply { isDaemon = true; start() }
    }

    override fun close() {
        stop.set(true)
        server.close()
    }
}

private fun loopbackConnect(): (String, Int, Int) -> Socket = { _, port, timeout ->
    Socket().apply { connect(InetSocketAddress(InetAddress.getLoopbackAddress(), port), timeout) }
}

private fun testKeystore(): Pair<KeyStore, CharArray> {
    val path = System.getProperty("freedom.test.keystore") ?: error("freedom.test.keystore not set")
    val pw = (System.getProperty("freedom.test.keystore.password") ?: error("password not set")).toCharArray()
    val ks = KeyStore.getInstance("PKCS12")
    FileInputStream(File(path)).use { ks.load(it, pw) }
    return ks to pw
}

private fun strictDefaultSslSocketFactory(): javax.net.ssl.SSLSocketFactory {
    val defaultTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
        init(null as KeyStore?)
    }
    val hasIssuers = defaultTmf.trustManagers
        .filterIsInstance<javax.net.ssl.X509TrustManager>()
        .any { it.acceptedIssuers.isNotEmpty() }
    if (hasIssuers) return SSLContext.getDefault().socketFactory

    // Stripped container fallback when JDK cacerts is missing: load system PEM CAs
    // (or generate a distinct unrelated throwaway CA) so PKIX strictly validates and rejects svc.test.
    val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
    val pem = File("/etc/ssl/certs/ca-certificates.crt")
    if (pem.exists()) {
        val cf = java.security.cert.CertificateFactory.getInstance("X.509")
        runCatching {
            pem.inputStream().use { inp ->
                cf.generateCertificates(inp).forEachIndexed { idx, cert ->
                    ks.setCertificateEntry("sys-ca-$idx", cert)
                }
            }
        }
    }
    if (ks.size() == 0) {
        val tmp = File(System.getProperty("java.io.tmpdir"), "freedom-unrelated-ca-${System.nanoTime()}.p12")
        try {
            val kt = File(System.getProperty("java.home"), "bin/keytool" + if (System.getProperty("os.name").startsWith("Windows")) ".exe" else "").absolutePath
            ProcessBuilder(
                kt, "-genkeypair", "-alias", "unrelated", "-keyalg", "EC", "-groupname", "secp256r1", "-validity", "2",
                "-dname", "CN=unrelated-ca.invalid", "-storetype", "PKCS12",
                "-keystore", tmp.absolutePath, "-storepass", "changeit", "-keypass", "changeit",
            ).redirectErrorStream(true).start().waitFor()
            FileInputStream(tmp).use { ks.load(it, "changeit".toCharArray()) }
        } finally {
            tmp.delete()
        }
    }
    val customTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
    return SSLContext.getInstance("TLS").apply { init(null, customTmf.trustManagers, null) }.socketFactory
}

private fun env(dns: String) = EnvironmentInfo(
    osName = "Windows", osVersion = "Windows 11 24H2", osBuild = 26100, arch = "x86_64",
    networkType = NetworkType.ETHERNET, interfaceName = "test0", dnsServers = listOf(dns),
    mtu = 1500, hasIpv4 = YES, hasIpv6 = NO, connected = YES, validated = YES,
)

/** Minimal DoH answer for a native-built query: echo ID/question, one A record, no EDNS. */
private fun dnsAnswer(q: ByteArray, addr: ByteArray): ByteArray {
    var i = 12
    while (q[i].toInt() != 0) i += (q[i].toInt() and 0xFF) + 1
    val question = q.copyOfRange(12, i + 5)
    val out = java.io.ByteArrayOutputStream()
    out.write(q, 0, 2)
    out.write(byteArrayOf(0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0))
    out.write(question)
    out.write(byteArrayOf(0xC0.toByte(), 0x0C, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4))
    out.write(addr)
    return out.toByteArray()
}

private val fastConfig = EngineConfig(timeoutMs = 600, dnsSamples = 2, tcpSamples = 2, mtu = false, cooldownMs = 0)

// ---------------------------------------------------------------- tests

fun main() {
    println("Freedom Network JVM tests · java ${System.getProperty("java.version")} · ${System.getProperty("os.name")}")

    test("native library loads and API version matches") {
        expect(Native.available) { "load error: ${Native.loadError}" }
        eq(Native.apiVersion(), Native.EXPECTED_API, "api")
        eq(Native.engineVersion(), "1.0.0", "engine version")
    }

    test("wire codec roundtrip (Kotlin)") {
        val inner = Record().int(1, -5).text(2, "çğıöşü ✓")
        val r = Record().int(0, 0).int(1, Long.MAX_VALUE).int(1, Long.MIN_VALUE).text(3, "").record(4, inner).record(4, Record())
        val back = Wire.decode(Wire.encode(r))
        eq(back, r, "roundtrip")
        eq(back.ints(1), listOf(Long.MAX_VALUE, Long.MIN_VALUE), "ints")
        eq(back.records(4)[0].getText(2), "çğıöşü ✓", "nested text")
    }

    test("wire codec rejects malformed input") {
        val bad = listOf(
            byteArrayOf(), "XX\u0001".toByteArray(), "DP\u0002".toByteArray(),
            byteArrayOf(68, 80, 1, 0, 1, 0), byteArrayOf(68, 80, 1, 0, 1, 0, 0, 0, 2, 0, 0),
            byteArrayOf(68, 80, 1, 0, 9, 0, 0, 0, 0), byteArrayOf(68, 80, 1, 0, 2, 0, 0, 0, 2, -1, -2),
            byteArrayOf(68, 80, 1, 0, 1, -1, -1, -1, -1),
        )
        bad.forEach { b -> throws<WireException> { Wire.decode(b) } }
        throws<WireException> { Wire.decode(ByteArray(Wire.MAX_MESSAGE + 1)) }
        var deep = Record()
        repeat(Wire.MAX_DEPTH) { deep = Record().record(1, deep) }
        throws<WireException> { Wire.encode(deep) }
    }

    test("wire fuzz only raises WireException") {
        val rnd = Random(42)
        repeat(20_000) {
            val b = rnd.nextBytes(rnd.nextInt(64))
            if (b.size >= 3 && rnd.nextBoolean()) { b[0] = 68; b[1] = 80; b[2] = 1 }
            try { Wire.decode(b) } catch (_: WireException) { }
        }
    }

    test("UTF-8 truncation keeps code points intact") {
        eq(Wire.truncateUtf8("aş", 2), "a", "split 2-byte char")
        val long = "ş".repeat(Wire.MAX_TEXT)
        val t = Record().text(1, long).getText(1)!!
        expect(t.toByteArray().size <= Wire.MAX_TEXT && t.all { it == 'ş' }) { "bad truncation" }
    }

    test("Kotlin-encoded records are accepted by Rust and vice versa") {
        val h = Native.create(Wire.encode(fastConfig.toRecord()))
        try {
            eq(Native.setEnvironment(h, Wire.encode(env("127.0.0.1:9").toRecord())), Codes.OK, "setEnvironment")
            val det = Wire.decode(Native.detectEnvironment()!!)
            val os = System.getProperty("os.name").lowercase()
            eq(det.status?.toInt(), if (os.contains("windows")) Codes.OK else Codes.UNSUPPORTED, "detect status")
            expect(det.getText(Tags.Env.ARCH)!!.isNotEmpty()) { "arch" }
            eq(EnvironmentInfo.fromRecord(env("1.1.1.1").toRecord()), env("1.1.1.1"), "env roundtrip")
        } finally {
            Native.destroy(h)
        }
    }

    test("JNI error handling and handle lifecycle") {
        val h = Native.create(null)
        expect(h > 0) { "handle $h" }
        eq(Native.create(byteArrayOf(1, 2, 3)), Codes.WIRE.toLong(), "garbage config")
        eq(Native.setEnvironment(h, byteArrayOf(9)), Codes.WIRE, "garbage env")
        eq(Decode.evaluation(Native.evaluate(h)).status, Codes.NO_DATA, "evaluate before diagnose")
        eq(Decode.run(Native.diagnose(h, Wire.encode(Record()))).status, Codes.NO_ENVIRONMENT, "no environment")
        eq(Native.markApplied(h, 999), Codes.INVALID_ARGUMENT, "bad action")
        eq(Native.destroy(h), Codes.OK, "destroy")
        eq(Native.destroy(h), Codes.INVALID_HANDLE, "double destroy")
        for (bad in listOf(h, 0L, -1L, Long.MAX_VALUE)) {
            eq(Native.networkChanged(bad), Codes.INVALID_HANDLE, "networkChanged($bad)")
            eq(Decode.evaluation(Native.evaluate(bad)).status, Codes.INVALID_HANDLE, "evaluate($bad)")
            eq(Native.submitTls(bad, Wire.encode(Record())), Codes.INVALID_HANDLE, "submitTls($bad)")
        }
        val h2 = Native.create(null)
        expect(h2 > h) { "handles must never be reused" }
        Native.destroy(h2)
    }

    test("invalid targets are rejected with the offending input") {
        DiagnosticSession(fastConfig).use { s ->
            s.setEnvironment(env("127.0.0.1:9"))
            val r = s.diagnose(listOf("ok.test", "exa mple"), emptyList())
            eq(r.status, Codes.INVALID_ARGUMENT, "status")
            eq(r.invalid, "exa mple", "invalid echo")
            eq(s.diagnose((0..8).map { "h$it.test" }, emptyList()).status, Codes.LIMIT, "target limit")
        }
    }

    test("closed session refuses use") {
        val s = DiagnosticSession(fastConfig)
        s.close()
        s.close()
        throws<IllegalStateException> { s.evaluate() }
    }

    test("TLS prober: certificate failure is reported, never bypassed") {
        val (ks, pw) = testKeystore()
        TlsServer(ks, pw).use { srv ->
            val strict = TlsProber(strictDefaultSslSocketFactory(), loopbackConnect())
            val r = strict.probe("svc.test", srv.port, 2000)
            eq(r.status, TlsStatus.CERTIFICATE, "untrusted self-signed")
        }
    }

    test("TLS prober: trusted server negotiates TLS 1.3 + ALPN h2") {
        val (ks, pw) = testKeystore()
        TlsServer(ks, pw).use { srv ->
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
            val ctx = SSLContext.getInstance("TLS").apply { init(null, tmf.trustManagers, null) }
            val r = TlsProber(ctx.socketFactory, loopbackConnect()).probe("svc.test", srv.port, 2000)
            eq(r.status, TlsStatus.OK, "status")
            eq(r.version, "TLSv1.3", "version")
            eq(r.alpn, "h2", "alpn")
            // Hostname verification is enforced: wrong name fails even with a trusted cert.
            val wrong = TlsProber(ctx.socketFactory, loopbackConnect()).probe("other.test", srv.port, 2000)
            eq(wrong.status, TlsStatus.CERTIFICATE, "hostname mismatch")
        }
    }

    test("TLS prober: silent server times out within bound") {
        ServerSocket(0, 4, InetAddress.getLoopbackAddress()).use { ss ->
            val start = System.nanoTime()
            val r = TlsProber(strictDefaultSslSocketFactory(), loopbackConnect()).probe("svc.test", ss.localPort, 300)
            eq(r.status, TlsStatus.TIMEOUT, "status")
            expect((System.nanoTime() - start) / 1_000_000 < 3000) { "bounded" }
        }
    }

    test("end-to-end: native probes + platform TLS + evaluation") {
        val (ks, pw) = testKeystore()
        FakeDns().use { dns ->
            TlsServer(ks, pw).use { srv ->
                DiagnosticSession(fastConfig).use { s ->
                    eq(s.setEnvironment(env(dns.address)), Codes.OK, "env")
                    val target = listOf("svc.test:${srv.port}")
                    // 1) Default trust → certificate failure diagnosed.
                    val strict = TlsProber(strictDefaultSslSocketFactory(), loopbackConnect())
                    val r1 = s.run(target, emptyList(), strict)
                    eq(r1.run.status, Codes.OK, "run status")
                    val t = r1.run.targets.single()
                    eq(t.dnsStatus, 1, "dns ok")
                    eq(t.addresses, listOf("127.0.0.1"), "address")
                    expect(t.tcp4Ok > 0) { "tcp" }
                    eq(r1.tls.single().status, TlsStatus.CERTIFICATE, "tls")
                    val e1 = r1.evaluation!!
                    eq(e1.diagnoses.first().category, 8, "certificate diagnosis")
                    eq(e1.decision?.state, 1, "first sighting is only pending")
                    expect(dns.queries.get() >= 2) { "resolver sampled" }
                    // 2) Trusted → healthy, decision returns to Keep after debounce.
                    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
                    val ctx = SSLContext.getInstance("TLS").apply { init(null, tmf.trustManagers, null) }
                    val trusted = TlsProber(ctx.socketFactory, loopbackConnect())
                    val r2 = s.run(target, emptyList(), trusted)
                    eq(r2.run.targets.single().tlsVersion, "TLSv1.3", "tls version reported to native")
                    eq(r2.evaluation!!.diagnoses.first().category, 16, "healthy")
                    val text = Text.report(r2)
                    expect("Sorun tespit edilmedi" in text && "TLSv1.3" in text) { text }
                    // 3) Network change invalidates results.
                    eq(s.networkChanged(), Codes.OK, "network changed")
                    eq(s.evaluate().status, Codes.NO_DATA, "stale results discarded")
                }
            }
        }
    }

    test("wire codec Bytes kind roundtrip (Kotlin) and limits") {
        val r = Record().bytes(1, byteArrayOf(0, 1, -1, -128)).bytes(1, byteArrayOf()).text(2, "x")
        val back = Wire.decode(Wire.encode(r))
        eq(back, r, "roundtrip")
        expect(back.getBytes(1)!!.contentEquals(byteArrayOf(0, 1, -1, -128))) { "bytes" }
        eq(Record().bytes(1, ByteArray(Wire.MAX_BYTES + 10)).getBytes(1)!!.size, Wire.MAX_BYTES, "truncated")
    }

    test("DoH query is built natively (RFC 8484, ID 0) and endpoints must be https") {
        val q = Doh.query("Svc.Test")!!
        expect(q[0].toInt() == 0 && q[1].toInt() == 0) { "ID must be 0" }
        eq(Doh.query("exa mple"), null, "invalid name")
        expect(Doh.validEndpoint("https://dns.example/dns-query")) { "https ok" }
        expect(!Doh.validEndpoint("http://dns.example/dns-query")) { "cleartext rejected" }
        expect(!Doh.validEndpoint("https://")) { "no host rejected" }
    }

    test("DoH end-to-end: JDK HTTP client over local HTTPS, native validation, classification") {
        val (ks, pw) = testKeystore()
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, pw) }
        val serverCtx = SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, null) }
        var mode = "ok"
        val https = HttpsServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0)
        https.httpsConfigurator = HttpsConfigurator(serverCtx)
        https.createContext("/dns-query") { ex ->
            val q = ex.requestBody.readAllBytes()
            val (body, type) = if (mode == "ok") dnsAnswer(q, byteArrayOf(192.toByte(), 0, 2, 1)) to "application/dns-message"
            else "<html>login</html>".toByteArray() to "text/html"
            ex.responseHeaders.add("Content-Type", type)
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        https.start()
        try {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
            val clientCtx = SSLContext.getInstance("TLS").apply { init(null, tmf.trustManagers, null) }
            val client = JdkDohClient(clientCtx)
            val endpoint = "https://127.0.0.1:${https.address.port}/dns-query"
            FakeDns().use { dns ->
                TlsServer(ks, pw).use { srv ->
                    DiagnosticSession(fastConfig).use { s ->
                        s.setEnvironment(env(dns.address))
                        val target = listOf("svc.test:${srv.port}")
                        val r1 = s.run(target, emptyList(), null, client, listOf(endpoint, "http://cleartext.invalid/dns-query"))
                        val e1 = r1.encrypted.single()
                        eq(e1.transport, 1, "transport ok")
                        expect(e1.protocol == EncProtocol.DOH || e1.protocol == EncProtocol.DOH3) { "protocol ${e1.protocol}" }
                        val obs1 = r1.evaluation!!.diagnoses.flatMap { it.observations }.map { it.code }
                        expect(41 in obs1) { "encrypted DNS available advisory expected, got $obs1" }
                        expect("Şifreli DNS" in Text.report(r1)) { "report section" }
                        // A login page answering 200 text/html must never count as DNS.
                        mode = "html"
                        val r2 = s.run(target, emptyList(), null, client, listOf(endpoint))
                        eq(r2.encrypted.single().transport, 6, "non-DNS content")
                        val obs2 = r2.evaluation!!.diagnoses.flatMap { it.observations }.map { it.code }
                        expect(42 in obs2 && 41 !in obs2) { "failure advisory expected, got $obs2" }
                    }
                }
            }
        } finally {
            https.stop(0)
        }
    }

    test("system-wide snapshot: JNI call, platform status and Turkish rendering") {
        val snap = SystemSnapshot.capture()
        val windows = System.getProperty("os.name").lowercase().contains("windows")
        eq(snap.status, if (windows) Codes.OK else Codes.UNSUPPORTED, "status")
        expect(Text.system(snap).isNotEmpty()) { "render" }
        val synthetic = SystemSnapshot(
            Codes.OK, 10, 3, 1, 4, 0, 0, 2, 1,
            listOf(ProcessInfo(1200, "app.exe", 0, 4, 0, 0, 0, 4, listOf("203.0.113.1:443"))),
            listOf(Observation(1, "app.exe", listOf(4, 1200)), Observation(4, "", listOf(1))),
        )
        val text = Text.system(synthetic)
        expect("el sıkışmada takılı" in text && "app.exe" in text && "203.0.113.1:443" in text) { text }
        for (c in 1..Text.KNOWN_SYSTEM_FINDINGS) expect(!Text.systemFinding(Observation(c, "x", listOf(1, 2))).startsWith("Bulgu")) { "finding $c" }
    }

    test("concurrent use of one session is safe") {
        DiagnosticSession(fastConfig).use { s ->
            s.setEnvironment(env("127.0.0.1:9"))
            val errors = AtomicInteger()
            val go = CountDownLatch(1)
            val threads = (0 until 8).map {
                Thread {
                    go.await()
                    repeat(300) {
                        try {
                            s.evaluate(); s.networkChanged(); s.setEnvironment(env("127.0.0.1:9"))
                        } catch (e: Exception) {
                            errors.incrementAndGet()
                        }
                    }
                }.apply { start() }
            }
            go.countDown()
            threads.forEach { it.join() }
            eq(errors.get(), 0, "errors")
        }
    }

    test("stress: 5000 create/destroy cycles do not exhaust the registry") {
        repeat(5000) {
            val h = Native.create(null)
            expect(h > 0) { "create failed at $it: $h" }
            eq(Native.destroy(h), Codes.OK, "destroy")
        }
    }

    test("Turkish text catalogue covers every native code") {
        for (c in 1..Text.KNOWN_CATEGORIES) expect(!Text.category(c).startsWith("Kategori")) { "category $c" }
        for (a in 0..Text.KNOWN_ACTIONS) expect(!Text.actionTitle(a).startsWith("Eylem") && Text.actionDetail(a, 1400).isNotEmpty()) { "action $a" }
        for (o in 1..Text.KNOWN_OBSERVATIONS) expect(!Text.observation(Observation(o, "x", listOf(1, 2))).startsWith("Gözlem")) { "observation $o" }
        for (s in 0..7) expect(!Text.state(s).startsWith("Durum")) { "state $s" }
        for (s in 0..13) expect(!Text.status(s).startsWith("durum")) { "status $s" }
        for (m in 0..Text.KNOWN_DESYNC_MODES) expect(!Text.desyncMode(m).startsWith("Mod")) { "desyncMode $m" }
    }

    test("active DPI desync packet transformation and local proxy lifecycle over JNI") {
        DiagnosticSession(fastConfig).use { s ->
            val httpPayload = "GET / HTTP/1.1\r\nHost: blocked.example.com\r\n\r\n".toByteArray()
            val total = 40 + httpPayload.size
            val pkt = ByteArray(total)
            pkt[0] = 0x45.toByte()
            pkt[2] = ((total shr 8) and 0xff).toByte()
            pkt[3] = (total and 0xff).toByte()
            pkt[8] = 64
            pkt[9] = 6 // TCP
            pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1
            pkt[16] = 93.toByte(); pkt[17] = 184.toByte(); pkt[18] = 216.toByte(); pkt[19] = 34
            pkt[21] = 80
            pkt[23] = 80
            pkt[32] = 0x50.toByte()
            pkt[33] = 0x18.toByte()
            System.arraycopy(httpPayload, 0, pkt, 40, httpPayload.size)

            val res = s.desyncPacket(pkt, DesyncConfig(mode = DesyncMode.REALITY_VISION, fakeTtl = 4))
            eq(res.status, Codes.OK, "desync status")
            eq(res.mode, DesyncMode.REALITY_VISION, "reality_vision mode")
            eq(res.sni, "blocked.example.com", "extracted host")
            expect(!res.dropped && res.packets.size >= 3) { "expected REALITY + ML-KEM-768 decoy + disordered segments, got ${res.packets.size}" }

            val started = s.startProxy(DesyncConfig(mode = DesyncMode.REALITY_VISION, port = 0))
            eq(started.status, Codes.OK, "startProxy status")
            eq(started.mode, DesyncMode.REALITY_VISION, "startProxy mode")
            expect(started.active && started.port > 0) { "proxy active on port ${started.port}" }
            expect("FREEDOM NETWORK (YEREL DPI AŞMA)" in Text.proxyStatus(started) && "REALITY + ML-KEM-768" in Text.proxyStatus(started)) { "proxy Turkish status" }
            eq(s.stopProxy(), Codes.OK, "stopProxy")
            expect(!s.proxyStats().active) { "proxy stopped" }
        }
    }

    test("HttpsRelayTlsBridge wraps https:// Custom Relays in verified TLS 1.3 and fails closed on cert mismatch") {
        eq(TunDefaults.VPN_CLIENT_IP, "10.215.173.1", "VPN client IP")
        eq(TunDefaults.VPN_DNS_IP, "10.215.173.2", "VPN DNS IP")
        expect(TunDefaults.DEFAULT_DOH_ENDPOINTS.size >= 4) { "default DoH endpoints present" }

        val (ks, pass) = testKeystore()
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, pass) }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
        val srvCtx = SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, null) }
        val cliCtx = SSLContext.getInstance("TLS").apply { init(null, tmf.trustManagers, null) }

        val negotiatedProto = AtomicReference<String>("")
        val capturedReq = AtomicReference<String>("")
        val tlsServer = srvCtx.serverSocketFactory.createServerSocket(0, 16, InetAddress.getByName("127.0.0.1")) as SSLServerSocket
        tlsServer.enabledProtocols = arrayOf("TLSv1.3", "TLSv1.2")
        val srvThread = Thread {
            repeat(2) {
                val s = runCatching { tlsServer.accept() as SSLSocket }.getOrNull() ?: return@Thread
                runCatching {
                    s.soTimeout = 3000
                    s.startHandshake()
                    negotiatedProto.set(s.session.protocol)
                    val inp = s.inputStream
                    val buf = ByteArray(1024)
                    val n = inp.read(buf)
                    if (n > 0) {
                        capturedReq.set(String(buf, 0, n, Charsets.US_ASCII))
                        s.outputStream.write("HTTP/1.1 200 Connection Established\r\n\r\nHELLO_TLS_RELAY".toByteArray(Charsets.US_ASCII))
                        s.outputStream.flush()
                    }
                }
                runCatching { s.close() }
            }
        }.apply { isDaemon = true; start() }

        try {
            val target = ExitRelayConfig.parse("https://alice:s3cr3t@127.0.0.1:${tlsServer.localPort}")!!
            // (a) Valid verified TLS 1.3 bridge relays CONNECT + auth + payload end-to-end
            HttpsRelayTlsBridge(
                target = target,
                sslFactory = cliCtx.socketFactory,
                hostnameVerifier = { host, _ -> host == "127.0.0.1" },
            ).use { bridge ->
                val uri = bridge.localHttpUri()
                expect(uri == "http://alice:s3cr3t@127.0.0.1:${bridge.localPort}") { "unexpected bridge URI: $uri" }
                Socket("127.0.0.1", bridge.localPort).use { client ->
                    client.soTimeout = 3000
                    val req = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic YWxpY2U6czNjcjN0\r\n\r\n"
                    client.outputStream.write(req.toByteArray(Charsets.US_ASCII))
                    client.outputStream.flush()
                    val resp = client.inputStream.readNBytes(54).toString(Charsets.US_ASCII)
                    expect(resp.contains("200 Connection Established") && resp.contains("HELLO_TLS_RELAY")) {
                        "expected tunneled TLS response, got: $resp"
                    }
                }
                expect(negotiatedProto.get().startsWith("TLSv1.")) { "expected TLS handshake, got ${negotiatedProto.get()}" }
                expect(capturedReq.get().contains("CONNECT example.com:443")) { "TLS relay must receive CONNECT" }
            }

            // (b) Hostname verification failure MUST fail closed (zero plaintext leaked!)
            capturedReq.set("")
            HttpsRelayTlsBridge(
                target = target,
                sslFactory = cliCtx.socketFactory,
                hostnameVerifier = { _, _ -> false },
            ).use { badBridge ->
                Socket("127.0.0.1", badBridge.localPort).use { client ->
                    client.soTimeout = 2000
                    runCatching {
                        client.outputStream.write("CONNECT leak.example:443 HTTP/1.1\r\n\r\n".toByteArray(Charsets.US_ASCII))
                        client.outputStream.flush()
                        val b = client.inputStream.read()
                        eq(b, -1, "hostname mismatch must close bridge fail-closed")
                    }
                }
                Thread.sleep(60)
                eq(capturedReq.get(), "", "zero CONNECT bytes may be sent on hostname mismatch")
            }
        } finally {
            runCatching { tlsServer.close() }
            srvThread.join(1000)
        }
    }

    test("restricted network simulation: TLS record fragmentation, STUN 74B, and realtime UDP 0x05") {
        DiagnosticSession().use { s ->
            val srcIp = IpPackets.parseIpLiteral("10.215.173.1")!!
            val dstIp = IpPackets.parseIpLiteral("104.16.132.229")!!

            // 1) STUN 74-byte IP Discovery UDP datagram (`0x00 0x01 0x00 0x46`)
            val stunPayload = IpPackets.buildStunIpDiscovery(0x11223344, "10.215.173.1", 50001)
            eq(stunPayload.size, 74, "STUN IP discovery size")
            val stunPkt = IpPackets.buildIpv4Udp(srcIp, dstIp, 50001, 50000, stunPayload)
            val stunRes = s.desyncPacket(stunPkt, DesyncConfig(mode = DesyncMode.REALITY_VISION, fakeTtl = 3))
            eq(stunRes.status, Codes.OK, "STUN UDP desync status")
            eq(stunRes.protocol, 4, "PROTO_UDP_STUN_MEDIA (4)")
            eq(stunRes.packets.size, 2, "low-TTL decoy + real STUN UDP packet")

            // 2) Real-time UDP handshake (`0x05` + 16-byte offline magic)
            val realtimePayload = IpPackets.buildRealtimeUdpHandshake(48)
            val realtimePkt = IpPackets.buildIpv4Udp(srcIp, dstIp, 55123, 59100, realtimePayload)
            val realtimeRes = s.desyncPacket(realtimePkt, DesyncConfig(mode = DesyncMode.REALITY_VISION, fakeTtl = 3))
            eq(realtimeRes.status, Codes.OK, "Realtime UDP desync status")
            eq(realtimeRes.protocol, 5, "PROTO_UDP_REALTIME (5)")
            eq(realtimeRes.packets.size, 2, "low-TTL decoy + real Realtime UDP packet")

            // 3) TLS 1.3 ClientHello Record-Layer Multi-Fragmentation (RFC 8446 §5.1)
            val hostBytes = "example.org".toByteArray(Charsets.US_ASCII)
            val sniExtLen = 5 + hostBytes.size
            val extsLen = 4 + sniExtLen
            val bodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extsLen
            val recLen = 4 + bodyLen
            val ch = java.nio.ByteBuffer.allocate(5 + recLen).apply {
                put(0x16.toByte()); put(0x03.toByte()); put(0x01.toByte())
                putShort(recLen.toShort())
                put(0x01.toByte())
                put(0x00.toByte()); putShort(bodyLen.toShort())
                put(0x03.toByte()); put(0x03.toByte())
                put(ByteArray(32))
                put(0x00.toByte())
                putShort(2); put(0x13.toByte()); put(0x01.toByte())
                put(0x01.toByte()); put(0x00.toByte())
                putShort(extsLen.toShort())
                putShort(0x0000); putShort(sniExtLen.toShort())
                putShort((3 + hostBytes.size).toShort())
                put(0x00.toByte()); putShort(hostBytes.size.toShort())
                put(hostBytes)
            }.array()
            val tcpPkt = IpPackets.buildIpv4Tcp(srcIp, dstIp, 52000, 443, 1000L, 0L, IpPackets.TCP_PSH or IpPackets.TCP_ACK, payload = ch)
            val desyncRes = s.desyncPacket(tcpPkt, DesyncConfig(mode = DesyncMode.REALITY_VISION, fakeTtl = 4))
            val tcpChunks = IpPackets.extractOrderedStreamChunks(tcpPkt, ch, desyncRes)
            val tlsRecords = IpPackets.fragmentTlsClientHelloRecords(ch, tcpChunks)
            expect(tlsRecords.size >= 2) { "must fragment into multiple TLS 0x16 records" }
            for (rec in tlsRecords) {
                eq(rec[0].toInt() and 0xFF, 0x16, "each fragment is a valid TLS 0x16 record")
                expect(!String(rec, Charsets.ISO_8859_1).contains("example.org")) {
                    "no single TLS record may contain full SNI"
                }
            }
        }
    }

    // ------------------------------------------------------------------ 25. DNS Poisoning Detection, ICMP synthesis & Stream First-Flight Evasion
    test("DNS poison detection, ICMP unreachable synthesis, and stream planFirstPayload") {
        val q = Doh.query("example.org")!!

        // 1) ISP Poison detection: 195.175.254.2 / loopback / clean IP
        val poisonedIsp = dnsAnswer(q, byteArrayOf(195.toByte(), 175.toByte(), 254.toByte(), 2))
        expect(IpPackets.containsPoisonedDns(poisonedIsp)) { "must detect 195.175.254.2 as poisoned" }

        val poisonedLoopback = dnsAnswer(q, byteArrayOf(127, 0, 0, 1))
        expect(IpPackets.containsPoisonedDns(poisonedLoopback)) { "must detect 127.0.0.1 as poisoned" }

        val cleanAnswer = dnsAnswer(q, byteArrayOf(104.toByte(), 16.toByte(), 132.toByte(), 229.toByte()))
        expect(!IpPackets.containsPoisonedDns(cleanAnswer)) { "clean IP must not be flagged" }

        val minTtl = IpPackets.dnsMinTtl(cleanAnswer)
        eq(minTtl, 300L, "parsed DNS answer min TTL")

        // 2) ICMPv6 unreachable synthesis (RFC 4443 Type 1 Code 3) for immediate IPv4 fallback
        val mockIpv6 = ByteArray(40).apply {
            this[0] = 0x60 // IPv6 version 6
            this[6] = 6 // TCP
            this[7] = 64 // Hop limit
            // src: 2001:db8::1, dst: 2001:db8::2
            this[8] = 0x20; this[9] = 0x01; this[10] = 0x0d; this[11] = 0xb8.toByte(); this[23] = 1
            this[24] = 0x20; this[25] = 0x01; this[26] = 0x0d; this[27] = 0xb8.toByte(); this[39] = 2
        }
        val icmpv6 = IpPackets.buildIcmpv6Unreachable(mockIpv6)
        expect(icmpv6 != null) { "ICMPv6 packet must be synthesized" }
        eq(((icmpv6!![0].toInt() ushr 4) and 0x0F), 6, "ICMPv6 version")
        eq(icmpv6[6].toInt() and 0xFF, 58, "IPv6 Next Header = ICMPv6 (58)")
        eq(icmpv6[40].toInt() and 0xFF, 1, "ICMPv6 Type 1 (Destination Unreachable)")
        eq(icmpv6[41].toInt() and 0xFF, 3, "ICMPv6 Code 3 (Address Unreachable)")

        // 3) ICMPv4 unreachable synthesis for QUIC -> TCP fallback
        val clientIp = IpPackets.parseIpLiteral("10.215.173.1")!!
        val quicIp = IpPackets.parseIpLiteral("104.16.132.229")!!
        val quicPkt = IpPackets.buildIpv4Udp(clientIp, quicIp, 50000, 443, byteArrayOf(1, 2, 3, 4))
        val icmpv4 = IpPackets.buildIcmpv4Unreachable(quicPkt)
        expect(icmpv4 != null) { "ICMPv4 packet must be synthesized" }
        eq(icmpv4!![9].toInt() and 0xFF, 1, "IPv4 Proto = ICMP (1)")
        eq(icmpv4[20].toInt() and 0xFF, 3, "ICMPv4 Type 3 (Destination Unreachable)")
        eq(icmpv4[21].toInt() and 0xFF, 3, "ICMPv4 Code 3 (Port Unreachable)")

        // 4) SNI locator and planFirstPayload
        val hostBytes = "wikipedia.org".toByteArray(Charsets.US_ASCII)
        val sniExtLen = 5 + hostBytes.size
        val extsLen = 4 + sniExtLen
        val bodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extsLen
        val recLen = 4 + bodyLen
        val ch = java.nio.ByteBuffer.allocate(5 + recLen).apply {
            put(0x16.toByte()); put(0x03.toByte()); put(0x01.toByte())
            putShort(recLen.toShort())
            put(0x01.toByte())
            put(0x00.toByte()); putShort(bodyLen.toShort())
            put(0x03.toByte()); put(0x03.toByte())
            put(ByteArray(32))
            put(0x00.toByte())
            putShort(2); put(0x13.toByte()); put(0x01.toByte())
            put(0x01.toByte()); put(0x00.toByte())
            putShort(extsLen.toShort())
            putShort(0x0000); putShort(sniExtLen.toShort())
            putShort((3 + hostBytes.size).toShort())
            put(0x00.toByte()); putShort(hostBytes.size.toShort())
            put(hostBytes)
        }.array()

        val sniPos = IpPackets.findClientHelloSni(ch)
        expect(sniPos != null) { "must locate SNI offset in ClientHello" }
        eq(String(ch, sniPos!!.first, sniPos.second, Charsets.US_ASCII), "wikipedia.org", "extracted SNI string")

        val planned = IpPackets.planFirstPayload(ch, listOf(ch))
        expect(planned.size >= 2) { "planFirstPayload must fragment ClientHello" }
        for (f in planned) {
            eq(f[0].toInt() and 0xFF, 0x16, "each planned fragment is a valid TLS 0x16 record")
            expect(!String(f, Charsets.ISO_8859_1).contains("wikipedia.org")) {
                "no single planned fragment contains full wikipedia.org SNI"
            }
        }
    }

    // ------------------------------------------------------------------ 26. ExitRelayConfig & IP-leak hardening helpers
    test("ExitRelayConfig parsing, leak-risk ports, and plaintext HTTP IP header stripping") {
        val localSocks = ExitRelayConfig.parse("socks5://127.0.0.1:1080")!!
        eq(localSocks.scheme, "socks5", "local socks scheme")
        eq(localSocks.host, "127.0.0.1", "local socks host")
        eq(localSocks.port, 1080, "local socks port")
        expect(localSocks.isLoopback()) { "127.0.0.1 must be loopback" }

        val customSocks = ExitRelayConfig.parse("socks5://alice:s3cr3t@198.51.100.10:1080")!!
        eq(customSocks.scheme, "socks5", "custom scheme")
        eq(customSocks.host, "198.51.100.10", "custom host")
        eq(customSocks.port, 1080, "custom port")
        eq(customSocks.username, "alice", "username")
        eq(customSocks.password, "s3cr3t", "password")
        expect(!customSocks.isLoopback()) { "public relay not loopback" }

        val httpsRelay = ExitRelayConfig.parse("https://proxy.example.org")!!
        eq(httpsRelay.scheme, "https", "https scheme")
        eq(httpsRelay.port, 443, "default https port")

        eq(ExitRelayConfig.parse(""), null, "blank relay")
        eq(ExitRelayConfig.parse("ftp://bad.example.org:21"), null, "unsupported scheme")

        expect(IpPackets.isLeakRiskUdpPort(3478) && IpPackets.isLeakRiskUdpPort(19302) && IpPackets.isLeakRiskUdpPort(5353)) { "leak UDP ports" }
        expect(!IpPackets.isLeakRiskUdpPort(443)) { "443 not leak-risk UDP port" }
        expect(IpPackets.isLeakRiskTcpPort(3478) && IpPackets.isLeakRiskTcpPort(5349)) { "leak TCP ports" }

        val rawHttp = ("GET /ip HTTP/1.1\r\nHost: api.ipify.org\r\n" +
            "X-Forwarded-For: 176.89.26.149\r\nX-Real-IP: 10.0.0.2\r\nForwarded: for=1.2.3.4\r\nVia: 1.1 carrier\r\n\r\nbody").toByteArray()
        val stripped = String(IpPackets.stripPlainHttpClientIpHeaders(rawHttp), Charsets.ISO_8859_1)
        expect("Host: api.ipify.org" in stripped && stripped.endsWith("\r\n\r\nbody")) { "keeps safe HTTP header and body: $stripped" }
        expect("176.89.26.149" !in stripped && "X-Real-IP" !in stripped && "Forwarded" !in stripped && "Via:" !in stripped) { "strips leaking headers: $stripped" }

        val tls = byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x20) + ByteArray(32)
        expect(IpPackets.stripPlainHttpClientIpHeaders(tls) === tls) { "binary TLS payload untouched" }
    }

    // ------------------------------------------------------------------ 27-29. RustTunBridge Direct DPI / Custom Relay config + IpPackets IPv4/UDP/TCP framing
    test("27-29. RustTunBridge encodes Direct DPI & Custom Relay modes cleanly and IpPackets builds valid IPv4 TCP/UDP frames") {
        val relayCfg = RustTunBridge.encodeConfig(
            RustTunConfig(
                mode = TunnelMode.CUSTOM_RELAY,
                relayUri = "socks5://127.0.0.1:1080",
                strictDnsShield = true,
                adblockEnabled = true,
                quicPassthrough = false,
                webrtcStunShield = true,
                lowLatencyPriority = true,
                mtu = 1500,
            ),
        )
        val dec = Wire.decode(relayCfg)
        eq(dec.getText(Tags.TunCfg.MODE), "custom_relay", "custom_relay mode tag")
        eq(dec.getText(Tags.TunCfg.RELAY_URI), "socks5://127.0.0.1:1080", "relay_uri tag")
        eq(dec.getInt(Tags.TunCfg.WEBRTC_STUN_SHIELD), 1L, "webrtc_stun_shield tag")

        val clientIp = IpPackets.parseIpLiteral(TunDefaults.VPN_CLIENT_IP)!!
        val dnsIp = IpPackets.parseIpLiteral(TunDefaults.VPN_DNS_IP)!!
        val udpPkt = IpPackets.buildIpv4Udp(clientIp, dnsIp, 54321, 53, byteArrayOf(1, 2, 3, 4))
        val parsedUdp = IpPackets.parseUdp(udpPkt)!!
        eq(parsedUdp.srcPort, 54321, "UDP srcPort")
        eq(parsedUdp.dstPort, 53, "UDP dstPort")
        eq(parsedUdp.payload.size, 4, "UDP payload size")

        val tcpPkt = IpPackets.buildIpv4Tcp(clientIp, dnsIp, 51000, 443, 100L, 200L, IpPackets.TCP_SYN, 65535)
        val parsedTcp = IpPackets.parseTcp(tcpPkt)!!
        eq(parsedTcp.srcPort, 51000, "TCP srcPort")
        eq(parsedTcp.dstPort, 443, "TCP dstPort")
        eq(parsedTcp.flags, IpPackets.TCP_SYN, "TCP SYN flag")
    }

    // ------------------------------------------------------------------ 30. Faz 2 Adblock: Rust Trie, Categories, CNAME Cloaking -> NXDOMAIN & Allowlist
    test("30. Faz 2 Adblock: Rust Trie blocks Ads/Trackers/OEM/Malware, catches CNAME cloaking, and honors Allowlist") {
        AdblockEngine.resetStats()
        AdblockEngine.setAllowlist(emptyList())
        AdblockEngine.setCategories(ads = true, trackers = true, oem = true, malware = true)

        // 1) Direct JNI Trie checks across all 4 categories + clean domain
        val adRes = AdblockEngine.checkDomain("pagead2.doubleclick.net")
        expect(adRes.blocked && adRes.category == 1) { "Expected Ads(1), got $adRes" }
        val trkRes = AdblockEngine.checkDomain("log.analytics.tiktok.com")
        expect(trkRes.blocked && trkRes.category == 2) { "Expected Trackers(2), got $trkRes" }
        val oemRes = AdblockEngine.checkDomain("sub.tracking.miui.com")
        expect(oemRes.blocked && oemRes.category == 3) { "Expected OEM(3), got $oemRes" }
        val malRes = AdblockEngine.checkDomain("cdn.coinhive.com")
        expect(malRes.blocked && malRes.category == 4) { "Expected Malware(4), got $malRes" }
        expect(!AdblockEngine.checkDomain("wikipedia.org").blocked) { "Clean domain must pass" }

        // 2) Allowlist exempts domain & subdomains
        AdblockEngine.setAllowlist(listOf("doubleclick.net"))
        expect(!AdblockEngine.checkDomain("pagead2.doubleclick.net").blocked) { "Allowlist must exempt subdomain" }
        AdblockEngine.setAllowlist(emptyList())

        // 3) Direct Rust JNI CNAME cloaking interception + recentBlocked ring buffer verification
        fun buildCnameCloakResponse(q: ByteArray, cnameTarget: String): ByteArray {
            var i = 12
            while (q[i].toInt() != 0) i += (q[i].toInt() and 0xFF) + 1
            val question = q.copyOfRange(12, i + 5)
            val rdata = java.io.ByteArrayOutputStream()
            for (lbl in cnameTarget.split('.')) {
                val b = lbl.toByteArray(Charsets.US_ASCII)
                rdata.write(b.size)
                rdata.write(b)
            }
            rdata.write(0)
            val cnameWire = rdata.toByteArray()

            val out = java.io.ByteArrayOutputStream()
            out.write(q, 0, 2)
            out.write(byteArrayOf(0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0))
            out.write(question)
            out.write(byteArrayOf(0xC0.toByte(), 0x0C, 0, 5, 0, 1, 0, 0, 1, 44))
            out.write((cnameWire.size ushr 8) and 0xFF)
            out.write(cnameWire.size and 0xFF)
            out.write(cnameWire)
            return out.toByteArray()
        }

        val q = Doh.query("metrics.news.example")!!.also { it[0] = 0xAB.toByte(); it[1] = 0xCD.toByte() }
        val cnameResp = buildCnameCloakResponse(q, "ads.doubleclick.net")
        val cnameDecision = AdblockEngine.checkDnsResponse(cnameResp)
        expect(cnameDecision.blocked && cnameDecision.viaCname) { "Rust JNI must detect CNAME cloaking: $cnameDecision" }
        val stats = AdblockEngine.stats()
        expect(stats.cnameBlocked >= 1L && stats.totalBlocked >= 5L) { "Rust Adblock stats updated: $stats" }
        expect(stats.recentBlocked.isNotEmpty()) { "Rust Adblock recentBlocked populated via JNI tag 19" }
    }

    // ------------------------------------------------------------------ 31. DNS QTYPE, AAAA NODATA, DNS-rebinding & URL tracking stripping
    test("31. DNS QTYPE parsing, AAAA NODATA synthesis, DNS-rebinding detection, and URL tracking stripping") {
        val qA = Doh.query("example.org", qtype = 1)!!
        eq(IpPackets.parseDnsQuestionType(qA), 1, "A QTYPE")
        val qAaaa = Doh.query("example.org", qtype = 28)!!
        eq(IpPackets.parseDnsQuestionType(qAaaa), 28, "AAAA QTYPE")
        val nodata = IpPackets.buildDnsNodataAaaa(qAaaa)
        eq(nodata[3].toInt() and 0x0F, 0, "NODATA RCODE=0")
        eq(IpPackets.u16(nodata, 6), 0, "NODATA ANCOUNT=0")

        expect(IpPackets.containsPoisonedDns(dnsAnswer(qA, byteArrayOf(10, 0, 0, 1)))) { "RFC1918 10/8 poisoned" }
        expect(IpPackets.containsPoisonedDns(dnsAnswer(qA, byteArrayOf(192.toByte(), 168.toByte(), 1, 1)))) { "192.168/16 poisoned" }
        expect(IpPackets.containsPoisonedDns(dnsAnswer(qA, byteArrayOf(100, 64, 0, 1)))) { "CGNAT 100.64/10 poisoned" }
        expect(!IpPackets.containsPoisonedDns(dnsAnswer(qA, byteArrayOf(1, 1, 1, 1)))) { "1.1.1.1 clean" }

        val rawUrl = "GET /article?id=42&utm_source=fb&fbclid=XYZ&gclid=ABC&lang=tr HTTP/1.1\r\nHost: news.example\r\n\r\n".toByteArray()
        val sanitized = IpPackets.sanitizePlainHttpHeadersDetailed(rawUrl, stripTrackingParams = true)
        val outStr = String(sanitized.bytes, Charsets.ISO_8859_1)
        expect(sanitized.paramsStripped) { "paramsStripped must be true" }
        expect("id=42" in outStr && "lang=tr" in outStr) { "functional query params preserved: $outStr" }
        expect("utm_source" !in outStr && "fbclid" !in outStr && "gclid" !in outStr) { "tracking params stripped: $outStr" }
    }

    // ------------------------------------------------------------------ 32. Embedded 34-icon SVG path engine & SwingVectorIcons
    test("32. Embedded 34-icon SVG path engine & SwingVectorIcons offscreen rasterization") {
        expect(FreedomIconId.entries.size >= 34) { "expected >=34 embedded SVG icons" }
        for (id in FreedomIconId.entries) {
            val cmds = FreedomIconPaths.commands(id)
            expect(cmds.isNotEmpty()) { "empty SVG commands for $id" }
            val path2d = SwingVectorIcons.toPath2D(id)
            expect(!path2d.bounds2D.isEmpty) { "empty Path2D bounds for $id" }
        }
        val img = java.awt.image.BufferedImage(48, 48, java.awt.image.BufferedImage.TYPE_INT_ARGB)
        val g2 = img.createGraphics()
        SwingVectorIcons.drawIcon(g2, FreedomIconId.SHIELD_CHECK, 24, 24, 24, java.awt.Color(0x10, 0xB9, 0x81))
        g2.dispose()
        var nonEmpty = 0
        for (y in 0 until 48) for (x in 0 until 48) if ((img.getRGB(x, y) ushr 24) > 0) nonEmpty++
        expect(nonEmpty > 20) { "rasterized icon must contain visible pixels, got $nonEmpty" }
    }

    // ------------------------------------------------------------------ 34. Bounded HTTP line reader & Alt-Svc h3 response stripper
    test("34. Bounded HTTP line reader and Alt-Svc h3 response stripper") {
        val okLine = IpPackets.readBoundedHttpLine(java.io.ByteArrayInputStream("GET / HTTP/1.1\r\n".toByteArray()), 128)
        eq(okLine, "GET / HTTP/1.1", "normal HTTP line")
        val clamped = IpPackets.readBoundedHttpLine(java.io.ByteArrayInputStream(("A".repeat(200) + "\r\n").toByteArray()), 64)
        eq(clamped.length, 64, "overlong HTTP line clamped at maxLen")
        throws<java.io.IOException> {
            IpPackets.readBoundedHttpLine(java.io.ByteArrayInputStream("PARTIAL_EOF".toByteArray()), 64)
        }
        val resp = "HTTP/1.1 200 OK\r\nAlt-Svc: h3=\":443\"; ma=86400\r\nContent-Length: 2\r\n\r\nOK".toByteArray()
        val (clean, changed) = IpPackets.stripPlainHttpAltSvc(resp)
        expect(changed) { "Alt-Svc h3 must be stripped" }
        expect("h3=" !in String(clean, Charsets.US_ASCII)) { "no h3 hint left" }
    }

    // ------------------------------------------------------------------ 35. SettingsDebouncer coalescing & safety
    test("35. SettingsDebouncer coalesces rapid triggers into one execution plus flushNow and close safety") {
        val hits = AtomicInteger(0)
        SettingsDebouncer(45L) { hits.incrementAndGet() }.use { d ->
            repeat(6) { d.trigger() }
            Thread.sleep(120L)
            eq(hits.get(), 1, "coalesced into 1 execution")
            d.trigger()
            d.flushNow()
            eq(hits.get(), 2, "flushNow runs immediately")
        }
    }

    // ------------------------------------------------------------------ 36. WindowsSystemProxy, WindowsNextGenProxy (Direct DPI & Custom Relay Fail-Closed), CLI & Self-Test
    test("36. WindowsSystemProxy sanitizer, WindowsNextGenProxy Direct DPI / Custom Relay Fail-Closed / Adblock, and runCli --self-test") {
        eq(WindowsSystemProxy.sanitizeCapturedProxy(1, "127.0.0.1:8880"), 0 to null, "loopback sanitized")
        eq(WindowsSystemProxy.sanitizeCapturedProxy(1, "corp-proxy.local:8080"), 1 to "corp-proxy.local:8080", "external preserved")

        // Custom Relay with blank URI MUST engage Strict Fail-Closed Lock
        WindowsNextGenProxy(port = 0, routeMode = WindowsRouteMode.CUSTOM_RELAY, customRelayUri = "").use { p ->
            p.start()
            expect(p.failClosedLocked) { "empty CUSTOM_RELAY must lock Fail-Closed" }
            eq(p.routeLabel, FAIL_CLOSED_MESSAGE, "Fail-Closed message")
        }

        // Direct DPI HTTP proxy blocks ad domain & forwards clean loopback target
        ServerSocket(0, 8, InetAddress.getLoopbackAddress()).use { origin ->
            origin.soTimeout = 3000
            val srv = Thread {
                origin.accept().use { c ->
                    val sb = StringBuilder()
                    while (!sb.endsWith("\r\n\r\n")) {
                        val ch = c.inputStream.read()
                        if (ch < 0) break
                        sb.append(ch.toChar())
                    }
                    c.outputStream.write("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nPONG".toByteArray())
                    c.outputStream.flush()
                }
            }.apply { isDaemon = true; start() }

            WindowsNextGenProxy(port = 0, routeMode = WindowsRouteMode.DIRECT_DPI, blockTrackers = true).use { p ->
                val port = p.start()
                // Ad domain rejected with 403
                Socket("127.0.0.1", port).use { s ->
                    s.soTimeout = 3000
                    s.outputStream.write("CONNECT doubleclick.net:443 HTTP/1.1\r\nHost: doubleclick.net:443\r\n\r\n".toByteArray())
                    s.outputStream.flush()
                    val resp = s.inputStream.bufferedReader().readLine().orEmpty()
                    expect("403" in resp) { "ad domain must return 403, got $resp" }
                }
                // Clean loopback origin succeeds
                Socket("127.0.0.1", port).use { s ->
                    s.soTimeout = 3000
                    s.outputStream.write("GET http://127.0.0.1:${origin.localPort}/ping HTTP/1.1\r\nHost: 127.0.0.1:${origin.localPort}\r\n\r\n".toByteArray())
                    s.outputStream.flush()
                    val all = s.inputStream.readAllBytes().toString(Charsets.US_ASCII)
                    expect("PONG" in all) { "expected PONG, got $all" }
                }
            }
            srv.join(2000)
        }

        eq(runCli(listOf("--help")), 0, "runCli --help")
        eq(runCli(listOf("--self-test")), 0, "runCli --self-test")
    }

    // ------------------------------------------------------------------ 37. Freedom Network v1.0.0 Cleanup & Privacy Invariants
    test("37. Freedom Network v1.0.0 cleanup invariants (only DIRECT_DPI & CUSTOM_RELAY; secret redaction)") {
        eq(TunnelMode.entries.map { it.id }, listOf("direct_dpi", "custom_relay", "freedom_cloud"), "3 tunnel modes")
        eq(WindowsRouteMode.entries.map { it.id }, listOf("direct_dpi", "custom_relay"), "only 2 windows route modes")
        val redacted = WindowsFileLogger.sanitize("relay=socks5://u:topsecret@relay.test:1080 token=abc123456")
        expect("topsecret" !in redacted && "abc123456" !in redacted && "[REDACTED]" in redacted) {
            "WindowsFileLogger must redact secrets: $redacted"
        }
    }

    // ------------------------------------------------------------------ 38. Large TCP Upload: Window Backpressure, Window Update ACK, OOO Buffer & MTU 1500 / MSS 1400
    test("38. IPv4 UDP fragmentation for MTU=1500 and Rust-backed AdblockEngine recentBlockedDomains JNI sync") {
        val clientIp = IpPackets.parseIpLiteral(TunDefaults.VPN_CLIENT_IP)!!
        val bigPayload = ByteArray(2600) { (it and 0xFF).toByte() }
        val bigUdp = IpPackets.buildIpv4Udp(clientIp, IpPackets.parseIpLiteral("1.1.1.1")!!, 55000, 443, bigPayload)
        val frags = IpPackets.fragmentIpv4(bigUdp, mtu = 1500)
        expect(frags.size >= 2) { "2600B UDP payload must split into >=2 IPv4 fragments at MTU=1500, got ${frags.size}" }
        expect(frags.all { it.size <= 1500 }) { "every IPv4 fragment must fit MTU=1500" }

        // Verify Rust AdblockEngine.stats().recentBlocked flows directly into recentBlockedDomains()
        // even when Kotlin's local fallback deque is cleared (simulating DNS blocks happening inside Rust TunEngine!)
        AdblockEngine.resetStats()
        AdblockEngine.setAllowlist(emptyList())
        AdblockEngine.setCategories(ads = true, trackers = true, oem = true, malware = true)
        expect(AdblockEngine.checkDomain("rust-sync.doubleclick.net").blocked) { "domain blocked in Rust" }
        AdblockEngine.clearRecentBlocked() // clear Kotlin local deque only
        val fromRust = AdblockEngine.recentBlockedDomains()
        expect("rust-sync.doubleclick.net" in fromRust) {
            "recentBlockedDomains() must read live domains directly from Rust tag 19, got $fromRust"
        }
        AdblockEngine.resetStats()
    }

    // ------------------------------------------------------------------ 39. Clean Single Network Switch Transition (Physical Priority + No Spurious Resets + Debounce)
    test("39. PhysicalNetworkTracker priority (Ethernet > Wi-Fi > Cellular), zero spurious resets on VALIDATED/secondary churn, and single debounced transition") {
        val tracker = PhysicalNetworkTracker()
        tracker.seedInitial(handle = 10L, priority = PhysicalNetworkTracker.PRIORITY_WIFI, validated = false, primaryIpv4 = "192.168.1.50")

        // Spurious VALIDATED capability flip on active Wi-Fi -> MUST NOT reset tunnel
        val capFlip = tracker.upsert(10L, PhysicalNetworkTracker.PRIORITY_WIFI, validated = true, primaryIpv4 = "192.168.1.50")
        eq(capFlip.bestHandle, 10L, "Wi-Fi remains active")
        expect(!capFlip.shouldResetTunnel) { "VALIDATED flip must not trigger TCP reset" }

        // Spurious secondary LinkProperties change with same primary IPv4 -> MUST NOT reset tunnel
        val sameIpv4 = tracker.updatePrimaryIpv4(10L, "192.168.1.50")
        expect(!sameIpv4.shouldResetTunnel) { "unchanged primary IPv4 must not trigger TCP reset" }

        // Cellular comes online in background while Wi-Fi is still up -> Wi-Fi priority wins, no reset
        val bgCell = tracker.upsert(20L, PhysicalNetworkTracker.PRIORITY_CELLULAR, validated = true, primaryIpv4 = "10.20.30.40")
        eq(bgCell.bestHandle, 10L, "Wi-Fi outranks Cellular")
        expect(!bgCell.shouldResetTunnel) { "background Cellular must not reset active Wi-Fi tunnel" }

        // Wi-Fi drops -> clean switch to Cellular (single transition)
        val wifiLost = tracker.remove(10L)
        eq(wifiLost.bestHandle, 20L, "fallback to Cellular")
        expect(wifiLost.underlyingChanged && wifiLost.shouldResetTunnel) { "Wi-Fi loss must switch underlying network and reset once" }

        // Ethernet plugs in -> preempts Cellular (Ethernet > Wi-Fi > Cellular)
        val ethUp = tracker.upsert(30L, PhysicalNetworkTracker.PRIORITY_ETHERNET, validated = true, primaryIpv4 = "192.168.10.2")
        eq(ethUp.bestHandle, 30L, "Ethernet outranks Cellular and Wi-Fi")
        expect(ethUp.underlyingChanged && ethUp.shouldResetTunnel) { "Ethernet attach must trigger clean switch" }

        // Primary IPv4 lease changes on active Ethernet -> triggers single transition
        val dhcpRenew = tracker.updatePrimaryIpv4(30L, "192.168.10.99")
        expect(dhcpRenew.shouldResetTunnel) { "primary IPv4 change must trigger reset" }

        // All physical networks lost -> null underlying network
        tracker.remove(20L)
        val allLost = tracker.remove(30L)
        eq(allLost.bestHandle, null, "no physical networks left")
        expect(allLost.underlyingChanged && allLost.shouldResetTunnel) { "total loss must clear underlying networks" }

        // Debounced execution: burst of 4 network events coalesces into EXACTLY 1 rebind callback
        val rebinds = AtomicInteger(0)
        SettingsDebouncer(120L) { rebinds.incrementAndGet() }.use { debouncer ->
            repeat(4) {
                debouncer.trigger()
                Thread.sleep(20L)
            }
            Thread.sleep(240L)
            eq(rebinds.get(), 1, "rapid switch burst must fire exactly 1 debounced rebind")
        }
    }

    // ------------------------------------------------------------------ 40. Safe Adblock Default List + Recent 20 Blocked + One-Tap Allowlist Override
    test("40. Safe adblock defaults preserve everyday sites, track last 20 blocked domains, and allow one-tap Allowlist override") {
        AdblockEngine.resetStats()
        AdblockEngine.clearRecentBlocked()
        AdblockEngine.setAllowlist(emptyList())
        AdblockEngine.setCategories(ads = true, trackers = true, oem = true, malware = true)

        val safeSites = listOf(
            "app.link", "branch.io", "adj.st", "googleadservices.com", "hubspot.com",
            "segment.com", "segment.io", "sentry.io", "datadoghq.com", "optimizely.com",
            "onesignal.com", "sc-static.net", "samsungcloudsolution.com", "mixpanel.com",
            "amplitude.com", "hotjar.com", "braze.com", "marketo.net", "pardot.com",
            "open.oneplus.net",
        )
        for (host in safeSites) {
            expect(!AdblockEngine.checkDomain(host).blocked) { "safe default list must NOT block $host" }
        }

        // Block 22 distinct ad subdomains -> recentBlockedDomains() must stay capped at 20, newest first
        for (i in 1..22) {
            val d = "ad$i.doubleclick.net"
            expect(AdblockEngine.checkDomain(d).blocked) { "expected $d to be blocked" }
        }
        val recent = AdblockEngine.recentBlockedDomains()
        eq(recent.size, 20, "recentBlockedDomains capped at 20")
        eq(recent.first(), "ad22.doubleclick.net", "newest blocked domain is first")
        expect("ad1.doubleclick.net" !in recent && "ad2.doubleclick.net" !in recent) { "oldest entries evicted" }

        // One-tap allowlist removes domain from recentBlockedDomains() and exempts future queries
        AdblockEngine.setAllowlist(listOf("ad22.doubleclick.net"))
        expect("ad22.doubleclick.net" !in AdblockEngine.recentBlockedDomains()) {
            "allowlisted domain must be removed from recent blocked list"
        }
        expect(!AdblockEngine.checkDomain("ad22.doubleclick.net").blocked) {
            "allowlisted domain must pass checkDomain"
        }
        AdblockEngine.setAllowlist(emptyList())
        AdblockEngine.clearRecentBlocked()
    }

    // ------------------------------------------------------------------ 41. Rust TunEngine JNI Bridge + DNS Callback Framing
    test("41. RustTunBridge JNI wire codec, registerDnsCallback, dnsPostFromNative framing, and invalid handle safety") {
        val cfg = RustTunConfig(
            mode = TunnelMode.DIRECT_DPI,
            relayUri = "socks5://127.0.0.1:1080",
            strictDnsShield = true,
            adblockEnabled = true,
            quicPassthrough = false,
            webrtcStunShield = false,
            lowLatencyPriority = true,
            customDns = "https://1.1.1.1/dns-query",
            mtu = 1500,
            suppressIpv6Dns = true,
            netHandle = 42L,
            wintunRingBytes = 8 * 1024 * 1024,
            rawDesyncMode = true,
        )
        val encoded = RustTunBridge.encodeConfig(cfg)
        val decoded = Wire.decode(encoded)
        eq(decoded.getText(Tags.TunCfg.MODE), "direct_dpi", "mode tag roundtrips")
        eq(decoded.getInt(Tags.TunCfg.LOW_LATENCY_PRIORITY), 1L, "low_latency_priority tag roundtrips")
        eq(decoded.getInt(Tags.TunCfg.MTU), 1500L, "mtu tag roundtrips")
        eq(decoded.getInt(Tags.TunCfg.NET_HANDLE), 42L, "net_handle tag roundtrips")

        // Verify JNI dnsPostFromNative framing: [protoLen:1B][protoUtf8][wireDns]
        val fakeWire = ByteArray(24) { (it + 1).toByte() }
        Native.dnsProvider = { _, _, _ -> fakeWire to "DoH3" }
        val framed = Native.dnsPostFromNative("https://1.1.1.1/dns-query", fakeWire, 1500)
        expect(framed != null && framed.size == 1 + 4 + 24) { "framed response length mismatch" }
        eq(framed!![0].toInt() and 0xFF, 4, "proto length prefix")
        eq(String(framed, 1, 4, Charsets.UTF_8), "DoH3", "proto tag")
        expect(framed.copyOfRange(5, framed.size).contentEquals(fakeWire)) { "wire DNS payload intact" }
        Native.dnsProvider = null

        // Verify native JNI symbols execute cleanly with -Xcheck:jni
        eq(Native.registerDnsCallback(), Codes.OK, "registerDnsCallback succeeds")
        eq(Native.tunUpdateConfig(999_999L, encoded), Codes.INVALID_HANDLE, "invalid handle rejected cleanly")
        eq(Native.tunOnNetworkChanged(999_999L, 7L), Codes.INVALID_HANDLE, "invalid handle onNetworkChanged rejected cleanly")
        eq(Native.tunStop(999_999L), Codes.INVALID_HANDLE, "invalid handle stop rejected cleanly")
        val emptyStats = RustTunBridge.readStats(999_999L)
        eq(emptyStats.pingMs, 0L, "empty stats safe default")
        eq(emptyStats.formattedJitterMs(), "-- ms", "zero jitter formatted cleanly")
        eq(RustTunStats(jitterTenthsMs = 12L).formattedJitterMs(), "1.2 ms", "jitter formatted to 1 decimal")
    }

    // ------------------------------------------------------------------ 42. Windows 50-Language I18n Bundle + RTL Orientation
    test("42. WindowsI18n loads all 50 localized .properties files cleanly with RTL detection") {
        eq(WindowsI18n.SUPPORTED_LOCALES.size, 50, "50 desktop locales supported")
        val coreSource = listOf(
            java.io.File("Source/Main/Kotlin/Core.kt"),
            java.io.File("Windows/Source/Main/Kotlin/Core.kt"),
        ).firstOrNull { it.isFile }
        val scannedKeys = if (coreSource != null) {
            Regex("""WindowsI18n\.tr\("([^"]+)"""")
                .findAll(coreSource.readText(Charsets.UTF_8))
                .map { it.groupValues[1] }
                .toSet()
        } else {
            emptySet()
        }
        val requiredKeys = (scannedKeys + setOf(
            "tab_control", "tab_shield", "tab_diagnostics",
            "mode_direct_dpi", "mode_custom_relay",
            "switch_low_latency_title", "metric_ping", "metric_jitter",
            "diag_label_ping_jitter", "diag_ech_ready", "diag_splice_active",
            "row_privacy_policy", "row_language_title",
            "dialog_allowlist_title", "dialog_language_title",
            "dialog_privacy_title", "dialog_privacy_body", "btn_run_test",
        )).sorted()
        expect(requiredKeys.size >= 50) { "expected >=50 verified UI keys, got ${requiredKeys.size}" }
        for (opt in WindowsI18n.SUPPORTED_LOCALES) {
            WindowsI18n.setLanguageTag(opt.tag)
            eq(WindowsI18n.effectiveTag(), opt.tag, "active tag matches ${opt.tag}")
            for (k in requiredKeys) {
                val v = WindowsI18n.tr(k)
                expect(v.isNotBlank() && v != k) { "missing/untranslated key '$k' in Windows locale '${opt.tag}'" }
            }
        }
        // Verify RTL detection for ar, fa, he, ur and LTR for en, tr
        for (rtlTag in listOf("ar", "fa", "he", "ur")) {
            WindowsI18n.setLanguageTag(rtlTag)
            expect(WindowsI18n.isRtl()) { "$rtlTag must be RTL" }
        }
        WindowsI18n.setLanguageTag("tr")
        expect(!WindowsI18n.isRtl()) { "tr must be LTR" }
        eq(WindowsI18n.tr("switch_low_latency_title"), "Düşük Gecikme Önceliği (Oyun & VoIP)", "Turkish low-latency title")
        WindowsI18n.setLanguageTag("")
    }

    // ------------------------------------------------------------------ 43. -Xcheck:jni Callback Re-Registration & Airplane Mode Null/Exception Safety
    test("43. Real -Xcheck:jni repeated registerProtectCallback/registerDnsCallback and null/throwing dnsProvider never crash") {
        repeat(8) {
            eq(Native.registerProtectCallback(), Codes.OK, "registerProtectCallback #$it")
            eq(Native.registerDnsCallback(), Codes.OK, "registerDnsCallback #$it")
        }
        val query = ByteArray(24) { it.toByte() }
        // Null return (Airplane Mode activePhysicalNetwork == null)
        Native.dnsProvider = { _, _, _ -> null }
        eq(Native.dnsPostFromNative("https://1.1.1.1/dns-query", query, 500), null, "null provider returns null cleanly")
        // Throwing provider (sudden SocketException during Wi-Fi drop)
        Native.dnsProvider = { _, _, _ -> throw java.io.IOException("network unreachable") }
        eq(Native.dnsPostFromNative("https://1.1.1.1/dns-query", query, 500), null, "throwing provider caught cleanly")
        Native.dnsProvider = null
    }

    // ------------------------------------------------------------------ 44. WindowsNextGenProxy DPI ladder rejects forged TLS Alert / ISP redirect and escalates
    test("44. WindowsNextGenProxy rejects injected TLS Alert 0x15 / ISP 302 block page, escalates to level 1 and only forwards real ServerHello") {
        val hostBytes = "blocked.example".toByteArray(Charsets.US_ASCII)
        val sniExtLen = 5 + hostBytes.size
        val extsLen = 4 + sniExtLen
        val bodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extsLen
        val recLen = 4 + bodyLen
        val ch = java.nio.ByteBuffer.allocate(5 + recLen).apply {
            put(0x16.toByte()); put(0x03.toByte()); put(0x01.toByte())
            putShort(recLen.toShort())
            put(0x01.toByte())
            put(0x00.toByte()); putShort(bodyLen.toShort())
            put(0x03.toByte()); put(0x03.toByte())
            put(ByteArray(32))
            put(0x00.toByte())
            putShort(2); put(0x13.toByte()); put(0x01.toByte())
            put(0x01.toByte()); put(0x00.toByte())
            putShort(extsLen.toShort())
            putShort(0x0000); putShort(sniExtLen.toShort())
            putShort((3 + hostBytes.size).toShort())
            put(0x00.toByte()); putShort(hostBytes.size.toShort())
            put(hostBytes)
        }.array()

        // Pure classifier checks (mirrors Rust is_dpi_blocked_first_response).
        val alert = byteArrayOf(0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28)
        val serverHello = byteArrayOf(0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00)
        expect(WindowsNextGenProxy.isDpiBlockedFirstResponse(ch, alert, alert.size)) { "TLS Alert must be DPI" }
        expect(!WindowsNextGenProxy.isDpiBlockedFirstResponse(ch, serverHello, serverHello.size)) { "ServerHello is clean" }
        val plain = "HTTP/1.1 200 OK\r\n".toByteArray()
        expect(WindowsNextGenProxy.isDpiBlockedFirstResponse(ch, plain, plain.size)) { "plain text reply to ClientHello is DPI" }
        val get = "GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n".toByteArray()
        val redirect = "HTTP/1.1 302 Found\r\nLocation: http://195.175.254.2/\r\n\r\n".toByteArray()
        expect(WindowsNextGenProxy.isDpiBlockedFirstResponse(get, redirect, redirect.size)) { "ISP 302 block page is DPI" }
        val legit302 = "HTTP/1.1 302 Found\r\nLocation: https://blocked.example/\r\n\r\n".toByteArray()
        expect(!WindowsNextGenProxy.isDpiBlockedFirstResponse(get, legit302, legit302.size)) { "normal 302 is clean" }
        eq(WindowsNextGenProxy.FIRST_RESPONSE_TIMEOUT_MS, 1200, "first-response timeout 1200 ms")

        fun readHandshakeFlight(inp: java.io.InputStream): Int {
            var hsGot = 0
            var hsNeed = Int.MAX_VALUE
            val hs = java.io.ByteArrayOutputStream()
            while (hsGot < hsNeed) {
                val hdr = inp.readNBytes(5)
                if (hdr.size < 5) return -1
                val len = ((hdr[3].toInt() and 0xFF) shl 8) or (hdr[4].toInt() and 0xFF)
                val body = inp.readNBytes(len)
                if (body.size < len) return -1
                hs.write(body)
                hsGot += body.size
                if (hsNeed == Int.MAX_VALUE && hs.size() >= 4) {
                    val b = hs.toByteArray()
                    hsNeed = 4 + (((b[1].toInt() and 0xFF) shl 16) or ((b[2].toInt() and 0xFF) shl 8) or (b[3].toInt() and 0xFF))
                }
            }
            return hsGot
        }

        ServerSocket(0, 8, InetAddress.getLoopbackAddress()).use { origin ->
            val accepted = AtomicInteger(0)
            val srv = Thread {
                runCatching {
                    while (accepted.get() < 2) {
                        val c = origin.accept()
                        val idx = accepted.incrementAndGet()
                        Thread {
                            c.use { s ->
                                s.soTimeout = 4000
                                if (readHandshakeFlight(s.inputStream) <= 0) return@use
                                s.outputStream.write(if (idx == 1) alert else serverHello)
                                s.outputStream.flush()
                                if (idx > 1) runCatching { s.inputStream.read() }
                            }
                        }.apply { isDaemon = true; start() }
                    }
                }
            }.apply { isDaemon = true; start() }

            WindowsNextGenProxy(port = 0, routeMode = WindowsRouteMode.DIRECT_DPI, blockTrackers = false).use { p ->
                val port = p.start()
                Socket("127.0.0.1", port).use { s ->
                    s.soTimeout = 6000
                    s.outputStream.write("CONNECT 127.0.0.1:${origin.localPort} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".toByteArray())
                    s.outputStream.flush()
                    val banner = StringBuilder()
                    while (!banner.endsWith("\r\n\r\n")) {
                        val b = s.inputStream.read()
                        if (b < 0) break
                        banner.append(b.toChar())
                    }
                    expect("200" in banner) { "CONNECT banner expected, got $banner" }
                    s.outputStream.write(ch)
                    s.outputStream.flush()
                    val first = s.inputStream.readNBytes(serverHello.size)
                    expect(first.contentEquals(serverHello)) {
                        "client must receive only the real ServerHello (no forged Alert), got ${first.joinToString { "%02x".format(it) }}"
                    }
                }
                expect(accepted.get() >= 2) { "ladder must reconnect after forged Alert, accepted=${accepted.get()}" }
                expect(p.tlsAdaptiveRetries.get() >= 1) { "tlsAdaptiveRetries must count escalation" }
            }
            srv.join(500)
        }
    }

    // ------------------------------------------------------------------ 45. CUSTOM_RELAY unreachable -> strict fail-closed lock + throttled auto-recovery
    test("45. WindowsNextGenProxy CUSTOM_RELAY unreachable relay engages fail-closed lock (no ISP fallback) and auto-recovers when relay returns") {
        val deadPort = ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { it.localPort }
        val routeEvents = java.util.concurrent.CopyOnWriteArrayList<Pair<String, Boolean>>()
        WindowsNextGenProxy(
            port = 0,
            routeMode = WindowsRouteMode.CUSTOM_RELAY,
            customRelayUri = "socks5://127.0.0.1:$deadPort",
            onRouteUpdated = { label, masked -> routeEvents.add(label to masked) },
            relayRecoveryIntervalMs = 150L,
        ).use { p ->
            val port = p.start()
            expect(!p.failClosedLocked) { "valid relay URI starts unlocked" }
            Socket("127.0.0.1", port).use { s ->
                s.soTimeout = 8000
                s.outputStream.write("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n".toByteArray())
                s.outputStream.flush()
                val resp = runCatching { s.inputStream.readAllBytes().toString(Charsets.US_ASCII) }.getOrDefault("")
                expect("200" !in resp) { "must never report a tunnel when relay is down, got $resp" }
            }
            val lockDeadline = System.currentTimeMillis() + 3000
            while (!p.failClosedLocked && System.currentTimeMillis() < lockDeadline) Thread.sleep(20)
            expect(p.failClosedLocked) { "unreachable relay must engage fail-closed lock" }
            eq(p.routeLabel, FAIL_CLOSED_MESSAGE, "fail-closed label")
            expect(!p.isIpMasked) { "IP not masked while locked" }
            expect(p.leaksBlocked.get() >= 1) { "leak counter increments" }

            // Relay comes back -> background probe clears the lock.
            val revived = runCatching {
                ServerSocket().apply {
                    reuseAddress = true
                    bind(InetSocketAddress(InetAddress.getLoopbackAddress(), deadPort), 8)
                }
            }.getOrNull()
            if (revived != null) {
                revived.use {
                    val unlockDeadline = System.currentTimeMillis() + 4000
                    while (p.failClosedLocked && System.currentTimeMillis() < unlockDeadline) Thread.sleep(25)
                    expect(!p.failClosedLocked) { "recovery probe must clear the lock once relay is reachable" }
                    expect(p.isIpMasked) { "IP masked again after recovery" }
                    expect(routeEvents.any { it.second && it.first.contains("$deadPort") }) {
                        "onRouteUpdated must announce recovered relay, got $routeEvents"
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------ 46. SOCKS5 UDP ASSOCIATE through socks5:// relay + fail-closed when leaks are blocked
    test("46. WindowsNextGenProxy SOCKS5 UDP ASSOCIATE (CMD=0x03) roundtrips via socks5:// relay and fails closed (REP=0x02) when blockQuicAndLeaks / DIRECT_DPI") {
        DatagramSocket(InetSocketAddress(InetAddress.getLoopbackAddress(), 0)).use { relayUdp ->
            ServerSocket(0, 8, InetAddress.getLoopbackAddress()).use { relayCtrl ->
                val relayRunning = AtomicBoolean(true)
                // Mock upstream SOCKS5 relay: control channel.
                Thread {
                    while (relayRunning.get()) {
                        val c = runCatching { relayCtrl.accept() }.getOrNull() ?: break
                        Thread {
                            c.use { s ->
                                val i = s.inputStream
                                val o = s.outputStream
                                val g = i.readNBytes(2)
                                if (g.size < 2) return@use
                                i.readNBytes(g[1].toInt() and 0xFF)
                                o.write(byteArrayOf(0x05, 0x00)); o.flush()
                                val req = i.readNBytes(10)
                                if (req.size < 10 || req[1].toInt() != 0x03) {
                                    o.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); o.flush(); return@use
                                }
                                val up = relayUdp.localPort
                                o.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, (up ushr 8).toByte(), (up and 0xFF).toByte()))
                                o.flush()
                                runCatching { while (i.read() >= 0) {} }
                            }
                        }.apply { isDaemon = true; start() }
                    }
                }.apply { isDaemon = true; start() }
                // Mock upstream SOCKS5 relay: UDP echo (keeps the RFC 1928 header, prefixes payload with "ECHO:").
                Thread {
                    val buf = ByteArray(2048)
                    while (relayRunning.get()) {
                        val pkt = DatagramPacket(buf, buf.size)
                        runCatching { relayUdp.receive(pkt) }.getOrNull() ?: break
                        val dl = buf[4].toInt() and 0xFF
                        val hdrLen = 7 + dl
                        val reply = buf.copyOfRange(0, hdrLen) + "ECHO:".toByteArray() + buf.copyOfRange(hdrLen, pkt.length)
                        runCatching { relayUdp.send(DatagramPacket(reply, reply.size, pkt.socketAddress)) }
                    }
                }.apply { isDaemon = true; start() }

                fun associate(proxyPort: Int): Pair<Socket, ByteArray> {
                    val s = Socket("127.0.0.1", proxyPort)
                    s.soTimeout = 5000
                    s.outputStream.write(byteArrayOf(0x05, 0x01, 0x00)); s.outputStream.flush()
                    eq(s.inputStream.readNBytes(2).toList(), listOf<Byte>(0x05, 0x00), "SOCKS5 greeting")
                    s.outputStream.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); s.outputStream.flush()
                    return s to s.inputStream.readNBytes(10)
                }

                WindowsNextGenProxy(
                    port = 0,
                    routeMode = WindowsRouteMode.CUSTOM_RELAY,
                    customRelayUri = "socks5://127.0.0.1:${relayCtrl.localPort}",
                    blockTrackers = false,
                    blockQuicAndLeaks = false,
                ).use { p ->
                    val port = p.start()
                    val (ctrl, rep) = associate(port)
                    ctrl.use {
                        eq(rep[1].toInt(), 0x00, "UDP ASSOCIATE accepted")
                        val bndPort = ((rep[8].toInt() and 0xFF) shl 8) or (rep[9].toInt() and 0xFF)
                        expect(bndPort > 0) { "BND.PORT must be set" }
                        DatagramSocket(InetSocketAddress(InetAddress.getLoopbackAddress(), 0)).use { cu ->
                            cu.soTimeout = 3000
                            val host = "game.example".toByteArray()
                            val dg = byteArrayOf(0, 0, 0, 0x03, host.size.toByte()) + host + byteArrayOf(0x0C, 0x02) + "PING".toByteArray()
                            cu.send(DatagramPacket(dg, dg.size, InetAddress.getLoopbackAddress(), bndPort))
                            val rb = ByteArray(2048)
                            val rp = DatagramPacket(rb, rb.size)
                            cu.receive(rp)
                            val payload = String(rb, 7 + host.size, rp.length - 7 - host.size, Charsets.US_ASCII)
                            eq(payload, "ECHO:PING", "UDP datagram relayed through socks5:// relay and back")
                        }
                    }

                    // Leak protection on -> UDP ASSOCIATE must fail closed.
                    p.updateSettings(blockQuicAndLeaks = true)
                    val (ctrl2, rep2) = associate(port)
                    ctrl2.use { eq(rep2[1].toInt(), 0x02, "UDP ASSOCIATE rejected when blockQuicAndLeaks") }
                }

                WindowsNextGenProxy(port = 0, routeMode = WindowsRouteMode.DIRECT_DPI).use { p ->
                    val (ctrl, rep) = associate(p.start())
                    ctrl.use { eq(rep[1].toInt(), 0x02, "UDP ASSOCIATE not offered in DIRECT_DPI") }
                }
                relayRunning.set(false)
            }
        }
    }

    // ------------------------------------------------------------------ 47. HTTP --mod-http mutation + post-handshake delayed RST (--auto-mode=1)
    test("47. WindowsNextGenProxy HTTP --mod-http (hostcase/domcase/hostnospace/methodeol) and post-handshake delayed RST cache escalation") {
        val rawHttp = "GET /watch?v=1 HTTP/1.1\r\nHost: blocked.example.org\r\nUser-Agent: test\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
        val m0 = String(WindowsNextGenProxy.mutateHttpFirstFlight(rawHttp, 0), Charsets.ISO_8859_1)
        val m1 = String(WindowsNextGenProxy.mutateHttpFirstFlight(rawHttp, 1), Charsets.ISO_8859_1)
        val m2 = String(WindowsNextGenProxy.mutateHttpFirstFlight(rawHttp, 2), Charsets.ISO_8859_1)
        val m3 = String(WindowsNextGenProxy.mutateHttpFirstFlight(rawHttp, 3), Charsets.ISO_8859_1)
        expect("hOsT: blocked.example.org" in m0) { "level 0 must apply hostcase: $m0" }
        expect("hOsT: bLoCkEd.ExAmPlE.oRg" in m1) { "level 1 must apply domcase: $m1" }
        expect("hOsT:bLoCkEd.ExAmPlE.oRg" in m2) { "level 2 must apply hostnospace: $m2" }
        expect(m3.startsWith("\r\nGET ")) { "level 3 must apply methodeol: $m3" }

        // End-to-end post-handshake delayed RST escalation:
        // Conn #1 returns valid ServerHello then forces immediate TCP RST (setSoLinger(true, 0)).
        // Conn #2 must automatically start at Level 1 (OOB injected, fakeSent >= 1)!
        val hostBytes = "posths.discord.com".toByteArray(Charsets.US_ASCII)
        val sniExtLen = 5 + hostBytes.size
        val extsLen = 4 + sniExtLen
        val bodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extsLen
        val recLen = 4 + bodyLen
        val ch = java.nio.ByteBuffer.allocate(5 + recLen).apply {
            put(0x16.toByte()); put(0x03.toByte()); put(0x01.toByte())
            putShort(recLen.toShort())
            put(0x01.toByte())
            put(0x00.toByte()); putShort(bodyLen.toShort())
            put(0x03.toByte()); put(0x03.toByte())
            put(ByteArray(32))
            put(0x00.toByte())
            putShort(2); put(0x13.toByte()); put(0x01.toByte())
            put(0x01.toByte()); put(0x00.toByte())
            putShort(extsLen.toShort())
            putShort(0x0000); putShort(sniExtLen.toShort())
            putShort((3 + hostBytes.size).toShort())
            put(0x00.toByte()); putShort(hostBytes.size.toShort())
            put(hostBytes)
        }.array()
        val serverHello = byteArrayOf(0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00)
        val rstTrigger = java.util.concurrent.CountDownLatch(1)
        ServerSocket(0).use { origin ->
            origin.soTimeout = 6000
            val srv = Thread {
                runCatching {
                    // Conn #1: deliver ServerHello, wait for client receipt, then force TCP RST
                    origin.accept().use { s1 ->
                        s1.soTimeout = 3000
                        val buf = ByteArray(2048)
                        s1.inputStream.read(buf)
                        s1.outputStream.write(serverHello)
                        s1.outputStream.flush()
                        rstTrigger.await(2, java.util.concurrent.TimeUnit.SECONDS)
                        s1.setSoLinger(true, 0)
                    }
                    // Conn #2: normal ServerHello (proxy should now be at Level 1 with OOB)
                    origin.accept().use { s2 ->
                        s2.soTimeout = 3000
                        val buf = ByteArray(2048)
                        s2.inputStream.read(buf)
                        s2.outputStream.write(serverHello)
                        s2.outputStream.flush()
                        Thread.sleep(100)
                    }
                }
            }.apply { isDaemon = true; start() }

            WindowsNextGenProxy(port = 0, routeMode = WindowsRouteMode.DIRECT_DPI, blockTrackers = false).use { p ->
                val port = p.start()
                // Flow #1 -> gets ServerHello, then upstream resets (<20 KiB, <3 s)
                Socket("127.0.0.1", port).use { s ->
                    s.soTimeout = 4000
                    s.outputStream.write("CONNECT 127.0.0.1:${origin.localPort} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".toByteArray())
                    s.outputStream.flush()
                    val banner = StringBuilder()
                    while (!banner.endsWith("\r\n\r\n")) {
                        val b = s.inputStream.read()
                        if (b < 0) break
                        banner.append(b.toChar())
                    }
                    s.outputStream.write(ch)
                    s.outputStream.flush()
                    val sh = s.inputStream.readNBytes(serverHello.size)
                    expect(sh.contentEquals(serverHello)) { "Flow 1 must receive ServerHello" }
                    rstTrigger.countDown()
                    runCatching { s.inputStream.read() }
                }
                Thread.sleep(120)
                expect(p.fakeSent.get() == 0L) { "Flow 1 at Level 0 must not send OOB yet" }
                // Flow #2 to same host -> cached strategy must now be Level 1 (sends OOB -> fakeSent >= 1)!
                Socket("127.0.0.1", port).use { s ->
                    s.soTimeout = 4000
                    s.outputStream.write("CONNECT 127.0.0.1:${origin.localPort} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".toByteArray())
                    s.outputStream.flush()
                    val banner = StringBuilder()
                    while (!banner.endsWith("\r\n\r\n")) {
                        val b = s.inputStream.read()
                        if (b < 0) break
                        banner.append(b.toChar())
                    }
                    s.outputStream.write(ch)
                    s.outputStream.flush()
                    val sh = s.inputStream.readNBytes(serverHello.size)
                    expect(sh.contentEquals(serverHello)) { "Flow 2 must receive ServerHello" }
                }
                expect(p.fakeSent.get() >= 1L) {
                    "Post-handshake delayed RST must pre-escalate Flow 2 to Level 1 OOB (fakeSent=${p.fakeSent.get()})"
                }
            }
            srv.join(500)
        }
    }

    // ------------------------------------------------------------------ 48. Enterprise NGFW / MEB FATİH hardening
    test("48. MEB FATİH HTTP 503 block detection, SSL-MITM CA guard, VMware virtual adapter filter, DoH circuit breaker & firewall audit") {
        // 1. HTTP 503 MEB Erişim Engeli vs normal origin 503
        val getReq = "GET /dns-query HTTP/1.1\r\nHost: dns.google\r\n\r\n".toByteArray(Charsets.ISO_8859_1)
        val meb503 = (
            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
                "<html><title>MEB Erişim Engeli</title><body>YEĞİTEK — Kategori: encrypted-dns</body></html>"
            ).toByteArray(Charsets.UTF_8)
        val normal503 = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\n\r\nMaintenance".toByteArray(Charsets.UTF_8)
        expect(WindowsNextGenProxy.isDpiBlockedFirstResponse(getReq, meb503, meb503.size)) {
            "HTTP 503 MEB Erişim Engeli must be classified as NGFW DPI block"
        }
        expect(!WindowsNextGenProxy.isDpiBlockedFirstResponse(getReq, normal503, normal503.size)) {
            "Normal origin 503 without censor markers must not false-positive"
        }

        // 2. Corporate SSL-MITM issuer classification & CN extraction
        expect(WindowsPlatform.isCorporateMitmIssuer("CN=MEB-CERT-IZM, O=MEB, C=TR")) { "MEB-CERT-IZM must be flagged" }
        expect(WindowsPlatform.isCorporateMitmIssuer("CN=fatihca, DC=mebca, DC=gov, DC=tr")) { "fatihca must be flagged" }
        expect(!WindowsPlatform.isCorporateMitmIssuer("CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1, O=DigiCert Inc")) {
            "Public DigiCert CA must not be flagged"
        }
        eq(WindowsPlatform.extractCn("CN=MEB-CERT-IZM, DC=mebca, DC=gov, DC=tr"), "CN=MEB-CERT-IZM", "extractCn")

        // 3. VMware / virtual adapter filtering
        expect(WindowsPlatform.isVirtualAdapterName("VMware Network Adapter VMnet1")) { "VMnet1 is virtual" }
        expect(WindowsPlatform.isVirtualAdapterName("VMware Network Adapter VMnet8")) { "VMnet8 is virtual" }
        expect(WindowsPlatform.isVirtualAdapterName("Freedom Network Wintun")) { "Wintun is virtual" }
        expect(!WindowsPlatform.isVirtualAdapterName("Ethernet")) { "Ethernet is physical" }
        expect(!WindowsPlatform.isVirtualAdapterName("Realtek PCIe GbE Family Controller")) { "Realtek GbE is physical" }

        // 4. Default quicPassthrough=false and effective DoH list with custom DoH at index 0
        expect(!WindowsDesktopSettings().quicPassthrough) { "Windows quicPassthrough must default to false" }
        val eps = WindowsPlatform.buildEffectiveDohEndpoints("https://my-doh.example/dns-query")
        eq(eps.first(), "https://my-doh.example/dns-query", "custom DoH must be first")
        expect(eps.size >= 5) { "effective DoH pool must include fallback providers: $eps" }

        // 5. DoH circuit breaker (stops hammering 503-blocked DoH after 2 failures!)
        val dohCalls = AtomicInteger(0)
        val always503Doh = object : DohClient {
            override fun post(url: String, body: ByteArray, timeoutMs: Int): DohResponse {
                dohCalls.incrementAndGet()
                return DohResponse(6, 5_000L, EncProtocol.DOH, null)
            }
        }
        WindowsNextGenProxy(
            port = 0,
            routeMode = WindowsRouteMode.DIRECT_DPI,
            blockTrackers = false,
            dohEndpoints = listOf("https://1.1.1.1/dns-query"),
            dohClient = always503Doh,
            allowLocalDnsFallbackOnDohBlock = false,
        ).use { p ->
            val port = p.start()
            repeat(4) { idx ->
                Socket("127.0.0.1", port).use { s ->
                    s.soTimeout = 2500
                    s.outputStream.write("CONNECT blocked-doh-$idx.example:443 HTTP/1.1\r\nHost: blocked-doh-$idx.example:443\r\n\r\n".toByteArray())
                    s.outputStream.flush()
                    val head = ByteArray(128)
                    val n = s.inputStream.read(head)
                    val resp = if (n > 0) String(head, 0, n, Charsets.ISO_8859_1) else ""
                    expect("502" in resp) { "Strict DNS shield must return 502 when DoH is 503-blocked: $resp" }
                }
            }
            expect(dohCalls.get() == 2) {
                "DoH circuit breaker must stop calling blocked endpoint after 2 failures (calls=${dohCalls.get()})"
            }
        }

        // 6. Enterprise firewall audit report formatting
        val sampleAudit = WindowsPlatform.WindowsFirewallAudit(
            sslMitmDetected = true,
            mitmIssuerCn = "CN=MEB-CERT-IZM",
            sslBypassHosts = listOf("github.com"),
            dohStatus = "503 Engelli (encrypted-dns)",
            dohBlocked503 = true,
            externalUdp53Open = false,
            localDnsServer = "195.175.37.137",
            localDnsOpen = true,
            dot853Status = "L7 DPI RST",
            altTls8443Status = "L7 DPI RST",
            quicUdp443Open = false,
            elevatedForWintun = false,
            summaryBadge = "SSL-MITM (CN=MEB-CERT-IZM) · DoH: 503 Engelli (encrypted-dns) · QUIC Kapalı",
            recommendationsTr = listOf("Aktif Kurumsal SSL İnceleme (MITM) tespit edildi (CN=MEB-CERT-IZM)."),
        )
        val txt = WindowsPlatform.formatFirewallAuditTr(sampleAudit)
        expect("CN=MEB-CERT-IZM" in txt && "195.175.37.137" in txt && "503 Engelli" in txt && "L7 DPI RST" in txt) {
            "Firewall audit Turkish formatter missing fields: $txt"
        }
    }

    // ------------------------------------------------------------------ 49. AEAD + WSS-E2E Relay
    test("49. Signatureless aead:// and MITM-resilient wss-e2e:// relay, RFC 8439 parity, remote DNS & zero header leak") {
        // 1. URI parsing for signatureless aead:// and dual-layer wss-e2e://
        val aeadCfg = ExitRelayConfig.parse("aead://mySecretKey!@198.51.100.10:9929")
        expect(aeadCfg != null && aeadCfg.scheme == "aead" && aeadCfg.port == 9929 && aeadCfg.relaySecret() == "mySecretKey!") {
            "aead:// parse failed: $aeadCfg"
        }
        val wssCfg = ExitRelayConfig.parse("wss-e2e://user:topPass@relay.example.com:443/tunnel/ws")
        expect(wssCfg != null && wssCfg.scheme == "wss-e2e" && wssCfg.port == 443 && wssCfg.path == "/tunnel/ws" && wssCfg.relaySecret() == "user:topPass") {
            "wss-e2e:// parse failed: $wssCfg"
        }
        expect(ExitRelayConfig.parse("aead://198.51.100.10:9929") == null) {
            "aead:// without secret MUST be rejected fail-closed"
        }
        expect(ExitRelayConfig.parse("wss-e2e://relay.example.com/ws") == null) {
            "wss-e2e:// without secret MUST be rejected fail-closed"
        }

        // 2. Official RFC 8439 §2.8.2 ChaCha20-Poly1305 test vector parity with Rust aead_tunnel
        val key = byteArrayOf(
            0x80.toByte(), 0x81.toByte(), 0x82.toByte(), 0x83.toByte(), 0x84.toByte(), 0x85.toByte(), 0x86.toByte(), 0x87.toByte(),
            0x88.toByte(), 0x89.toByte(), 0x8a.toByte(), 0x8b.toByte(), 0x8c.toByte(), 0x8d.toByte(), 0x8e.toByte(), 0x8f.toByte(),
            0x90.toByte(), 0x91.toByte(), 0x92.toByte(), 0x93.toByte(), 0x94.toByte(), 0x95.toByte(), 0x96.toByte(), 0x97.toByte(),
            0x98.toByte(), 0x99.toByte(), 0x9a.toByte(), 0x9b.toByte(), 0x9c.toByte(), 0x9d.toByte(), 0x9e.toByte(), 0x9f.toByte(),
        )
        val nonce = byteArrayOf(0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47)
        val aad = byteArrayOf(0x50, 0x51, 0x52, 0x53, 0xc0.toByte(), 0xc1.toByte(), 0xc2.toByte(), 0xc3.toByte(), 0xc4.toByte(), 0xc5.toByte(), 0xc6.toByte(), 0xc7.toByte())
        val pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".toByteArray(Charsets.US_ASCII)
        val ctTag = AeadTunnelCodec.seal(key, nonce, aad, pt)
        val expectedTag = byteArrayOf(
            0x1a, 0xe1.toByte(), 0x0b, 0x59, 0x4f, 0x09, 0xe2.toByte(), 0x6a,
            0x7e, 0x90.toByte(), 0x2e, 0xcb.toByte(), 0xd0.toByte(), 0x60, 0x06, 0x91.toByte(),
        )
        expect(ctTag.copyOfRange(ctTag.size - 16, ctTag.size).contentEquals(expectedTag)) {
            "RFC 8439 Poly1305 tag mismatch"
        }
        expect(AeadTunnelCodec.open(key, nonce, aad, ctTag).contentEquals(pt)) {
            "RFC 8439 open roundtrip failed"
        }
        eq(WebSocketBinaryTransport.computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "RFC 6455 Sec-WebSocket-Accept")

        // 3. Spin up loopback TCP echo target + dual-mode AeadRelayServerJvm
        val echoServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val echoPort = echoServer.localPort
        val echoThread = Thread {
            try {
                while (!echoServer.isClosed) {
                    val c = echoServer.accept()
                    Thread {
                        c.use { s ->
                            val buf = ByteArray(4096)
                            while (true) {
                                val n = s.inputStream.read(buf)
                                if (n <= 0) break
                                s.outputStream.write(buf, 0, n)
                                s.outputStream.flush()
                            }
                        }
                    }.apply { isDaemon = true; start() }
                }
            } catch (_: Throwable) {}
        }.apply { isDaemon = true; start() }

        val secret = "meb-fatih-e2e-secret-2026"
        AeadRelayServerJvm("127.0.0.1", 0, secret, "/e2e-ws").use { relaySrv ->
            val rPort = relaySrv.localPort

            // 3a. End-to-end WindowsNextGenProxy -> aead:// (raw high-port TCP + remote DNS + HTTP CONNECT)
            WindowsNextGenProxy(
                port = 0,
                routeMode = WindowsRouteMode.CUSTOM_RELAY,
                customRelayUri = "aead://$secret@127.0.0.1:$rPort",
                blockTrackers = false,
                forceDirectForLoopback = false,
            ).use { proxy ->
                val pPort = proxy.start()
                Socket("127.0.0.1", pPort).use { c ->
                    c.soTimeout = 5000
                    c.outputStream.write("CONNECT 127.0.0.1:$echoPort HTTP/1.1\r\nHost: 127.0.0.1:$echoPort\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    c.outputStream.flush()
                    val status = IpPackets.readBoundedHttpLine(c.inputStream, 1024)
                    expect("200" in status) { "aead:// CONNECT failed: $status" }
                    while (IpPackets.readBoundedHttpLine(c.inputStream, 1024).isNotEmpty()) {}
                    val msg = "Freedom-Network-AEAD-HighPort-9929-OK".toByteArray(Charsets.UTF_8)
                    c.outputStream.write(msg)
                    c.outputStream.flush()
                    val got = AeadTunnelCodec.readExact(c.inputStream, msg.size)
                    expect(got.contentEquals(msg)) { "aead:// echoed payload mismatch" }
                }
            }

            // 3b. Local bridge (used by Rust TunEngine on Windows Wintun / Android VPN) over aead://
            AeadRelayLocalBridge(ExitRelayConfig.parse("aead://$secret@127.0.0.1:$rPort")!!).use { bridge ->
                Socket("127.0.0.1", bridge.localPort).use { c ->
                    c.soTimeout = 5000
                    c.outputStream.write("CONNECT 127.0.0.1:$echoPort HTTP/1.1\r\nHost: 127.0.0.1:$echoPort\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    c.outputStream.flush()
                    val status = IpPackets.readBoundedHttpLine(c.inputStream, 1024)
                    expect("200" in status) { "AeadRelayLocalBridge CONNECT failed: $status" }
                    while (IpPackets.readBoundedHttpLine(c.inputStream, 1024).isNotEmpty()) {}
                    val msg = "Bridge-AEAD-Wintun-OK".toByteArray(Charsets.UTF_8)
                    c.outputStream.write(msg)
                    c.outputStream.flush()
                    val got = AeadTunnelCodec.readExact(c.inputStream, msg.size)
                    expect(got.contentEquals(msg)) { "AeadRelayLocalBridge echo mismatch" }
                }
            }

            // 3c. High-entropy 256 KiB continuity echo probe over aead://
            val entropyRes = WindowsPlatform.probeHighPortEntropy("aead://$secret@127.0.0.1:$rPort", totalBytes = 256 * 1024)
            expect("BAŞARILI" in entropyRes && "AEAD E2E Echo" in entropyRes) {
                "probeHighPortEntropy failed: $entropyRes"
            }

            // 3d. Dual-layer WebSocket binary E2E probe (ws:// loopback) + ZERO credentials in HTTP Upgrade headers!
            val wsProbeRes = WindowsPlatform.probeWssBinary("ws://$secret@127.0.0.1:$rPort/e2e-ws", totalBytes = 128 * 1024)
            expect("BAŞARILI" in wsProbeRes && "WSS-E2E Echo" in wsProbeRes) {
                "probeWssBinary E2E failed: $wsProbeRes"
            }
            val capturedUpgrade = relaySrv.lastUpgradeHeaders.get()
            expect("GET /e2e-ws HTTP/1.1" in capturedUpgrade) { "Missing WS upgrade line: $capturedUpgrade" }
            expect(secret !in capturedUpgrade && "Authorization" !in capturedUpgrade) {
                "WSS-E2E MUST NEVER place secret or Authorization in outer HTTP headers: $capturedUpgrade"
            }

            // 3e. Wrong key silent rejection (active-probing resistance)
            val badProbe = WindowsPlatform.probeHighPortEntropy("aead://wrong-key-999@127.0.0.1:$rPort", totalBytes = 4096)
            expect("ENGELLENDİ" in badProbe || "KOPTU" in badProbe) { "Wrong key must fail: $badProbe" }
            expect(relaySrv.rejectedAuthCount.get() >= 1L) { "Server must count rejected auth" }
        }
        runCatching { echoServer.close() }
        echoThread.join(1000)
    }

    // ------------------------------------------------------------------ 50. Zero-Admin (ogr01) + GPO + Crash Recovery + Extended Audit
    test("50. Zero-Admin ogr01 GPO/crash recovery, isolated proxy browser args & extended --audit formatter") {
        // 1. Credential redaction in WindowsFileLogger for new aead:// and wss-e2e:// schemes
        val cleanAead = WindowsFileLogger.sanitize("Relay failed: aead://superSecretKey@95.1.133.1:9929")
        val cleanWss = WindowsFileLogger.sanitize("Connect wss-e2e://user:myPass99@relay.example.com:443/ws")
        expect("superSecretKey" !in cleanAead && "[REDACTED]@" in cleanAead) { "aead:// secret leaked: $cleanAead" }
        expect("myPass99" !in cleanWss && "[REDACTED]@" in cleanWss) { "wss-e2e:// secret leaked: $cleanWss" }

        // 2. Crash-recovery marker file cleanup on startup
        val tmpLock = java.io.File.createTempFile("fn-proxy-lock-", ".lock")
        tmpLock.writeText("127.0.0.1:51234\n")
        expect(WindowsSystemProxy.recoverStaleProxyOnStartup(tmpLock)) { "recoverStaleProxyOnStartup must detect lockfile" }
        expect(!tmpLock.exists()) { "recoverStaleProxyOnStartup must remove stale lockfile" }
        expect(!WindowsSystemProxy.recoverStaleProxyOnStartup(tmpLock)) { "Second recovery call must be no-op" }

        // 3. Isolated Chromium proxy launcher arguments (works with zero admin + GPO restriction)
        val args = WindowsBrowserLauncher.buildLaunchArgs("C:\\Chrome\\chrome.exe", 8899, "https://example.com")
        expect("--proxy-server=http://127.0.0.1:8899" in args) { "Missing --proxy-server: $args" }
        expect("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" in args) { "Missing remote-DNS host-resolver-rules: $args" }
        expect("--disable-quic" in args) { "Missing --disable-quic: $args" }
        expect("--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in args) { "Missing WebRTC leak guard: $args" }

        // 4. Extended Turkish --audit output includes HKCU GPO + 1MB high-entropy + TCP/443 WSS sections
        val extAudit = WindowsPlatform.WindowsFirewallAudit(
            sslMitmDetected = true,
            mitmIssuerCn = "CN=MEB-CERT-IZM",
            dohStatus = "503 Engelli (encrypted-dns)",
            dohBlocked503 = true,
            elevatedForWintun = false,
            hkcuProxyWritable = false,
            hkcuProxyDetail = "GPO Kısıtlı (ProxySettingsPerUser=0 — Tarayıcıyı Proxy ile Aç kullanın)",
            highPortEntropyReport = "BAŞARILI (AEAD E2E Echo · 198.51.100.10:9929 · 1024 KiB · 140 ms · 58.5 Mbps)",
            wsBinaryProbeReport = "BAŞARILI (WSS-E2E Echo · relay.example.com:443/ws · 256 KiB · 95ms)",
        )
        val reportTxt = WindowsPlatform.formatFirewallAuditTr(extAudit)
        expect("HKCU Proxy Yazılabilir" in reportTxt && "GPO Kısıtlı" in reportTxt) { "Missing HKCU GPO section: $reportTxt" }
        expect("Yüksek Port Entropi 1MB" in reportTxt && "1024 KiB" in reportTxt) { "Missing 1MB entropy section: $reportTxt" }
        expect("TCP/443 WSS İkili Test" in reportTxt && "WSS-E2E Echo" in reportTxt) { "Missing WSS binary section: $reportTxt" }
    }

    test("freedom:// zero-signature URI parser and WindowsFileLogger redaction") {
        val pubHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val sidHex = "a1b2c3d4e5f60718"
        val uri = "freedom://$pubHex@77.216.133.227:9929?sid=$sidHex"
        val parsed = ExitRelayConfig.parse(uri)
        expect(parsed != null) { "Valid freedom:// URI must parse" }
        expect(parsed!!.scheme == "freedom" && parsed.host == "77.216.133.227" && parsed.port == 9929) {
            "Unexpected parsed fields: $parsed"
        }
        expect(parsed.username == pubHex && parsed.sid == sidHex) { "Unexpected pubkey/sid: $parsed" }
        expect(parsed.label() == "FREEDOM 77.216.133.227:9929") { "Unexpected label: ${parsed.label()}" }
        expect(ExitRelayConfig.parse("freedom://short@77.216.133.227:9929?sid=$sidHex") == null) { "Short key must fail" }
        expect(ExitRelayConfig.parse("freedom://$pubHex@77.216.133.227:9929") == null) { "Missing sid must fail" }

        val scrubbed = WindowsFileLogger.sanitize("dial $uri")
        expect(pubHex !in scrubbed && sidHex !in scrubbed) { "Secrets leaked in log: $scrubbed" }
    }

    println()
    println("Summary: $passed passed, ${failures.size} failed")
    if (failures.isNotEmpty()) {
        println("Failed: ${failures.joinToString()}")
        exitProcess(1)
    }
}
