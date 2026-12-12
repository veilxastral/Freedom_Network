// Freedom Network — Windows 10/11 x64 application (Kotlin/JVM, JDK Swing, Rust DLL via JNI).
//
// Self-contained: the JNI boundary (class com.freedom.network.Native), the wire codec mirrored from
// Native/Core.rs, typed models, the platform-TLS prober, the diagnostic session
// orchestrator, the Turkish text catalogue, and this platform's integration.
// The shared section below is kept byte-identical with the other platform module.

package com.freedom.network

import java.time.Duration
import java.net.http.HttpTimeoutException
import java.net.http.HttpResponse
import java.net.http.HttpRequest
import java.net.http.HttpClient
import java.net.URI
import java.net.ProxySelector
import java.net.ConnectException
import java.awt.BasicStroke
import java.awt.CardLayout
import java.awt.Cursor
import java.awt.LinearGradientPaint
import java.awt.RadialGradientPaint
import java.awt.datatransfer.StringSelection
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import java.awt.geom.Path2D
import java.awt.geom.RoundRectangle2D
import java.awt.geom.Arc2D
import java.awt.geom.Ellipse2D
import java.awt.geom.Line2D
import java.awt.BorderLayout
import java.awt.Color
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Font
import java.awt.Frame
import java.awt.Graphics
import java.awt.Graphics2D
import java.awt.GridBagConstraints
import java.awt.GridBagLayout
import java.awt.GridLayout
import java.awt.Insets
import java.awt.RenderingHints
import java.awt.Toolkit
import java.awt.event.ComponentAdapter
import java.awt.event.ComponentEvent
import java.awt.event.WindowAdapter
import java.awt.event.WindowEvent
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.PushbackInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.channels.SocketChannel
import java.nio.channels.DatagramChannel
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.KeyStore
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.imageio.ImageIO
import javax.swing.BorderFactory
import javax.swing.BoxLayout
import javax.swing.Icon
import javax.swing.JButton
import javax.swing.JCheckBox
import javax.swing.JComboBox
import javax.swing.JComponent
import javax.swing.JFrame
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JProgressBar
import javax.swing.JScrollPane
import javax.swing.JTextArea
import javax.swing.JTextField
import javax.swing.ScrollPaneConstants
import javax.swing.SwingConstants
import javax.swing.SwingUtilities
import javax.swing.Timer
import javax.swing.UIManager
import javax.swing.WindowConstants
import javax.swing.plaf.basic.BasicScrollBarUI
import java.awt.event.HierarchyEvent
import java.awt.event.HierarchyListener
import java.security.SecureRandom
import java.awt.ComponentOrientation
import java.io.InputStreamReader
import java.util.Properties
import javax.swing.Box
import javax.swing.DefaultListModel
import javax.swing.JDialog
import javax.swing.JList
import javax.swing.ListSelectionModel
import javax.swing.plaf.basic.BasicButtonUI
import javax.swing.plaf.basic.BasicComboBoxUI
import javax.swing.plaf.basic.BasicComboPopup
import javax.swing.plaf.basic.BasicProgressBarUI
import javax.swing.plaf.basic.ComboPopup
import kotlin.system.exitProcess

// ==================================================================================
// SHARED SECTION — identical in Android/Core.kt and Windows/Core.kt. Edit both together.
// ==================================================================================

// ------------------------------------------------------------------ JNI

/** The single JNI boundary. Symbols: Java_com_freedom_network_Native_* in Native/Core.rs. */
object Native {
    const val EXPECTED_API = 1
    const val LIBRARY = "freedom"

    /** Null when the native library loaded; otherwise the reason it did not. */
    val loadError: Throwable? = try {
        System.loadLibrary(LIBRARY)
        null
    } catch (e: UnsatisfiedLinkError) {
        e
    } catch (e: SecurityException) {
        e
    } catch (t: Throwable) {
        t
    }

    val available: Boolean get() = loadError == null

    @JvmStatic external fun apiVersion(): Int
    @JvmStatic external fun engineVersion(): String?
    @JvmStatic external fun create(config: ByteArray?): Long
    @JvmStatic external fun destroy(handle: Long): Int
    @JvmStatic external fun detectEnvironment(): ByteArray?
    @JvmStatic external fun setEnvironment(handle: Long, env: ByteArray): Int
    @JvmStatic external fun diagnose(handle: Long, request: ByteArray): ByteArray?
    @JvmStatic external fun submitTls(handle: Long, observations: ByteArray): Int
    @JvmStatic external fun evaluate(handle: Long): ByteArray?
    @JvmStatic external fun networkChanged(handle: Long): Int
    @JvmStatic external fun markApplied(handle: Long, action: Int): Int
    @JvmStatic external fun dohQuery(request: ByteArray): ByteArray?
    @JvmStatic external fun systemConnections(): ByteArray?
    @JvmStatic external fun submitEncrypted(handle: Long, results: ByteArray): Int
    @JvmStatic external fun desyncPacket(handle: Long, request: ByteArray): ByteArray?
    @JvmStatic external fun startProxy(handle: Long, config: ByteArray): ByteArray?
    @JvmStatic external fun stopProxy(handle: Long): Int
    @JvmStatic external fun proxyStats(handle: Long): ByteArray?
    @JvmStatic external fun adblockCheckDomain(request: ByteArray): ByteArray?
    @JvmStatic external fun adblockCheckDnsResponse(request: ByteArray): ByteArray?
    @JvmStatic external fun adblockSetAllowlist(request: ByteArray): Int
    @JvmStatic external fun adblockSetCategories(request: ByteArray): Int
    @JvmStatic external fun adblockStats(): ByteArray?
    @JvmStatic external fun adblockResetStats(): Int
    @JvmStatic external fun onNetworkChanged(handle: Long): Long

    @Volatile var fdProtector: ((Int) -> Boolean)? = null

    @JvmStatic
    fun protectFdFromNative(fd: Int): Boolean = try {
        fdProtector?.invoke(fd) ?: true
    } catch (_: Throwable) {
        false
    }

    @JvmStatic external fun registerProtectCallback(): Int

    @Volatile var dnsProvider: ((String, ByteArray, Int) -> Pair<ByteArray, String>?)? = null

    /**
     * Invoked from Rust `TunEngine` DNS workers ONLY on encrypted DNS cache miss.
     * Framed response: `[protoLen: 1B][protoUtf8][wireDnsResponse]` or `null` on failure.
     */
    @JvmStatic
    fun dnsPostFromNative(url: String, query: ByteArray, timeoutMs: Int): ByteArray? = try {
        val res = dnsProvider?.invoke(url, query, timeoutMs) ?: return null
        val wire = res.first
        if (wire.size < 12) return null
        val protoBytes = res.second.toByteArray(Charsets.UTF_8)
        val pLen = protoBytes.size.coerceAtMost(255)
        val out = ByteArray(1 + pLen + wire.size)
        out[0] = pLen.toByte()
        System.arraycopy(protoBytes, 0, out, 1, pLen)
        System.arraycopy(wire, 0, out, 1 + pLen, wire.size)
        out
    } catch (_: Throwable) {
        null
    }

    @JvmStatic external fun registerDnsCallback(): Int
    @JvmStatic external fun tunStart(tunFd: Int, config: ByteArray): Long
    @JvmStatic external fun tunStartWintun(config: ByteArray): Long
    @JvmStatic external fun tunUpdateConfig(handle: Long, config: ByteArray): Int
    @JvmStatic external fun tunOnNetworkChanged(handle: Long, newNetHandle: Long): Int
    @JvmStatic external fun tunStats(handle: Long): ByteArray?
    @JvmStatic external fun tunStop(handle: Long): Int
    @JvmStatic external fun windowsSystemProxy(request: ByteArray): ByteArray?
}

object Codes {
    const val OK = 0
    const val INVALID_ARGUMENT = -1
    const val INVALID_HANDLE = -2
    const val WIRE = -3
    const val BUSY = -4
    const val LIMIT = -5
    const val PANIC = -6
    const val NO_ENVIRONMENT = -7
    const val NO_DATA = -8
    const val UNSUPPORTED = -9
    const val JNI = -10
    const val INTERNAL = -11
}

class NativeException(val code: Int, message: String) : Exception(message)

// ------------------------------------------------------------------ wire codec

/** Mirror of `wire` in Native/Core.rs: "DP", version 1, fields (tag u8, kind u8, len u32 BE, payload). */
class Record {
    sealed interface Value
    data class IntValue(val v: Long) : Value
    data class TextValue(val v: String) : Value
    data class RecordValue(val v: Record) : Value
    class BytesValue(val v: ByteArray) : Value {
        override fun equals(other: Any?) = other is BytesValue && other.v.contentEquals(v)
        override fun hashCode() = v.contentHashCode()
    }

    val fields = ArrayList<Pair<Int, Value>>()

    fun int(tag: Int, v: Long) = apply { fields += tag to IntValue(v) }
    fun int(tag: Int, v: Int) = int(tag, v.toLong())
    fun text(tag: Int, v: String) = apply { fields += tag to TextValue(Wire.truncateUtf8(v, Wire.MAX_TEXT)) }
    fun record(tag: Int, r: Record) = apply { fields += tag to RecordValue(r) }
    fun bytes(tag: Int, v: ByteArray) = apply { fields += tag to BytesValue(v.copyOf(minOf(v.size, Wire.MAX_BYTES))) }
    fun getBytes(tag: Int): ByteArray? = fields.firstOrNull { it.first == tag && it.second is BytesValue }?.let { (it.second as BytesValue).v }

    fun ints(tag: Int): List<Long> = fields.filter { it.first == tag }.mapNotNull { (it.second as? IntValue)?.v }
    fun texts(tag: Int): List<String> = fields.filter { it.first == tag }.mapNotNull { (it.second as? TextValue)?.v }
    fun records(tag: Int): List<Record> = fields.filter { it.first == tag }.mapNotNull { (it.second as? RecordValue)?.v }
    fun bytesAll(tag: Int): List<ByteArray> = fields.filter { it.first == tag }.mapNotNull { (it.second as? BytesValue)?.v }
    fun getInt(tag: Int): Long? = ints(tag).firstOrNull()
    fun getText(tag: Int): String? = texts(tag).firstOrNull()
    val status: Long? get() = getInt(Tags.STATUS)

    override fun equals(other: Any?) = other is Record && other.fields == fields
    override fun hashCode() = fields.hashCode()
}

class WireException(message: String) : Exception(message)

object Wire {
    const val VERSION = 1
    const val MAX_MESSAGE = 256 * 1024
    const val MAX_DEPTH = 4
    const val MAX_FIELDS = 8192
    const val MAX_TEXT = 4096
    private const val KIND_INT = 1
    private const val KIND_TEXT = 2
    private const val KIND_RECORD = 3
    private const val KIND_BYTES = 4
    const val MAX_BYTES = 16 * 1024

    fun truncateUtf8(s: String, max: Int): String {
        val bytes = s.toByteArray(Charsets.UTF_8)
        if (bytes.size <= max) return s
        var end = max
        while (end > 0 && (bytes[end].toInt() and 0xC0) == 0x80) end-- // never split a code point
        return String(bytes, 0, end, Charsets.UTF_8)
    }

    fun encode(r: Record): ByteArray {
        val out = ByteArrayOutputStream(256)
        out.write('D'.code); out.write('P'.code); out.write(VERSION)
        val count = IntArray(1)
        encodeFields(r, out, 0, count)
        if (out.size() > MAX_MESSAGE) throw WireException("message too large")
        return out.toByteArray()
    }

    private fun header(out: ByteArrayOutputStream, tag: Int, kind: Int, len: Int) {
        require(tag in 0..255) { "tag out of range" }
        out.write(tag); out.write(kind)
        out.write(ByteBuffer.allocate(4).putInt(len).array())
    }

    private fun encodeFields(r: Record, out: ByteArrayOutputStream, depth: Int, count: IntArray) {
        if (depth >= MAX_DEPTH) throw WireException("too deep")
        for ((tag, v) in r.fields) {
            if (++count[0] > MAX_FIELDS) throw WireException("too many fields")
            when (v) {
                is Record.IntValue -> {
                    header(out, tag, KIND_INT, 8)
                    out.write(ByteBuffer.allocate(8).putLong(v.v).array())
                }
                is Record.TextValue -> {
                    val b = v.v.toByteArray(Charsets.UTF_8)
                    header(out, tag, KIND_TEXT, b.size)
                    out.write(b)
                }
                is Record.BytesValue -> {
                    header(out, tag, KIND_BYTES, v.v.size)
                    out.write(v.v)
                }
                is Record.RecordValue -> {
                    val inner = ByteArrayOutputStream()
                    encodeFields(v.v, inner, depth + 1, count)
                    header(out, tag, KIND_RECORD, inner.size())
                    inner.writeTo(out)
                }
            }
            if (out.size() > MAX_MESSAGE) throw WireException("message too large")
        }
    }

    fun decode(b: ByteArray): Record {
        if (b.size > MAX_MESSAGE) throw WireException("message too large")
        if (b.size < 3) throw WireException("truncated")
        if (b[0] != 'D'.code.toByte() || b[1] != 'P'.code.toByte()) throw WireException("bad magic")
        if (b[2].toInt() != VERSION) throw WireException("bad version")
        return decodeFields(ByteBuffer.wrap(b, 3, b.size - 3).slice(), 0, IntArray(1))
    }

    private fun decodeFields(buf: ByteBuffer, depth: Int, count: IntArray): Record {
        if (depth >= MAX_DEPTH) throw WireException("too deep")
        val rec = Record()
        while (buf.hasRemaining()) {
            if (buf.remaining() < 6) throw WireException("truncated header")
            val tag = buf.get().toInt() and 0xFF
            val kind = buf.get().toInt() and 0xFF
            val len = buf.int.toLong() and 0xFFFFFFFFL
            if (len > buf.remaining()) throw WireException("truncated payload")
            if (++count[0] > MAX_FIELDS) throw WireException("too many fields")
            val payload = buf.slice().limit(len.toInt()) as ByteBuffer
            buf.position(buf.position() + len.toInt())
            val value: Record.Value = when (kind) {
                KIND_INT -> {
                    if (len != 8L) throw WireException("bad int length")
                    Record.IntValue(payload.long)
                }
                KIND_TEXT -> {
                    if (len > MAX_TEXT) throw WireException("text too long")
                    val decoder = Charsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                    try {
                        Record.TextValue(decoder.decode(payload).toString())
                    } catch (e: CharacterCodingException) {
                        throw WireException("bad utf-8")
                    }
                }
                KIND_RECORD -> Record.RecordValue(decodeFields(payload, depth + 1, count))
                KIND_BYTES -> {
                    if (len > MAX_BYTES) throw WireException("bytes too long")
                    Record.BytesValue(ByteArray(len.toInt()).also { payload.get(it) })
                }
                else -> throw WireException("bad kind $kind")
            }
            rec.fields += tag to value
        }
        return rec
    }
}

/** Field tags; mirror of `tags` in Native/Core.rs. */
object Tags {
    const val STATUS = 0

    object Config {
        const val TIMEOUT_MS = 1; const val DNS_SAMPLES = 2; const val MAX_PARALLEL = 3; const val COOLDOWN_MS = 4
        const val HYSTERESIS_PCT = 5; const val QUIC = 6; const val MTU = 7; const val TCP_SAMPLES = 8; const val BUDGET_MS = 9
    }

    object Env {
        const val OS_NAME = 1; const val OS_VERSION = 2; const val ARCH = 3; const val NETWORK_TYPE = 4; const val INTERFACE = 5
        const val DNS_SERVER = 6; const val GATEWAY = 7; const val MTU = 8; const val HAS_IPV4 = 9; const val HAS_IPV6 = 10
        const val CAPTIVE = 11; const val METERED = 12; const val VALIDATED = 13; const val PRIVATE_DNS = 14
        const val PRIVATE_DNS_NAME = 15; const val OS_BUILD = 16; const val CONNECTED = 17; const val RESTRICT_BACKGROUND = 18
    }

    object Request { const val TARGET = 1; const val ALT_DNS = 2 }

    object Run { const val GENERATION = 1; const val DURATION_US = 2; const val RESOLVER = 3; const val TARGET = 4; const val INVALID = 5; const val ENCRYPTED = 6 }

    object Resolver {
        const val SERVER = 1; const val ALTERNATE = 2; const val SENT = 3; const val RECEIVED = 4
        const val AVG_US = 5; const val JITTER_US = 6; const val STATUS = 7; const val TCP_STATUS = 8
    }

    object Target {
        const val HOST = 1; const val PORT = 2; const val DNS_STATUS = 3; const val DNS_US = 4; const val ADDRESS = 5
        const val HTTPS_RR = 6; const val ALPN = 7; const val ECH = 8; const val TCP4_STATUS = 9; const val TCP4_US = 10
        const val TCP6_STATUS = 11; const val TCP6_US = 12; const val QUIC_STATUS = 13; const val QUIC_US = 14
        const val QUIC_VERSION = 15; const val PMTU = 16; const val MTU_STATUS = 17; const val TLS_STATUS = 18
        const val TLS_US = 19; const val TLS_VERSION = 20; const val TLS_ALPN = 21; const val TLS_CIPHER = 22
        const val TCP4_ATTEMPTS = 23; const val TCP4_OK = 24; const val TCP6_ATTEMPTS = 25; const val TCP6_OK = 26
        const val MTU_PROBES = 27; const val DNS_SERVER = 28; const val DNS_TCP = 29; const val DNS_RCODE = 30
        const val LITERAL = 31; const val MTU_CEILING = 32
    }

    object TlsSubmit { const val RESULT = 1 }
    object EncSubmit { const val RESULT = 1 }
    object Enc {
        const val ENDPOINT = 1; const val PROTOCOL = 2; const val TRANSPORT = 3; const val RTT_US = 4
        const val QUERY_NAME = 5; const val QTYPE = 6; const val RESPONSE = 7; const val STATUS = 8; const val ANSWERS = 9
    }
    object DohQuery { const val NAME = 1; const val QTYPE = 2; const val QUERY = 1 }
    object Sysnet {
        const val TOTAL = 1; const val ESTABLISHED = 2; const val LISTEN = 3; const val SYN_SENT = 4; const val TIME_WAIT = 5
        const val CLOSE_WAIT = 6; const val UDP = 7; const val PROCESS = 8; const val FINDING = 9; const val EXPOSED = 10; const val OS_ERROR = 11
    }
    object Process {
        const val PID = 1; const val NAME = 2; const val ESTABLISHED = 3; const val SYN_SENT = 4; const val LISTEN = 5
        const val UDP = 6; const val REMOTES = 7; const val CLOSE_WAIT = 8; const val SAMPLE = 9
    }
    object Finding { const val CODE = 1; const val SUBJECT = 2; const val ARG = 3 }

    object Tls {
        const val HOST = 1; const val PORT = 2; const val STATUS = 3; const val HANDSHAKE_US = 4
        const val VERSION = 5; const val ALPN = 6; const val CIPHER = 7
    }

    object Eval { const val SCORE = 1; const val EWMA = 2; const val GENERATION = 3; const val DIAGNOSIS = 4; const val DECISION = 5; const val STABILITY = 6; const val EVALUATIONS = 7; const val DESYNC_MODE = 8 }
    object Diagnosis { const val CATEGORY = 1; const val CONFIDENCE = 2; const val OBSERVATION = 3 }
    object Observation { const val CODE = 1; const val SUBJECT = 2; const val ARG = 3 }
    object Decision { const val STATE = 1; const val ACTION = 2; const val CONFIDENCE = 3; const val CATEGORY = 4; const val COOLDOWN_MS = 5; const val PARAM = 6; const val HIGH_IMPACT = 7 }
    object Desync {
        const val MODE = 1; const val FAKE_TTL = 2; const val SPLIT_POS = 3; const val DROP_RST = 4
        const val PORT = 5; const val PACKET = 6; const val OUT_PACKET = 7; const val DROPPED = 8
        const val PROTOCOL = 9; const val SNI = 10; const val ECH = 11; const val POST_QUANTUM = 12
        const val CONNECTIONS = 13; const val TLS_SPLIT = 14; const val HTTP_SPLIT = 15
        const val FAKE_SENT = 16; const val RST_DROPPED = 17; const val ACTIVE = 18
        const val VISION_SPLICE = 19; const val REALITY_DEST = 20
        const val BLOCK_TRACKERS = 22; const val STRIP_PARAMS = 23
        const val TRACKERS_BLOCKED = 24; const val PARAMS_STRIPPED = 25
    }
    object Adblock {
        const val DOMAIN = 1; const val BLOCKED = 2; const val CATEGORY = 3; const val MATCHED_RULE = 4
        const val VIA_CNAME = 5; const val DNS_RESPONSE = 6; const val ALLOWLIST_ENTRY = 7
        const val ENABLE_ADS = 8; const val ENABLE_TRACKERS = 9; const val ENABLE_OEM = 10; const val ENABLE_MALWARE = 11
        const val TOTAL_BLOCKED = 12; const val ADS_BLOCKED = 13; const val TRACKERS_BLOCKED = 14
        const val OEM_BLOCKED = 15; const val MALWARE_BLOCKED = 16; const val CNAME_BLOCKED = 17
        const val NET_EPOCH = 18; const val RECENT_BLOCKED = 19
    }
    object TunCfg {
        const val MODE = 1; const val RELAY_URI = 2; const val STRICT_DNS = 3
        const val ADBLOCK_ENABLED = 4; const val QUIC_PASSTHROUGH = 5; const val WEBRTC_STUN_SHIELD = 6
        const val LOW_LATENCY_PRIORITY = 7; const val CUSTOM_DNS = 8; const val MTU = 9
        const val SUPPRESS_IPV6_DNS = 10; const val NET_HANDLE = 11
        const val WINTUN_RING_BYTES = 12; const val RAW_DESYNC_MODE = 13
        const val SKIP_FD_PROTECT = 14
    }
    object TunStats {
        const val PING_MS = 1; const val JITTER_TENTHS_MS = 2; const val DNS_PROTO = 3
        const val BLOCKED_ADS = 4; const val ACTIVE_TCP = 5; const val ACTIVE_UDP = 6
        const val TX_BYTES = 7; const val RX_BYTES = 8
        const val P0_PACKETS = 9; const val P1_PACKETS = 10; const val P2_PACKETS = 11
        const val FAST_PATH_SPLICES = 12; const val FAIL_CLOSED = 13; const val ROUTE_LABEL = 14
        const val ECH_READY = 15; const val CACHE_HITS = 16; const val ROAMING_REBINDS = 17
    }
}

/** Configuration passed over JNI to the pure-Rust zero-copy `TunEngine`. */
data class RustTunConfig(
    val mode: TunnelMode = TunnelMode.DIRECT_DPI,
    val relayUri: String = "",
    val strictDnsShield: Boolean = true,
    val adblockEnabled: Boolean = true,
    val quicPassthrough: Boolean = true,
    val webrtcStunShield: Boolean = false,
    val lowLatencyPriority: Boolean = true,
    val customDns: String = "",
    val mtu: Int = 1500,
    val suppressIpv6Dns: Boolean = true,
    val netHandle: Long = 0L,
    val wintunRingBytes: Int = 8 * 1024 * 1024,
    val rawDesyncMode: Boolean = false,
    val skipFdProtect: Boolean = false,
)

/** Live low-latency telemetry read from the pure-Rust `TunEngine`. */
data class RustTunStats(
    val pingMs: Long = 0L,
    val jitterTenthsMs: Long = 0L,
    val dnsProto: String = "DoH3",
    val blockedAds: Long = 0L,
    val activeTcp: Long = 0L,
    val activeUdp: Long = 0L,
    val txBytes: Long = 0L,
    val rxBytes: Long = 0L,
    val p0Packets: Long = 0L,
    val p1Packets: Long = 0L,
    val p2Packets: Long = 0L,
    val fastPathSplices: Long = 0L,
    val failClosed: Boolean = false,
    val routeLabel: String = "",
    val echReady: Boolean = true,
    val cacheHits: Long = 0L,
    val roamingRebinds: Long = 0L,
) {
    /** Formatted RFC 3550 jitter in milliseconds with 1 decimal place (e.g. `"1.2 ms"`). */
    fun formattedJitterMs(): String =
        if (jitterTenthsMs > 0L) String.format(java.util.Locale.US, "%.1f ms", jitterTenthsMs / 10.0) else "-- ms"
}

/** Typed JNI bridge for the pure-Rust zero-copy event-driven `TunEngine` (`Native/Core.rs::tun_engine`). */
object RustTunBridge {
    fun encodeConfig(cfg: RustTunConfig): ByteArray {
        val r = Record()
            .int(Tags.TunCfg.STRICT_DNS, if (cfg.strictDnsShield) 1L else 0L)
            .int(Tags.TunCfg.ADBLOCK_ENABLED, if (cfg.adblockEnabled) 1L else 0L)
            .int(Tags.TunCfg.QUIC_PASSTHROUGH, if (cfg.quicPassthrough) 1L else 0L)
            .int(Tags.TunCfg.WEBRTC_STUN_SHIELD, if (cfg.webrtcStunShield) 1L else 0L)
            .int(Tags.TunCfg.LOW_LATENCY_PRIORITY, if (cfg.lowLatencyPriority) 1L else 0L)
            .int(Tags.TunCfg.MTU, cfg.mtu.coerceIn(1280, 9000).toLong())
            .int(Tags.TunCfg.SUPPRESS_IPV6_DNS, if (cfg.suppressIpv6Dns) 1L else 0L)
            .int(Tags.TunCfg.NET_HANDLE, cfg.netHandle.coerceAtLeast(0L))
            .int(Tags.TunCfg.WINTUN_RING_BYTES, cfg.wintunRingBytes.toLong())
            .int(Tags.TunCfg.RAW_DESYNC_MODE, if (cfg.rawDesyncMode) 1L else 0L)
            .int(Tags.TunCfg.SKIP_FD_PROTECT, if (cfg.skipFdProtect) 1L else 0L)
            .text(Tags.TunCfg.MODE, cfg.mode.id)
        if (cfg.relayUri.isNotBlank()) r.text(Tags.TunCfg.RELAY_URI, cfg.relayUri.trim())
        if (cfg.customDns.isNotBlank()) r.text(Tags.TunCfg.CUSTOM_DNS, cfg.customDns.trim())
        return Wire.encode(r)
    }

    fun decodeStats(bytes: ByteArray?): RustTunStats {
        if (bytes == null || bytes.isEmpty()) return RustTunStats()
        val r = runCatching { Wire.decode(bytes) }.getOrNull() ?: return RustTunStats()
        return RustTunStats(
            pingMs = r.getInt(Tags.TunStats.PING_MS) ?: 0L,
            jitterTenthsMs = r.getInt(Tags.TunStats.JITTER_TENTHS_MS) ?: 0L,
            dnsProto = r.getText(Tags.TunStats.DNS_PROTO)?.ifBlank { "DoH3" } ?: "DoH3",
            blockedAds = r.getInt(Tags.TunStats.BLOCKED_ADS) ?: 0L,
            activeTcp = r.getInt(Tags.TunStats.ACTIVE_TCP) ?: 0L,
            activeUdp = r.getInt(Tags.TunStats.ACTIVE_UDP) ?: 0L,
            txBytes = r.getInt(Tags.TunStats.TX_BYTES) ?: 0L,
            rxBytes = r.getInt(Tags.TunStats.RX_BYTES) ?: 0L,
            p0Packets = r.getInt(Tags.TunStats.P0_PACKETS) ?: 0L,
            p1Packets = r.getInt(Tags.TunStats.P1_PACKETS) ?: 0L,
            p2Packets = r.getInt(Tags.TunStats.P2_PACKETS) ?: 0L,
            fastPathSplices = r.getInt(Tags.TunStats.FAST_PATH_SPLICES) ?: 0L,
            failClosed = (r.getInt(Tags.TunStats.FAIL_CLOSED) ?: 0L) != 0L,
            routeLabel = r.getText(Tags.TunStats.ROUTE_LABEL).orEmpty(),
            echReady = (r.getInt(Tags.TunStats.ECH_READY) ?: 1L) != 0L,
            cacheHits = r.getInt(Tags.TunStats.CACHE_HITS) ?: 0L,
            roamingRebinds = r.getInt(Tags.TunStats.ROAMING_REBINDS) ?: 0L,
        )
    }

    fun startFd(tunFd: Int, cfg: RustTunConfig): Long =
        if (!Native.available) -1L else runCatching { Native.tunStart(tunFd, encodeConfig(cfg)) }.getOrDefault(-1L)

    fun startWintun(cfg: RustTunConfig): Long =
        if (!Native.available) -1L else runCatching { Native.tunStartWintun(encodeConfig(cfg)) }.getOrDefault(-1L)

    fun updateConfig(handle: Long, cfg: RustTunConfig): Boolean =
        handle > 0L && Native.available && runCatching {
            Native.tunUpdateConfig(handle, encodeConfig(cfg)) == Codes.OK
        }.getOrDefault(false)

    fun onNetworkChanged(handle: Long, newNetHandle: Long): Boolean =
        handle > 0L && Native.available && runCatching {
            Native.tunOnNetworkChanged(handle, newNetHandle.coerceAtLeast(0L)) == Codes.OK
        }.getOrDefault(false)

    fun readStats(handle: Long): RustTunStats =
        if (handle <= 0L || !Native.available) {
            RustTunStats()
        } else {
            decodeStats(runCatching { Native.tunStats(handle) }.getOrNull())
        }

    fun stop(handle: Long) {
        if (handle > 0L && Native.available) {
            runCatching { Native.tunStop(handle) }
        }
    }
}

// ------------------------------------------------------------------ models

const val NO = 0
const val YES = 1
const val UNKNOWN = 2

object NetworkType { const val UNKNOWN = 0; const val WIFI = 1; const val CELLULAR = 2; const val ETHERNET = 3; const val VPN = 4; const val OTHER = 5 }

data class EngineConfig(
    val timeoutMs: Int = 1500,
    val dnsSamples: Int = 5,
    val tcpSamples: Int = 3,
    val maxParallel: Int = 4,
    val cooldownMs: Int = 60_000,
    val hysteresisPct: Int = 10,
    val quic: Boolean = true,
    val mtu: Boolean = true,
    val budgetMs: Int = 20_000,
) {
    fun toRecord(): Record = Record()
        .int(Tags.Config.TIMEOUT_MS, timeoutMs).int(Tags.Config.DNS_SAMPLES, dnsSamples)
        .int(Tags.Config.TCP_SAMPLES, tcpSamples).int(Tags.Config.MAX_PARALLEL, maxParallel)
        .int(Tags.Config.COOLDOWN_MS, cooldownMs).int(Tags.Config.HYSTERESIS_PCT, hysteresisPct)
        .int(Tags.Config.QUIC, if (quic) 1 else 0).int(Tags.Config.MTU, if (mtu) 1 else 0)
        .int(Tags.Config.BUDGET_MS, budgetMs)
}

data class EnvironmentInfo(
    val osName: String = "",
    val osVersion: String = "",
    val osBuild: Long = 0,
    val arch: String = "",
    val networkType: Int = NetworkType.UNKNOWN,
    val interfaceName: String = "",
    val dnsServers: List<String> = emptyList(),
    val gateways: List<String> = emptyList(),
    val mtu: Int = 0,
    val hasIpv4: Int = UNKNOWN,
    val hasIpv6: Int = UNKNOWN,
    val captive: Int = UNKNOWN,
    val metered: Int = UNKNOWN,
    val validated: Int = UNKNOWN,
    val privateDns: Int = UNKNOWN,
    val privateDnsName: String = "",
    val connected: Int = UNKNOWN,
    val restrictBackground: Int = UNKNOWN,
) {
    fun toRecord(): Record {
        val r = Record()
            .text(Tags.Env.OS_NAME, osName).text(Tags.Env.OS_VERSION, osVersion).int(Tags.Env.OS_BUILD, osBuild)
            .text(Tags.Env.ARCH, arch).int(Tags.Env.NETWORK_TYPE, networkType).text(Tags.Env.INTERFACE, interfaceName)
            .int(Tags.Env.MTU, mtu).int(Tags.Env.HAS_IPV4, hasIpv4).int(Tags.Env.HAS_IPV6, hasIpv6)
            .int(Tags.Env.CAPTIVE, captive).int(Tags.Env.METERED, metered).int(Tags.Env.VALIDATED, validated)
            .int(Tags.Env.PRIVATE_DNS, privateDns).text(Tags.Env.PRIVATE_DNS_NAME, privateDnsName)
            .int(Tags.Env.CONNECTED, connected).int(Tags.Env.RESTRICT_BACKGROUND, restrictBackground)
        dnsServers.take(8).forEach { r.text(Tags.Env.DNS_SERVER, it) }
        gateways.take(8).forEach { r.text(Tags.Env.GATEWAY, it) }
        return r
    }

    /** Stable fingerprint used to detect network changes without storing history. */
    fun fingerprint(): String = listOf(networkType, interfaceName, dnsServers, gateways, connected, hasIpv6).joinToString("|")

    companion object {
        fun fromRecord(r: Record) = EnvironmentInfo(
            osName = r.getText(Tags.Env.OS_NAME) ?: "",
            osVersion = r.getText(Tags.Env.OS_VERSION) ?: "",
            osBuild = r.getInt(Tags.Env.OS_BUILD) ?: 0,
            arch = r.getText(Tags.Env.ARCH) ?: "",
            networkType = (r.getInt(Tags.Env.NETWORK_TYPE) ?: 0).toInt(),
            interfaceName = r.getText(Tags.Env.INTERFACE) ?: "",
            dnsServers = r.texts(Tags.Env.DNS_SERVER),
            gateways = r.texts(Tags.Env.GATEWAY),
            mtu = (r.getInt(Tags.Env.MTU) ?: 0).toInt(),
            hasIpv4 = (r.getInt(Tags.Env.HAS_IPV4) ?: 2).toInt(),
            hasIpv6 = (r.getInt(Tags.Env.HAS_IPV6) ?: 2).toInt(),
            captive = (r.getInt(Tags.Env.CAPTIVE) ?: 2).toInt(),
            metered = (r.getInt(Tags.Env.METERED) ?: 2).toInt(),
            validated = (r.getInt(Tags.Env.VALIDATED) ?: 2).toInt(),
            privateDns = (r.getInt(Tags.Env.PRIVATE_DNS) ?: 2).toInt(),
            privateDnsName = r.getText(Tags.Env.PRIVATE_DNS_NAME) ?: "",
            connected = (r.getInt(Tags.Env.CONNECTED) ?: 2).toInt(),
            restrictBackground = (r.getInt(Tags.Env.RESTRICT_BACKGROUND) ?: 2).toInt(),
        )
    }
}

data class ResolverResult(
    val server: String, val alternate: Boolean, val sent: Int, val received: Int,
    val avgUs: Long, val jitterUs: Long, val status: Int, val tcpStatus: Int,
)

data class TargetResult(
    val host: String, val port: Int, val literal: Boolean,
    val dnsStatus: Int, val dnsUs: Long, val dnsServer: String, val dnsViaTcp: Boolean, val addresses: List<String>,
    val httpsRecord: Boolean, val alpn: List<String>, val ech: Boolean,
    val tcp4Status: Int, val tcp4Us: Long, val tcp4Attempts: Int, val tcp4Ok: Int,
    val tcp6Status: Int, val tcp6Us: Long, val tcp6Attempts: Int, val tcp6Ok: Int,
    val quicStatus: Int, val quicUs: Long, val quicVersions: List<Long>,
    val mtuStatus: Int, val pathMtu: Int, val mtuCeiling: Int, val mtuProbes: Int,
    val tlsStatus: Int, val tlsUs: Long, val tlsVersion: String, val tlsAlpn: String, val tlsCipher: String,
) {
    val tcpOk: Boolean get() = tcp4Ok > 0 || tcp6Ok > 0
}

data class RunResult(
    val status: Int, val generation: Long, val durationUs: Long,
    val resolvers: List<ResolverResult>, val targets: List<TargetResult>, val invalid: String?,
)

data class Observation(val code: Int, val subject: String, val args: List<Long>)
data class Diagnosis(val category: Int, val confidence: Int, val observations: List<Observation>)
data class Decision(val state: Int, val action: Int, val confidence: Int, val category: Int, val cooldownMs: Long, val param: Long, val highImpact: Boolean)

object DesyncMode {
    const val OFF = 0
    const val SPLIT = 1
    const val DISORDER = 2
    const val FAKE_BAD_SUM = 3
    const val FAKE_AUTO_TTL = 4
    const val QUIC_SCRAMBLE = 5
    const val ADAPTIVE_FULL = 6
    const val REALITY_VISION = 7
}

data class DesyncConfig(
    val mode: Int = DesyncMode.REALITY_VISION,
    val fakeTtl: Int = 5,
    val splitPos: Int = 2,
    val dropRst: Boolean = true,
    val port: Int = 0,
    val blockTrackers: Boolean = true,
    val stripUrlParams: Boolean = true,
) {
    fun toRecord(): Record = Record()
        .int(Tags.Desync.MODE, mode).int(Tags.Desync.FAKE_TTL, fakeTtl)
        .int(Tags.Desync.SPLIT_POS, splitPos).int(Tags.Desync.DROP_RST, if (dropRst) 1 else 0)
        .int(Tags.Desync.PORT, port)
        .int(Tags.Desync.BLOCK_TRACKERS, if (blockTrackers) 1 else 0)
        .int(Tags.Desync.STRIP_PARAMS, if (stripUrlParams) 1 else 0)
}

data class AdblockDecision(
    val blocked: Boolean = false,
    val category: Int = 0,
    val matchedRule: String = "",
    val viaCname: Boolean = false,
)

data class AdblockStats(
    val totalBlocked: Long = 0,
    val adsBlocked: Long = 0,
    val trackersBlocked: Long = 0,
    val oemBlocked: Long = 0,
    val malwareBlocked: Long = 0,
    val cnameBlocked: Long = 0,
    val netEpoch: Long = 0,
    val allowlist: List<String> = emptyList(),
    val recentBlocked: List<String> = emptyList(),
)

/** Zero-latency Rust reversed-label Trie ad/tracker/OEM/malware blocker & CNAME cloaking inspector. */
object AdblockEngine {
    const val CAT_NONE = 0
    const val CAT_ADS = 1
    const val CAT_TRACKERS = 2
    const val CAT_OEM = 3
    const val CAT_MALWARE = 4
    private const val MAX_RECENT_BLOCKED = 20

    @Volatile private var fallbackAllowlist: Set<String> = emptySet()
    private val recentLock = Any()
    private val recentBlocked = ArrayDeque<String>(MAX_RECENT_BLOCKED + 1)

    private fun recordRecentBlocked(host: String) {
        val clean = host.trim().trimEnd('.').lowercase(java.util.Locale.US)
        if (clean.isEmpty()) return
        synchronized(recentLock) {
            recentBlocked.remove(clean)
            recentBlocked.addFirst(clean)
            while (recentBlocked.size > MAX_RECENT_BLOCKED) {
                recentBlocked.removeLast()
            }
        }
    }

    /** Returns up to 20 most recently blocked domain names (newest first), backed directly by Rust `adblock`. */
    fun recentBlockedDomains(): List<String> {
        if (Native.available) {
            val fromRust = stats().recentBlocked
            if (fromRust.isNotEmpty()) return fromRust
        }
        return synchronized(recentLock) { recentBlocked.toList() }
    }

    /** Clears the in-memory recent blocked domains list (and resets Rust stats when available). */
    fun clearRecentBlocked() {
        synchronized(recentLock) { recentBlocked.clear() }
    }

    fun checkDomain(host: String): AdblockDecision {
        val clean = host.trim().trimEnd('.').lowercase(java.util.Locale.US)
        if (clean.isEmpty()) return AdblockDecision()
        if (Native.available) {
            val req = Wire.encode(Record().text(Tags.Adblock.DOMAIN, clean))
            val raw = runCatching { Native.adblockCheckDomain(req) }.getOrNull()
            if (raw != null) {
                val rec = runCatching { Wire.decode(raw) }.getOrNull()
                if (rec != null && (rec.getInt(Tags.STATUS)?.toInt() ?: Codes.INTERNAL) == Codes.OK) {
                    val decision = AdblockDecision(
                        blocked = (rec.getInt(Tags.Adblock.BLOCKED) ?: 0L) != 0L,
                        category = (rec.getInt(Tags.Adblock.CATEGORY) ?: 0L).toInt(),
                        matchedRule = rec.getText(Tags.Adblock.MATCHED_RULE).orEmpty(),
                        viaCname = (rec.getInt(Tags.Adblock.VIA_CNAME) ?: 0L) != 0L,
                    )
                    if (decision.blocked) recordRecentBlocked(clean)
                    return decision
                }
            }
        }
        val allow = fallbackAllowlist
        if (allow.any { a -> clean == a || clean.endsWith(".$a") }) return AdblockDecision()
        val blocked = IpPackets.isTrackerOrAdDomainFallback(clean)
        if (blocked) recordRecentBlocked(clean)
        return AdblockDecision(blocked = blocked, category = if (blocked) CAT_ADS else CAT_NONE)
    }

    fun checkDnsResponse(responseWire: ByteArray): AdblockDecision {
        if (responseWire.size < 12) return AdblockDecision()
        if (Native.available) {
            val req = Wire.encode(Record().bytes(Tags.Adblock.DNS_RESPONSE, responseWire))
            val raw = runCatching { Native.adblockCheckDnsResponse(req) }.getOrNull()
            if (raw != null) {
                val rec = runCatching { Wire.decode(raw) }.getOrNull()
                if (rec != null && (rec.getInt(Tags.STATUS)?.toInt() ?: Codes.INTERNAL) == Codes.OK) {
                    val decision = AdblockDecision(
                        blocked = (rec.getInt(Tags.Adblock.BLOCKED) ?: 0L) != 0L,
                        category = (rec.getInt(Tags.Adblock.CATEGORY) ?: 0L).toInt(),
                        matchedRule = rec.getText(Tags.Adblock.MATCHED_RULE).orEmpty(),
                        viaCname = (rec.getInt(Tags.Adblock.VIA_CNAME) ?: 0L) != 0L,
                    )
                    if (decision.blocked) {
                        val qname = IpPackets.parseDnsQuestionName(responseWire).orEmpty()
                        recordRecentBlocked(qname.ifEmpty { decision.matchedRule })
                    }
                    return decision
                }
            }
        }
        return AdblockDecision()
    }

    fun setAllowlist(domains: Collection<String>): Boolean {
        val clean = domains.mapNotNull { raw ->
            raw.trim().trimEnd('.').lowercase(java.util.Locale.US).takeIf { it.isNotEmpty() }
        }.distinct()
        fallbackAllowlist = clean.toSet()
        synchronized(recentLock) {
            recentBlocked.removeAll { blocked ->
                clean.any { a -> blocked == a || blocked.endsWith(".$a") }
            }
        }
        if (!Native.available) return true
        val rec = Record()
        for (d in clean) rec.text(Tags.Adblock.ALLOWLIST_ENTRY, d)
        return runCatching { Native.adblockSetAllowlist(Wire.encode(rec)) == Codes.OK }.getOrDefault(false)
    }

    fun setCategories(ads: Boolean = true, trackers: Boolean = true, oem: Boolean = true, malware: Boolean = true): Boolean {
        if (!Native.available) return true
        val rec = Record()
            .int(Tags.Adblock.ENABLE_ADS, if (ads) 1 else 0)
            .int(Tags.Adblock.ENABLE_TRACKERS, if (trackers) 1 else 0)
            .int(Tags.Adblock.ENABLE_OEM, if (oem) 1 else 0)
            .int(Tags.Adblock.ENABLE_MALWARE, if (malware) 1 else 0)
        return runCatching { Native.adblockSetCategories(Wire.encode(rec)) == Codes.OK }.getOrDefault(false)
    }

    fun stats(): AdblockStats {
        if (!Native.available) {
            return AdblockStats(
                allowlist = fallbackAllowlist.toList(),
                recentBlocked = synchronized(recentLock) { recentBlocked.toList() },
            )
        }
        val raw = runCatching { Native.adblockStats() }.getOrNull() ?: return AdblockStats()
        val rec = runCatching { Wire.decode(raw) }.getOrNull() ?: return AdblockStats()
        return AdblockStats(
            totalBlocked = rec.getInt(Tags.Adblock.TOTAL_BLOCKED) ?: 0L,
            adsBlocked = rec.getInt(Tags.Adblock.ADS_BLOCKED) ?: 0L,
            trackersBlocked = rec.getInt(Tags.Adblock.TRACKERS_BLOCKED) ?: 0L,
            oemBlocked = rec.getInt(Tags.Adblock.OEM_BLOCKED) ?: 0L,
            malwareBlocked = rec.getInt(Tags.Adblock.MALWARE_BLOCKED) ?: 0L,
            cnameBlocked = rec.getInt(Tags.Adblock.CNAME_BLOCKED) ?: 0L,
            netEpoch = rec.getInt(Tags.Adblock.NET_EPOCH) ?: 0L,
            allowlist = rec.texts(Tags.Adblock.ALLOWLIST_ENTRY),
            recentBlocked = rec.texts(Tags.Adblock.RECENT_BLOCKED),
        )
    }

    fun resetStats(): Boolean {
        clearRecentBlocked()
        return if (!Native.available) true else runCatching { Native.adblockResetStats() == Codes.OK }.getOrDefault(false)
    }

    fun onNetworkChanged(engineHandle: Long = 0L): Long =
        if (!Native.available) 0L else runCatching { Native.onNetworkChanged(engineHandle) }.getOrDefault(0L)
}

data class DesyncResult(
    val status: Int, val mode: Int, val dropped: Boolean, val protocol: Int,
    val sni: String, val ech: Boolean, val postQuantum: Boolean, val packets: List<ByteArray>,
)

data class ProxyStatus(
    val status: Int, val active: Boolean, val port: Int, val mode: Int,
    val connections: Long = 0, val tlsSplit: Long = 0, val httpSplit: Long = 0,
    val fakeSent: Long = 0, val rstDropped: Long = 0, val visionSplice: Long = 0,
    val trackersBlocked: Long = 0, val paramsStripped: Long = 0,
)

data class Evaluation(
    val status: Int, val score: Long, val ewma: Long, val generation: Long, val stability: Long,
    val evaluations: Long, val diagnoses: List<Diagnosis>, val decision: Decision?,
    val desyncMode: Int = DesyncMode.OFF,
)

object TlsStatus { const val NOT_RUN = 0; const val OK = 1; const val CERTIFICATE = 2; const val HANDSHAKE = 3; const val TIMEOUT = 4; const val IO = 5; const val UNSUPPORTED = 6 }

data class TlsResult(val host: String, val port: Int, val status: Int, val handshakeUs: Long, val version: String, val alpn: String, val cipher: String) {
    fun toRecord(): Record = Record()
        .text(Tags.Tls.HOST, host).int(Tags.Tls.PORT, port).int(Tags.Tls.STATUS, status)
        .int(Tags.Tls.HANDSHAKE_US, handshakeUs).text(Tags.Tls.VERSION, version)
        .text(Tags.Tls.ALPN, alpn).text(Tags.Tls.CIPHER, cipher)
}

object Decode {
    private fun Record.i(tag: Int) = (getInt(tag) ?: 0L).toInt()
    private fun Record.l(tag: Int) = getInt(tag) ?: 0L

    fun run(bytes: ByteArray?): RunResult {
        val r = Wire.decode(bytes ?: throw WireException("null result"))
        return RunResult(
            status = (r.status ?: Codes.INTERNAL.toLong()).toInt(),
            generation = r.l(Tags.Run.GENERATION),
            durationUs = r.l(Tags.Run.DURATION_US),
            resolvers = r.records(Tags.Run.RESOLVER).map {
                ResolverResult(
                    it.getText(Tags.Resolver.SERVER) ?: "", it.l(Tags.Resolver.ALTERNATE) == 1L,
                    it.i(Tags.Resolver.SENT), it.i(Tags.Resolver.RECEIVED), it.l(Tags.Resolver.AVG_US),
                    it.l(Tags.Resolver.JITTER_US), it.i(Tags.Resolver.STATUS), it.i(Tags.Resolver.TCP_STATUS),
                )
            },
            targets = r.records(Tags.Run.TARGET).map { t ->
                TargetResult(
                    host = t.getText(Tags.Target.HOST) ?: "", port = t.i(Tags.Target.PORT), literal = t.l(Tags.Target.LITERAL) == 1L,
                    dnsStatus = t.i(Tags.Target.DNS_STATUS), dnsUs = t.l(Tags.Target.DNS_US), dnsServer = t.getText(Tags.Target.DNS_SERVER) ?: "",
                    dnsViaTcp = t.l(Tags.Target.DNS_TCP) == 1L, addresses = t.texts(Tags.Target.ADDRESS),
                    httpsRecord = t.l(Tags.Target.HTTPS_RR) == 1L, alpn = t.texts(Tags.Target.ALPN), ech = t.l(Tags.Target.ECH) == 1L,
                    tcp4Status = t.i(Tags.Target.TCP4_STATUS), tcp4Us = t.l(Tags.Target.TCP4_US), tcp4Attempts = t.i(Tags.Target.TCP4_ATTEMPTS), tcp4Ok = t.i(Tags.Target.TCP4_OK),
                    tcp6Status = t.i(Tags.Target.TCP6_STATUS), tcp6Us = t.l(Tags.Target.TCP6_US), tcp6Attempts = t.i(Tags.Target.TCP6_ATTEMPTS), tcp6Ok = t.i(Tags.Target.TCP6_OK),
                    quicStatus = t.i(Tags.Target.QUIC_STATUS), quicUs = t.l(Tags.Target.QUIC_US), quicVersions = t.ints(Tags.Target.QUIC_VERSION),
                    mtuStatus = t.i(Tags.Target.MTU_STATUS), pathMtu = t.i(Tags.Target.PMTU), mtuCeiling = t.i(Tags.Target.MTU_CEILING), mtuProbes = t.i(Tags.Target.MTU_PROBES),
                    tlsStatus = t.i(Tags.Target.TLS_STATUS), tlsUs = t.l(Tags.Target.TLS_US), tlsVersion = t.getText(Tags.Target.TLS_VERSION) ?: "",
                    tlsAlpn = t.getText(Tags.Target.TLS_ALPN) ?: "", tlsCipher = t.getText(Tags.Target.TLS_CIPHER) ?: "",
                )
            },
            invalid = r.getText(Tags.Run.INVALID),
        )
    }

    fun evaluation(bytes: ByteArray?): Evaluation {
        val r = Wire.decode(bytes ?: throw WireException("null result"))
        return Evaluation(
            status = (r.status ?: Codes.INTERNAL.toLong()).toInt(),
            score = r.getInt(Tags.Eval.SCORE) ?: -1, ewma = r.getInt(Tags.Eval.EWMA) ?: -1,
            generation = r.l(Tags.Eval.GENERATION), stability = r.l(Tags.Eval.STABILITY), evaluations = r.l(Tags.Eval.EVALUATIONS),
            diagnoses = r.records(Tags.Eval.DIAGNOSIS).map { d ->
                Diagnosis(
                    d.i(Tags.Diagnosis.CATEGORY), d.i(Tags.Diagnosis.CONFIDENCE),
                    d.records(Tags.Diagnosis.OBSERVATION).map { o -> Observation(o.i(Tags.Observation.CODE), o.getText(Tags.Observation.SUBJECT) ?: "", o.ints(Tags.Observation.ARG)) },
                )
            },
            decision = r.records(Tags.Eval.DECISION).firstOrNull()?.let { d ->
                Decision(
                    d.i(Tags.Decision.STATE), d.i(Tags.Decision.ACTION), d.i(Tags.Decision.CONFIDENCE), d.i(Tags.Decision.CATEGORY),
                    d.l(Tags.Decision.COOLDOWN_MS), d.l(Tags.Decision.PARAM), d.l(Tags.Decision.HIGH_IMPACT) == 1L,
                )
            },
            desyncMode = r.i(Tags.Eval.DESYNC_MODE),
        )
    }

    fun desync(bytes: ByteArray?): DesyncResult {
        val r = Wire.decode(bytes ?: throw WireException("null result"))
        val pkts = r.fields.filter { it.first == Tags.Desync.OUT_PACKET }.mapNotNull { (it.second as? Record.BytesValue)?.v }
        return DesyncResult(
            status = (r.status ?: Codes.INTERNAL.toLong()).toInt(),
            mode = r.i(Tags.Desync.MODE),
            dropped = r.l(Tags.Desync.DROPPED) == 1L,
            protocol = r.i(Tags.Desync.PROTOCOL),
            sni = r.getText(Tags.Desync.SNI) ?: "",
            ech = r.l(Tags.Desync.ECH) == 1L,
            postQuantum = r.l(Tags.Desync.POST_QUANTUM) == 1L,
            packets = pkts,
        )
    }

    fun proxy(bytes: ByteArray?): ProxyStatus {
        val r = Wire.decode(bytes ?: throw WireException("null result"))
        return ProxyStatus(
            status = (r.status ?: Codes.INTERNAL.toLong()).toInt(),
            active = r.l(Tags.Desync.ACTIVE) == 1L,
            port = r.i(Tags.Desync.PORT),
            mode = r.i(Tags.Desync.MODE),
            connections = r.l(Tags.Desync.CONNECTIONS),
            tlsSplit = r.l(Tags.Desync.TLS_SPLIT),
            httpSplit = r.l(Tags.Desync.HTTP_SPLIT),
            fakeSent = r.l(Tags.Desync.FAKE_SENT),
            rstDropped = r.l(Tags.Desync.RST_DROPPED),
            visionSplice = r.l(Tags.Desync.VISION_SPLICE),
            trackersBlocked = r.l(Tags.Desync.TRACKERS_BLOCKED),
            paramsStripped = r.l(Tags.Desync.PARAMS_STRIPPED),
        )
    }
}

// ------------------------------------------------------------------ platform TLS

/**
 * TLS observation through the platform's validated TLS stack (Android Conscrypt /
 * JDK JSSE). Certificate validation is never disabled; failures are reported.
 */
class TlsProber(
    private val factory: SSLSocketFactory,
    private val connect: (host: String, port: Int, timeoutMs: Int) -> Socket,
    private val extraHostnameCheck: ((host: String, session: SSLSession) -> Boolean)? = null,
) {
    fun probe(host: String, port: Int, timeoutMs: Int): TlsResult {
        val start = System.nanoTime()
        fun result(status: Int, version: String = "", alpn: String = "", cipher: String = "") =
            TlsResult(host, port, status, (System.nanoTime() - start) / 1000, version, alpn, cipher)
        var raw: Socket? = null
        var ssl: SSLSocket? = null
        try {
            raw = connect(host, port, timeoutMs)
            raw.soTimeout = timeoutMs
            ssl = factory.createSocket(raw, host, port, true) as SSLSocket
            val params = ssl.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            params.applicationProtocols = arrayOf("h2", "http/1.1")
            val allowed = ssl.supportedProtocols.filter { it == "TLSv1.3" || it == "TLSv1.2" }
            if (allowed.isEmpty()) return result(TlsStatus.UNSUPPORTED)
            params.protocols = allowed.toTypedArray()
            ssl.sslParameters = params
            ssl.startHandshake()
            val session = ssl.session
            if (extraHostnameCheck != null && !extraHostnameCheck.invoke(host, session)) return result(TlsStatus.CERTIFICATE)
            return result(TlsStatus.OK, session.protocol ?: "", ssl.applicationProtocol ?: "", session.cipherSuite ?: "")
        } catch (e: SSLPeerUnverifiedException) {
            return result(TlsStatus.CERTIFICATE)
        } catch (e: SSLHandshakeException) {
            return result(if (isCertificateProblem(e)) TlsStatus.CERTIFICATE else TlsStatus.HANDSHAKE)
        } catch (e: SocketTimeoutException) {
            return result(TlsStatus.TIMEOUT)
        } catch (e: IOException) {
            return result(if (isCertificateProblem(e)) TlsStatus.CERTIFICATE else TlsStatus.IO)
        } catch (e: RuntimeException) {
            return result(TlsStatus.IO)
        } finally {
            try { ssl?.close() ?: raw?.close() } catch (_: IOException) { }
        }
    }

    private fun isCertificateProblem(e: Throwable): Boolean {
        var c: Throwable? = e
        var depth = 0
        while (c != null && depth++ < 8) {
            if (c is CertificateException || c is CertPathValidatorException || c is SSLPeerUnverifiedException) return true
            c = c.cause
        }
        return false
    }
}

// ------------------------------------------------------------------ session

/** Encrypted-DNS protocol identifiers (mirror of probe::ENC_* in Native/Core.rs). */
object EncProtocol {
    const val UNKNOWN = 0
    const val DOH = 1 // DNS over HTTPS, HTTP/2 (RFC 8484)
    const val DOH3 = 2 // DNS over HTTPS, HTTP/3 over QUIC (RFC 8484 + RFC 9114)
    const val DOT = 3 // DNS over TLS (RFC 7858)
    const val DOQ = 4 // DNS over dedicated QUIC (RFC 9250)
}

/** Result of one HTTPS exchange performed by the platform's own TLS/QUIC stack. */
data class DohResponse(val transport: Int, val rttUs: Long, val protocol: Int, val body: ByteArray?)

/**
 * Platform transport for RFC 8484 DoH: POST application/dns-message over the platform's
 * HTTPS client (HTTP/3 where the platform offers it, HTTP/2 otherwise). Certificate
 * validation is the platform's and is never relaxed.
 */
fun interface DohClient {
    fun post(url: String, body: ByteArray, timeoutMs: Int): DohResponse
}

data class EncryptedResult(val endpoint: String, val name: String, val protocol: Int, val transport: Int, val rttUs: Long, val status: Int = 0)

object Doh {
    const val MAX_ENDPOINTS = 4

    /** Only absolute https:// URLs are accepted: DoH is never sent in clear text. */
    fun validEndpoint(url: String): Boolean =
        url.length <= 256 && url.startsWith("https://") && runCatching { java.net.URI(url).host?.isNotEmpty() == true }.getOrDefault(false)

    /** RFC 8484 query bytes built by the native DNS codec (ID 0). */
    fun query(name: String, qtype: Int = 1): ByteArray? {
        val r = Wire.decode(Native.dohQuery(Wire.encode(Record().text(Tags.DohQuery.NAME, name).int(Tags.DohQuery.QTYPE, qtype))) ?: return null)
        return if (r.status?.toInt() == Codes.OK) r.getBytes(Tags.DohQuery.QUERY) else null
    }
}

data class ProcessInfo(
    val pid: Long, val name: String, val established: Int, val synSent: Int, val listen: Int,
    val closeWait: Int, val udp: Int, val remotes: Int, val sample: List<String>,
)

data class SystemSnapshot(
    val status: Int, val total: Int, val established: Int, val listen: Int, val synSent: Int, val timeWait: Int,
    val closeWait: Int, val udp: Int, val exposed: Int, val processes: List<ProcessInfo>, val findings: List<Observation>,
) {
    companion object {
        /** Machine-wide connections per process (Windows user mode; other platforms: UNSUPPORTED). */
        fun capture(): SystemSnapshot {
            val r = Wire.decode(Native.systemConnections() ?: throw WireException("null result"))
            fun i(rec: Record, tag: Int) = (rec.getInt(tag) ?: 0L).toInt()
            return SystemSnapshot(
                status = (r.status ?: Codes.INTERNAL.toLong()).toInt(),
                total = i(r, Tags.Sysnet.TOTAL), established = i(r, Tags.Sysnet.ESTABLISHED), listen = i(r, Tags.Sysnet.LISTEN),
                synSent = i(r, Tags.Sysnet.SYN_SENT), timeWait = i(r, Tags.Sysnet.TIME_WAIT), closeWait = i(r, Tags.Sysnet.CLOSE_WAIT),
                udp = i(r, Tags.Sysnet.UDP), exposed = i(r, Tags.Sysnet.EXPOSED),
                processes = r.records(Tags.Sysnet.PROCESS).map { p ->
                    ProcessInfo(
                        p.getInt(Tags.Process.PID) ?: 0, p.getText(Tags.Process.NAME) ?: "", i(p, Tags.Process.ESTABLISHED),
                        i(p, Tags.Process.SYN_SENT), i(p, Tags.Process.LISTEN), i(p, Tags.Process.CLOSE_WAIT), i(p, Tags.Process.UDP),
                        i(p, Tags.Process.REMOTES), p.texts(Tags.Process.SAMPLE),
                    )
                },
                findings = r.records(Tags.Sysnet.FINDING).map { f ->
                    Observation(i(f, Tags.Finding.CODE), f.getText(Tags.Finding.SUBJECT) ?: "", f.ints(Tags.Finding.ARG))
                },
            )
        }
    }
}

data class Report(val run: RunResult, val evaluation: Evaluation?, val tls: List<TlsResult>, val encrypted: List<EncryptedResult> = emptyList())

/** Owns one native engine handle; all calls are thread-safe and the handle is never reused. */
class DiagnosticSession(val config: EngineConfig = EngineConfig()) : AutoCloseable {
    private val handle: Long
    @Volatile private var closed = false

    init {
        Native.loadError?.let { throw NativeException(Codes.JNI, "Yerel kütüphane yüklenemedi: ${it.message}") }
        val api = Native.apiVersion()
        if (api != Native.EXPECTED_API) throw NativeException(Codes.UNSUPPORTED, "Yerel API sürümü uyumsuz: $api")
        handle = Native.create(Wire.encode(config.toRecord()))
        if (handle <= 0) throw NativeException(handle.toInt(), "Motor oluşturulamadı (${Text.code(handle.toInt())})")
    }

    private fun live(): Long {
        check(!closed) { "session closed" }
        return handle
    }

    fun setEnvironment(env: EnvironmentInfo): Int = Native.setEnvironment(live(), Wire.encode(env.toRecord()))

    fun diagnose(targets: List<String>, alternateDns: List<String>): RunResult {
        val req = Record()
        targets.forEach { req.text(Tags.Request.TARGET, it) }
        alternateDns.forEach { req.text(Tags.Request.ALT_DNS, it) }
        return Decode.run(Native.diagnose(live(), Wire.encode(req)))
    }

    fun submitTls(results: List<TlsResult>): Int {
        val r = Record()
        results.forEach { r.record(Tags.TlsSubmit.RESULT, it.toRecord()) }
        return Native.submitTls(live(), Wire.encode(r))
    }

    fun evaluate(): Evaluation = Decode.evaluation(Native.evaluate(live()))
    fun networkChanged(): Int = Native.networkChanged(live())
    fun onNetworkChanged(): Long = Native.onNetworkChanged(live())
    fun markApplied(action: Int): Int = Native.markApplied(live(), action)

    fun desyncPacket(packet: ByteArray, cfg: DesyncConfig = DesyncConfig()): DesyncResult {
        val req = cfg.toRecord().bytes(Tags.Desync.PACKET, packet)
        return Decode.desync(Native.desyncPacket(live(), Wire.encode(req)))
    }

    fun startProxy(cfg: DesyncConfig = DesyncConfig()): ProxyStatus =
        Decode.proxy(Native.startProxy(live(), Wire.encode(cfg.toRecord())))

    fun updateProxyConfig(cfg: DesyncConfig): ProxyStatus? {
        val current = runCatching { proxyStats() }.getOrNull() ?: return null
        if (!current.active || current.port <= 0) return current
        return startProxy(cfg.copy(port = current.port))
    }

    fun stopProxy(): Int = Native.stopProxy(live())

    fun proxyStats(): ProxyStatus = Decode.proxy(Native.proxyStats(live()))

    /** Full pipeline: native probes → platform TLS on reachable targets → evaluation. */
    /** Measures user-authorized encrypted resolvers and submits them for validation. */
    fun measureEncrypted(run: RunResult, endpoints: List<String>, client: DohClient): List<EncryptedResult> {
        val name = run.targets.firstOrNull { !it.literal }?.host ?: return emptyList()
        val query = Doh.query(name) ?: return emptyList()
        val results = ArrayList<EncryptedResult>()
        val submission = Record()
        for (url in endpoints.filter(Doh::validEndpoint).distinct().take(Doh.MAX_ENDPOINTS)) {
            val r = client.post(url, query, config.timeoutMs)
            val rec = Record().text(Tags.Enc.ENDPOINT, url).int(Tags.Enc.PROTOCOL, r.protocol).int(Tags.Enc.TRANSPORT, r.transport)
                .int(Tags.Enc.RTT_US, r.rttUs).text(Tags.Enc.QUERY_NAME, name).int(Tags.Enc.QTYPE, 1)
            r.body?.let { rec.bytes(Tags.Enc.RESPONSE, it) }
            submission.record(Tags.EncSubmit.RESULT, rec)
            results += EncryptedResult(url, name, r.protocol, r.transport, r.rttUs)
        }
        if (results.isNotEmpty()) Native.submitEncrypted(live(), Wire.encode(submission))
        return results
    }

    fun run(targets: List<String>, alternateDns: List<String>, tls: TlsProber?, doh: DohClient? = null, dohEndpoints: List<String> = emptyList()): Report {
        val run = diagnose(targets, alternateDns)
        if (run.status != Codes.OK) return Report(run, null, emptyList())
        val tlsResults = if (tls == null) emptyList() else run.targets.filter { it.tcpOk }.map { tls.probe(it.host, it.port, config.timeoutMs) }
        if (tlsResults.isNotEmpty()) submitTls(tlsResults)
        // The native run record predates the TLS probes; merge them so the report shows one view.
        val merged = run.copy(
            targets = run.targets.map { t ->
                tlsResults.firstOrNull { it.host == t.host && it.port == t.port }?.let {
                    t.copy(tlsStatus = it.status, tlsUs = it.handshakeUs, tlsVersion = it.version, tlsAlpn = it.alpn, tlsCipher = it.cipher)
                } ?: t
            },
        )
        val encrypted = if (doh != null && dohEndpoints.isNotEmpty()) measureEncrypted(run, dohEndpoints, doh) else emptyList()
        val evaluation = evaluate()
        // Status of each encrypted resolver as validated natively (parser verdict), for display.
        return Report(merged, evaluation, tlsResults, encrypted)
    }

    @Synchronized
    override fun close() {
        if (!closed) {
            closed = true
            Native.destroy(handle)
        }
    }
}

// ------------------------------------------------------------------ text (Turkish UI catalogue)

object Text {
    fun code(c: Int): String = when (c) {
        Codes.OK -> "tamam"
        Codes.INVALID_ARGUMENT -> "geçersiz girdi"
        Codes.INVALID_HANDLE -> "geçersiz motor tanıtıcısı"
        Codes.WIRE -> "veri biçimi hatası"
        Codes.BUSY -> "başka bir tanılama sürüyor"
        Codes.LIMIT -> "sınır aşıldı"
        Codes.PANIC -> "yerel motor iç hatası (yakalandı)"
        Codes.NO_ENVIRONMENT -> "ağ ortamı bilgisi yok"
        Codes.NO_DATA -> "veri yok (ağ değişmiş olabilir; tekrar tanılayın)"
        Codes.UNSUPPORTED -> "bu platformda desteklenmiyor"
        Codes.JNI -> "JNI hatası"
        Codes.INTERNAL -> "iç hata"
        else -> "kod $c"
    }

    fun status(s: Int): String = when (s) {
        0 -> "çalışmadı"; 1 -> "başarılı"; 2 -> "zaman aşımı"; 3 -> "reddedildi"; 4 -> "erişilemez"
        5 -> "hata"; 6 -> "geçersiz yanıt"; 7 -> "kayıt yok"; 8 -> "alan adı yok"; 9 -> "sunucu hatası"
        10 -> "desteklenmiyor"; 11 -> "atlandı"; 12 -> "yerel MTU sınırı"; 13 -> "platform izin vermedi"; else -> "durum $s"
    }

    fun tls(s: Int): String = when (s) {
        TlsStatus.NOT_RUN -> "çalışmadı"; TlsStatus.OK -> "başarılı"; TlsStatus.CERTIFICATE -> "sertifika doğrulanamadı"
        TlsStatus.HANDSHAKE -> "el sıkışma başarısız"; TlsStatus.TIMEOUT -> "zaman aşımı"; TlsStatus.IO -> "bağlantı kesildi"
        TlsStatus.UNSUPPORTED -> "desteklenmiyor"; else -> "durum $s"
    }

    fun category(c: Int): String = when (c) {
        0 -> "—"
        1 -> "DNS çözümleme hatası"
        2 -> "DNS zaman aşımı"
        3 -> "IPv4 bağlantı hatası"
        4 -> "IPv6 bağlantı hatası"
        5 -> "TCP bağlantı hatası"
        6 -> "UDP erişilebilirlik sorunu"
        7 -> "TLS anlaşma hatası"
        8 -> "Sertifika doğrulama hatası"
        9 -> "QUIC uyumsuzluğu"
        10 -> "HTTP/3 uyumsuzluğu"
        11 -> "MTU kaynaklı bağlantı sorunu"
        12 -> "Captive portal (ağ giriş sayfası)"
        13 -> "Yerel ağ kesintisi"
        14 -> "Uzak servis hatası"
        15 -> "Yetersiz kanıt"
        16 -> "Sorun tespit edilmedi"
        17 -> "Bilgilendirme"
        else -> "Kategori $c"
    }

    fun state(s: Int): String = when (s) {
        0 -> "Kararlı"
        1 -> "Ön gözlem — tekrar doğrulanması bekleniyor"
        2 -> "Öneri"
        3 -> "Bekleme süresi (gereksiz değişikliği önlemek için)"
        4 -> "Daha fazla kanıt gerekli"
        5 -> "Uygulanan değişiklik doğrulanıyor"
        6 -> "Değişiklik doğrulandı"
        7 -> "Değişiklik iyileştirme sağlamadı"
        else -> "Durum $s"
    }

    fun actionTitle(a: Int): String = when (a) {
        0 -> "Mevcut yapılandırmayı koru"
        1 -> "IPv4'ü tercih et"
        2 -> "IPv6'yı tercih et"
        3 -> "Alternatif (şifreli) DNS kullan"
        4 -> "TCP (HTTP/2) yoluna güven"
        5 -> "MTU değerini düşür"
        6 -> "Ağ giriş sayfasını aç"
        7 -> "Bekle ve tekrar dene"
        8 -> "Daha fazla ölçüm topla"
        9 -> "Saat ve ağ aracını kontrol et"
        10 -> "Servis sağlayıcı / ağ yöneticisiyle iletişime geç"
        11 -> "Son değişikliği geri al"
        12 -> "Yerel bağlantıyı kontrol et"
        13 -> "Hedef adını kontrol et"
        else -> "Eylem $a"
    }

    fun actionDetail(a: Int, param: Long): String = when (a) {
        0 -> "İşlem gerekmiyor."
        1 -> "IPv6 yolu çalışmıyor, IPv4 çalışıyor. Modem/yönlendirici IPv6 ayarlarını kontrol edin; gerekirse ağ bağdaştırıcısında IPv4'ü önceliklendirin (yönetici izni gerekir)."
        2 -> "IPv4 yolu çalışmıyor, IPv6 çalışıyor. Modem/yönlendirici IPv4 (NAT/DHCP) ayarlarını kontrol edin."
        3 -> "Sistem DNS'i sorunlu görünüyor. Güvendiğiniz bir şifreli DNS hizmetini kendiniz seçip ayarlayabilirsiniz (Android: Ayarlar › Ağ › Özel DNS; Windows: Ayarlar › Ağ › DNS sunucusu ataması › Şifreli DNS). Freedom Network sistem DNS'ini sessizce değiştirmez. Gizlilik notu: seçtiğiniz DNS sağlayıcısı sorgularınızı görür."
        4 -> "UDP/443 (QUIC) yolu yanıt vermiyor; uygulamalar normalde HTTP/2 (TCP) ile otomatik devam eder. Sorun yaşarsanız tarayıcıda QUIC/HTTP3'ü kapatabilirsiniz."
        5 -> "Ölçülen yol MTU'su ${param} bayt. Büyük paketler yolda düşüyor olabilir; bağdaştırıcı MTU değerini bu değere düşürmeyi değerlendirin (yönetici izni gerekir)."
        6 -> "Ağ bir giriş sayfası (captive portal) istiyor. Tarayıcıda giriş yapın; ardından tekrar tanılayın."
        7 -> "TLS anlaşması geçici olarak başarısız oldu. Bir süre sonra tekrar deneyin; sorun sürerse ağ yöneticisine bildirin."
        8 -> "Güvenilir bir sonuç için yeterli ölçüm yok. Tanılamayı tekrar çalıştırın veya başka bir test hedefi ekleyin."
        9 -> "Sertifika doğrulanamadı. Cihaz tarih/saatini, araya giren proxy veya güvenlik yazılımını ve captive portal olasılığını kontrol edin. Sertifika doğrulaması asla devre dışı bırakılmaz."
        10 -> "Sorun bu hedefe özgü görünüyor (diğer hedefler çalışıyor). Hizmet sağlayıcısıyla veya ağ yöneticisiyle iletişime geçin."
        11 -> "Uygulanan değişiklik (${actionTitle(param.toInt())}) bağlantıyı iyileştirmedi. Önceki ayara geri dönün."
        12 -> "Wi-Fi/kablo/mobil veri bağlantısını ve modemi kontrol edin."
        13 -> "Alan adı DNS'te bulunamadı (NXDOMAIN) ve diğer adlar çözülüyor: büyük olasılıkla yazım hatası veya kaldırılmış bir ad. DNS ayarlarını değiştirmek bu sorunu çözmez."
        else -> ""
    }

    fun observation(o: Observation): String {
        val s = o.subject
        fun a(i: Int) = o.args.getOrNull(i)?.toString() ?: "?"
        return when (o.code) {
            1 -> "Aktif ağ bağlantısı yok"
            2 -> "Platform captive portal bildirdi"
            3 -> "Platform internet erişimini doğrulamadı ($s)"
            4 -> "DNS sunucusu $s yanıt vermedi (${a(0)} sorgu, ${a(1)} yanıt)"
            5 -> "DNS sunucusu $s: %${a(0)} paket kaybı"
            6 -> "DNS sunucusu $s UDP'de yanıtsız, TCP'de yanıt veriyor"
            7 -> "$s: alan adı bulunamadı (NXDOMAIN) — yazım hatası olabilir"
            8 -> "$s: DNS sunucu hatası (RCODE ${a(0)})"
            9 -> "$s: DNS zaman aşımı"
            10 -> "$s: IPv4 TCP bağlantısı başarısız (${a(0)} deneme)"
            11 -> "$s: IPv6 TCP bağlantısı başarısız (${a(0)} deneme)"
            12 -> "$s: IPv4 TCP başarılı (${a(0)} ms)"
            13 -> "$s: IPv6 TCP başarılı (${a(0)} ms)"
            14 -> "$s: tüm TCP denemeleri başarısız (${a(0)} deneme)"
            15 -> "$s: TLS sertifikası doğrulanamadı"
            16 -> "$s: TLS anlaşması başarısız"
            17 -> "$s: TLS başarılı"
            18 -> "$s: DNS HTTPS kaydı HTTP/3 (h3) ilan ediyor"
            19 -> "$s: QUIC sürüm anlaşması yanıtı alınamadı (UDP)"
            20 -> "$s: QUIC v1 destekleniyor"
            21 -> "$s: sunucu QUIC v1 listelemiyor"
            22 -> "$s: yol MTU ${a(0)} bayt, beklenen ${a(1)} bayt"
            23 -> "$s: ECH yapılandırması DNS'te yayımlanmış"
            24 -> "$s: cihazda genel IPv6 adresi yok (IPv6 denemesi beklenen şekilde başarısız)"
            25 -> "$s: yüksek gecikme (${a(0)} ms)"
            26 -> "Windows 10 (build ${a(0)}): standart Microsoft desteği 14 Ekim 2025'te sona erdi; güvenlik güncellemeleri için Windows 11'e geçiş veya ESU önerilir"
            27 -> "Diğer hedeflere bağlantı başarılı (${a(0)} hedef)"
            28 -> "Test hedefi belirtilmedi"
            29 -> "$s: DNS sunucusu sorguyu reddetti (REFUSED)"
            30 -> "Ölçülü (kotalı) bağlantı"
            31 -> "DNS sunucusu $s: yüksek jitter (${a(0)} ms)"
            32 -> "Kullanıcı tanımlı DNS $s daha iyi ölçüldü (${a(0)} ms; sistem: ${a(1)} ms)"
            33 -> "$s: adres kaydı yok"
            34 -> "$s: sağlıklı (${a(0)} ms)"
            35 -> "Sonuç çıkarmak için yeterli ölçüm yok"
            36 -> "Arka plan veri kısıtlaması (Veri Tasarrufu) etkin"
            37 -> "Özel DNS (DNS over TLS) etkin${if (s.isNotEmpty()) ": $s" else ""}"
            38 -> "Sistem DNS sunucusu bilgisi alınamadı"
            40 -> "Şifreli DNS ${Text.encProtocol(o.args.getOrNull(1)?.toInt() ?: 0)} ($s) yanıtladı (${a(0)} ms)"
            41 -> "Şifreli DNS kullanılabilir: ${Text.encProtocol(o.args.getOrNull(1)?.toInt() ?: 0)} $s ${a(0)} ms (sistem DNS: ${a(2)} ms). Gizlilik için sistemde şifreli DNS'i etkinleştirmeyi değerlendirin"
            42 -> "Şifreli DNS $s yanıt vermedi (${status(o.args.getOrNull(0)?.toInt() ?: 5)}); uç nokta veya ağ politikası olabilir"
            43 -> "$s: sistem DNS'i alan adı yok diyor, bağımsız şifreli DNS (${Text.encProtocol(o.args.getOrNull(0)?.toInt() ?: 0)}) çözüyor — çözümleyici düzeyinde tutarsızlık"
            44 -> "$s: şifreli DNS de alan adının olmadığını doğruluyor"
            45 -> "$s: DNS yanıtı zehirlenmiş / sansür IP'sine yönlendirildi (${a(0)}.${a(1)}.${a(2)}.${a(3)})"
            39 -> "$s: işletim sistemi bağlantıya izin vermedi (Android 17+: yerel ağ adresleri ACCESS_LOCAL_NETWORK izni gerektirir; Freedom Network bu izni istemez). Bu bir ağ arızası değildir."
            else -> "Gözlem ${o.code} $s ${o.args}"
        }
    }

    const val KNOWN_OBSERVATIONS = 45

    fun encProtocol(p: Int): String = when (p) {
        EncProtocol.DOH -> "DoH (HTTP/2)"
        EncProtocol.DOH3 -> "DoH3 (HTTP/3)"
        EncProtocol.DOT -> "DoT"
        EncProtocol.DOQ -> "DoQ"
        else -> "şifreli DNS"
    }
    const val KNOWN_CATEGORIES = 17
    const val KNOWN_ACTIONS = 13

    private fun ms(us: Long) = "${us / 1000} ms"

    fun networkType(t: Int) = when (t) {
        NetworkType.WIFI -> "Wi-Fi"; NetworkType.CELLULAR -> "Mobil veri"; NetworkType.ETHERNET -> "Ethernet"
        NetworkType.VPN -> "VPN/tünel"; NetworkType.OTHER -> "Diğer"; else -> "Bilinmiyor"
    }

    private fun tri(v: Int) = when (v) { YES -> "evet"; NO -> "hayır"; else -> "bilinmiyor" }

    fun systemFinding(o: Observation): String {
        fun a(i: Int) = o.args.getOrNull(i)?.toString() ?: "?"
        return when (o.code) {
            1 -> "${o.subject} (PID ${a(1)}): ${a(0)} bağlantı el sıkışmada takılı (SYN_SENT) — uzak uç erişilemez veya yol filtreleniyor olabilir"
            2 -> "${o.subject} (PID ${a(1)}): ${a(0)} bağlantı kapatılmayı bekliyor (CLOSE_WAIT) — uygulama soketleri kapatmıyor olabilir"
            3 -> "Sistemde ${a(0)} TIME_WAIT bağlantısı: kısa ömürlü bağlantı yoğunluğu, kaynak port tükenmesi riski"
            4 -> "${a(0)} servis tüm arayüzlerde dinliyor (0.0.0.0/::): güvenlik duvarı izin verirse ağdan erişilebilir"
            5 -> "Etkin TCP bağlantısı yok"
            else -> "Bulgu ${o.code} ${o.subject} ${o.args}"
        }
    }

    const val KNOWN_SYSTEM_FINDINGS = 5

    fun system(s: SystemSnapshot): String = buildString {
        if (s.status != Codes.OK) {
            appendLine("Sistem geneli bağlantı görünümü: ${code(s.status)}")
            return@buildString
        }
        appendLine("SİSTEM GENELİ BAĞLANTILAR (yalnızca bu cihazda gösterilir, kaydedilmez)")
        appendLine("  Toplam ${s.total} · kurulu ${s.established} · dinleyen ${s.listen} · el sıkışmada ${s.synSent} · TIME_WAIT ${s.timeWait} · CLOSE_WAIT ${s.closeWait} · UDP ${s.udp}")
        if (s.findings.isNotEmpty()) {
            appendLine()
            appendLine("BULGULAR")
            s.findings.forEach { appendLine("  • ${systemFinding(it)}") }
        }
        appendLine()
        appendLine("İŞLEMLER (en fazla 64)")
        for (p in s.processes) {
            val parts = buildList {
                if (p.established > 0) add("kurulu ${p.established}")
                if (p.synSent > 0) add("el sıkışmada ${p.synSent}")
                if (p.listen > 0) add("dinleyen ${p.listen}")
                if (p.closeWait > 0) add("CLOSE_WAIT ${p.closeWait}")
                if (p.udp > 0) add("UDP ${p.udp}")
                if (p.remotes > 0) add("uzak uç ${p.remotes}")
            }
            appendLine("  ${p.name} (PID ${p.pid}): ${parts.joinToString(", ")}")
            if (p.sample.isNotEmpty()) appendLine("      → ${p.sample.joinToString(", ")}")
        }
    }

    fun environment(e: EnvironmentInfo): String = buildString {
        appendLine("ORTAM")
        appendLine("  Sistem      : ${e.osName} ${e.osVersion}${if (e.osBuild > 0) " (build ${e.osBuild})" else ""} · ${e.arch}")
        appendLine("  Ağ          : ${networkType(e.networkType)} · ${e.interfaceName.ifEmpty { "?" }} · bağlı: ${tri(e.connected)}")
        appendLine("  DNS         : ${e.dnsServers.ifEmpty { listOf("?") }.joinToString(", ")}")
        appendLine("  Ağ geçidi   : ${e.gateways.ifEmpty { listOf("?") }.joinToString(", ")}")
        appendLine("  MTU         : ${if (e.mtu > 0) e.mtu else "?"} · IPv4: ${tri(e.hasIpv4)} · IPv6: ${tri(e.hasIpv6)}")
        appendLine("  Captive     : ${tri(e.captive)} · doğrulanmış: ${tri(e.validated)} · ölçülü: ${tri(e.metered)}")
    }

    fun report(r: Report): String = buildString {
        val run = r.run
        if (run.status != Codes.OK) {
            appendLine("Tanılama yapılamadı: ${code(run.status)}${run.invalid?.let { " — '$it'" } ?: ""}")
            return@buildString
        }
        appendLine("ÖLÇÜMLER (${run.durationUs / 1000} ms)")
        for (s in run.resolvers) {
            appendLine("  DNS ${s.server}${if (s.alternate) " [kullanıcı tanımlı]" else ""}: ${s.received}/${s.sent} yanıt, ort. ${ms(s.avgUs)}, jitter ${ms(s.jitterUs)}${if (s.tcpStatus != 0) ", TCP: ${status(s.tcpStatus)}" else ""}")
        }
        for (t in run.targets) {
            appendLine("  ${t.host}:${t.port}")
            if (!t.literal) appendLine("    DNS   : ${status(t.dnsStatus)} ${ms(t.dnsUs)}${if (t.dnsViaTcp) " (TCP)" else ""} → ${t.addresses.take(4).joinToString(", ").ifEmpty { "—" }}")
            if (t.httpsRecord) appendLine("    HTTPS : ALPN ${t.alpn.joinToString(",")}${if (t.ech) ", ECH yayımlanmış" else ""}")
            if (t.tcp4Attempts > 0) appendLine("    TCP4  : ${status(t.tcp4Status)} ${t.tcp4Ok}/${t.tcp4Attempts}, medyan ${ms(t.tcp4Us)}")
            if (t.tcp6Attempts > 0) appendLine("    TCP6  : ${status(t.tcp6Status)} ${t.tcp6Ok}/${t.tcp6Attempts}, medyan ${ms(t.tcp6Us)}")
            if (t.tlsStatus != 0) appendLine("    TLS   : ${tls(t.tlsStatus)} ${ms(t.tlsUs)} ${t.tlsVersion} ${t.tlsAlpn} ${t.tlsCipher}".trimEnd())
            if (t.quicStatus != 11) appendLine("    QUIC  : ${status(t.quicStatus)}${if (t.quicVersions.isNotEmpty()) " sürümler " + t.quicVersions.joinToString(",") { "0x" + it.toString(16) } else ""}")
            if (t.mtuStatus == 1) appendLine("    MTU   : yol ${t.pathMtu}/${t.mtuCeiling} bayt (${t.mtuProbes} prob)")
        }
        if (r.encrypted.isNotEmpty()) {
            appendLine("  Şifreli DNS (sorgu: ${r.encrypted.first().name})")
            for (x in r.encrypted) {
                appendLine("    ${x.endpoint}: ${encProtocol(x.protocol)}, aktarım ${status(x.transport)}, ${ms(x.rttUs)}")
            }
        }
        val e = r.evaluation ?: return@buildString
        appendLine()
        val stability = if (e.evaluations >= 2) ", kararlılık ${e.stability}/1000" else ""
        appendLine("TEŞHİS (puan ${e.score}/1000, ortalama ${e.ewma}$stability)")
        for (d in e.diagnoses) {
            appendLine("  • ${category(d.category)} — güven %${d.confidence}")
            d.observations.forEach { appendLine("      - ${observation(it)}") }
        }
        e.decision?.let { d ->
            appendLine()
            appendLine("KARAR: ${state(d.state)}")
            appendLine("  ${actionTitle(d.action)}${if (d.highImpact) " (sistem ayarı — yalnızca sizin onayınızla)" else ""}")
            actionDetail(d.action, d.param).takeIf { it.isNotEmpty() }?.let { appendLine("  $it") }
            if ((d.state == 1 || d.state == 3) && d.param > 0) {
                appendLine("  Değerlendirilen öneri: ${actionTitle(d.param.toInt())} (tek ölçümle sistem değişikliği önerilmez)")
            }
            if (d.cooldownMs > 0) appendLine("  Yeni değişiklik önerisi için kalan süre: ${d.cooldownMs / 1000} sn")
        }
        if (e.desyncMode != DesyncMode.OFF) {
            appendLine()
            appendLine("AKTİF DPI AŞMA (DESYNC) ÖNERİSİ: ${desyncMode(e.desyncMode)}")
        }
    }

    const val KNOWN_DESYNC_MODES = 7

    fun desyncMode(m: Int): String = when (m) {
        DesyncMode.OFF -> "Kapalı (Doğrudan Geçiş)"
        DesyncMode.SPLIT -> "TLS SNI/ECH + HTTP Host Bölme (Split)"
        DesyncMode.DISORDER -> "Ters Sıralı TCP Segmentasyonu (Multi-Disorder)"
        DesyncMode.FAKE_BAD_SUM -> "Sahte Paket (RFC 1624 BadSum) + Disorder"
        DesyncMode.FAKE_AUTO_TTL -> "Sahte Paket (Oto-TTL) + Disorder"
        DesyncMode.QUIC_SCRAMBLE -> "QUIC v1/v2 Initial Şaşırtma + TCP/TLS 1.3 Yedeği"
        DesyncMode.ADAPTIVE_FULL -> "Tam Adaptif Özgürlük Modu (PQ-TLS 1.3 + ECH + Oto-TTL + BadSum + RST Kalkanı)"
        DesyncMode.REALITY_VISION -> "REALITY + ML-KEM-768 + xtls-rprx-vision Doğrudan Aktarım (2026–2027)"
        else -> "Mod $m"
    }

    fun proxyStatus(p: ProxyStatus): String = buildString {
        if (!p.active) {
            appendLine("FREEDOM NETWORK (YEREL DPI AŞMA): Kapalı")
            return@buildString
        }
        appendLine("FREEDOM NETWORK (YEREL DPI AŞMA): Etkin · 127.0.0.1:${p.port} (SOCKS5 + HTTP CONNECT)")
        appendLine("  Strateji   : ${desyncMode(p.mode)}")
        appendLine("  İstatistik : bağlantı ${p.connections} · TLS bölme ${p.tlsSplit} · HTTP bölme ${p.httpSplit} · sahte paket ${p.fakeSent} · RST kalkanı ${p.rstDropped} · Vision doğrudan aktarım ${p.visionSplice} · izleyici engeli ${p.trackersBlocked} · URL temizleme ${p.paramsStripped}")
    }

    fun vpnStatus(
        vpnActive: Boolean,
        p: ProxyStatus,
        tcpFlows: Int = 0,
        udpFlows: Int = 0,
        dnsQueries: Int = 0,
        dohResolved: Int = 0,
        desyncedFlows: Int = 0,
        visionSplicedFlows: Int = 0,
        poisonedBlocked: Int = 0,
        quicFallbacks: Int = 0,
        tlsFragmented: Int = 0,
        bytesUp: Long = 0,
        bytesDown: Long = 0,
        trackersBlocked: Int = 0,
        leaksBlocked: Int = 0,
        killSwitch: Boolean = false,
        exitRelayLabel: String = "",
        ipMasked: Boolean = false,
        maskMethodLabel: String = "",
    ): String = buildString {
        if (!vpnActive && !p.active) {
            appendLine("FREEDOM NETWORK (SİSTEM GENELİ ÖZGÜR AĞ): Kapalı")
            return@buildString
        }
        val activeLabel = maskMethodLabel.ifBlank { exitRelayLabel }
        val isMaskedNow = ipMasked || (activeLabel.isNotBlank() && !activeLabel.startsWith("Doğrudan"))
        val modeDesc = if (vpnActive) {
            if (isMaskedNow && activeLabel.isNotBlank()) {
                "Sistem Geneli Özel Röle ($activeLabel)"
            } else {
                "Sistem Geneli TUN Köprüsü (DoH3 + REALITY/Vision Desync + Tam Dinamik UDP NAT)"
            }
        } else {
            "Yerel Proxy (127.0.0.1:${p.port})"
        }
        appendLine("FREEDOM NETWORK: Etkin · $modeDesc")
        if (p.active) {
            appendLine("  Yerel Proxy: 127.0.0.1:${p.port} (SOCKS5 + HTTP CONNECT)")
        }
        if (isMaskedNow && activeLabel.isNotBlank()) {
            appendLine("  Çıkış IP   : MASKELİ · $activeLabel")
        } else if (vpnActive) {
            appendLine("  Çıkış IP   : Doğrudan DPI + DoH3")
        }
        appendLine("  Strateji   : ${desyncMode(p.mode)}${if (killSwitch) " · Sıkı DNS Kalkanı AKTİF" else ""}")
        appendLine("  TUN Köprüsü: TCP $tcpFlows (Desync $desyncedFlows, TLS Parçalama $tlsFragmented, Vision $visionSplicedFlows) · UDP $udpFlows (QUIC $quicFallbacks) · DNS $dnsQueries (DoH $dohResolved, Zehir $poisonedBlocked, İzleyici $trackersBlocked, Sızıntı $leaksBlocked)")
        if (bytesUp > 0 || bytesDown > 0) {
            appendLine("  Veri Akışı : Yükleme ${bytesUp / 1024} KB · İndirme ${bytesDown / 1024} KB")
        }
        appendLine("  Motor İstat: bağlantı ${p.connections} · TLS bölme ${p.tlsSplit} · HTTP bölme ${p.httpSplit} · sahte paket ${p.fakeSent} · RST kalkanı ${p.rstDropped} · Vision doğrudan aktarım ${p.visionSplice}")
    }

}

// ------------------------------------------------------------------ embedded 24x24 SVG vector icon engine

enum class FreedomIconId {
    SHIELD_CHECK,
    SHIELD_OFF,
    RADAR,
    SLIDERS,
    ACTIVITY,
    TERMINAL,
    GLOBE,
    ZAP,
    SERVER,
    SPLIT,
    WIFI,
    ETHERNET,
    EYE_OFF,
    LINK_2_OFF,
    FINGERPRINT,
    MAP_PIN_OFF,
    LOCK,
    KEY_ROUND,
    PLAY,
    SQUARE,
    REFRESH_CW,
    COPY,
    DOWNLOAD,
    CHECK_CIRCLE,
    ALERT_TRIANGLE,
    INFO,
    EXTERNAL_LINK,
    ARROW_DOWN,
    ARROW_UP,
    CHEVRON_DOWN,
    CHEVRON_UP,
    BUG,
    SPARKLES,
    CPU,
}

sealed interface SvgCmd {
    data class MoveTo(val x: Float, val y: Float) : SvgCmd
    data class LineTo(val x: Float, val y: Float) : SvgCmd
    data class QuadTo(val cx: Float, val cy: Float, val x: Float, val y: Float) : SvgCmd
    data class CubicTo(val c1x: Float, val c1y: Float, val c2x: Float, val c2y: Float, val x: Float, val y: Float) : SvgCmd
    data object Close : SvgCmd
}

/** Zero-dependency 24x24 SVG path parser supporting M/m, L/l, H/h, V/v, C/c, S/s, Q/q, T/t, A/a, Z/z. */
object SvgPathParser {
    private class Cursor(val s: String) {
        var i = 0
        fun skipSep() {
            while (i < s.length && (s[i].isWhitespace() || s[i] == ',')) i++
        }
        fun hasNextNumber(): Boolean {
            skipSep()
            if (i >= s.length) return false
            val c = s[i]
            return c == '-' || c == '+' || c == '.' || c in '0'..'9'
        }
        fun nextFloat(): Float {
            skipSep()
            val start = i
            if (i < s.length && (s[i] == '-' || s[i] == '+')) i++
            while (i < s.length && s[i] in '0'..'9') i++
            if (i < s.length && s[i] == '.') {
                i++
                while (i < s.length && s[i] in '0'..'9') i++
            }
            if (i < s.length && (s[i] == 'e' || s[i] == 'E')) {
                i++
                if (i < s.length && (s[i] == '-' || s[i] == '+')) i++
                while (i < s.length && s[i] in '0'..'9') i++
            }
            if (i == start) return 0f
            return s.substring(start, i).toFloatOrNull() ?: 0f
        }
        fun nextFlag(): Boolean {
            skipSep()
            if (i >= s.length) return false
            val c = s[i++]
            return c != '0'
        }
    }

    private fun arcToCubic(
        out: MutableList<SvgCmd>,
        x0: Double,
        y0: Double,
        rxIn: Double,
        ryIn: Double,
        angleDeg: Double,
        largeArc: Boolean,
        sweep: Boolean,
        x: Double,
        y: Double,
    ) {
        if (kotlin.math.abs(x0 - x) < 1e-6 && kotlin.math.abs(y0 - y) < 1e-6) return
        var rx = kotlin.math.abs(rxIn)
        var ry = kotlin.math.abs(ryIn)
        if (rx < 1e-6 || ry < 1e-6) {
            out.add(SvgCmd.LineTo(x.toFloat(), y.toFloat()))
            return
        }
        val phi = Math.toRadians(angleDeg)
        val cosPhi = kotlin.math.cos(phi)
        val sinPhi = kotlin.math.sin(phi)
        val dx2 = (x0 - x) / 2.0
        val dy2 = (y0 - y) / 2.0
        val x1p = cosPhi * dx2 + sinPhi * dy2
        val y1p = -sinPhi * dx2 + cosPhi * dy2

        val lambda = (x1p * x1p) / (rx * rx) + (y1p * y1p) / (ry * ry)
        if (lambda > 1.0) {
            val s = kotlin.math.sqrt(lambda)
            rx *= s
            ry *= s
        }
        val rx2 = rx * rx
        val ry2 = ry * ry
        val x1p2 = x1p * x1p
        val y1p2 = y1p * y1p
        val num = kotlin.math.max(0.0, rx2 * ry2 - rx2 * y1p2 - ry2 * x1p2)
        val den = rx2 * y1p2 + ry2 * x1p2
        val factor = if (den < 1e-12) 0.0 else kotlin.math.sqrt(num / den) * if (largeArc == sweep) -1.0 else 1.0
        val cxp = factor * ((rx * y1p) / ry)
        val cyp = factor * (-(ry * x1p) / rx)
        val cx = cosPhi * cxp - sinPhi * cyp + (x0 + x) / 2.0
        val cy = sinPhi * cxp + cosPhi * cyp + (y0 + y) / 2.0

        fun vecAngle(ux: Double, uy: Double, vx: Double, vy: Double): Double {
            val dot = ux * vx + uy * vy
            val mag = kotlin.math.sqrt((ux * ux + uy * uy) * (vx * vx + vy * vy)).coerceAtLeast(1e-12)
            val cosVal = (dot / mag).coerceIn(-1.0, 1.0)
            val ang = kotlin.math.acos(cosVal)
            return if (ux * vy - uy * vx < 0.0) -ang else ang
        }

        val vx0 = (x1p - cxp) / rx
        val vy0 = (y1p - cyp) / ry
        val vx1 = (-x1p - cxp) / rx
        val vy1 = (-y1p - cyp) / ry
        val theta1 = vecAngle(1.0, 0.0, vx0, vy0)
        var dTheta = vecAngle(vx0, vy0, vx1, vy1)
        if (!sweep && dTheta > 0.0) dTheta -= 2.0 * Math.PI
        if (sweep && dTheta < 0.0) dTheta += 2.0 * Math.PI

        val segs = kotlin.math.max(1, kotlin.math.ceil(kotlin.math.abs(dTheta) / (Math.PI / 2.0)).toInt())
        val delta = dTheta / segs
        val t = (4.0 / 3.0) * kotlin.math.tan(delta / 4.0)
        for (k in 0 until segs) {
            val a1 = theta1 + k * delta
            val a2 = a1 + delta
            val cos1 = kotlin.math.cos(a1)
            val sin1 = kotlin.math.sin(a1)
            val cos2 = kotlin.math.cos(a2)
            val sin2 = kotlin.math.sin(a2)
            val ep1x = cos1 - sin1 * t
            val ep1y = sin1 + cos1 * t
            val ep2x = cos2 + sin2 * t
            val ep2y = sin2 - cos2 * t
            val c1x = cx + cosPhi * (rx * ep1x) - sinPhi * (ry * ep1y)
            val c1y = cy + sinPhi * (rx * ep1x) + cosPhi * (ry * ep1y)
            val c2x = cx + cosPhi * (rx * ep2x) - sinPhi * (ry * ep2y)
            val c2y = cy + sinPhi * (rx * ep2x) + cosPhi * (ry * ep2y)
            val ex = cx + cosPhi * (rx * cos2) - sinPhi * (ry * sin2)
            val ey = cy + sinPhi * (rx * cos2) + cosPhi * (ry * sin2)
            out.add(SvgCmd.CubicTo(c1x.toFloat(), c1y.toFloat(), c2x.toFloat(), c2y.toFloat(), ex.toFloat(), ey.toFloat()))
        }
    }

    fun parse(d: String): List<SvgCmd> {
        val out = ArrayList<SvgCmd>(32)
        val cur = Cursor(d)
        var cx = 0f
        var cy = 0f
        var sx = 0f
        var sy = 0f
        var lastCtrlX = 0f
        var lastCtrlY = 0f
        var lastCmd = ' '

        while (true) {
            cur.skipSep()
            if (cur.i >= cur.s.length) break
            var cmd = cur.s[cur.i]
            if (cmd.isLetter()) {
                cur.i++
            } else {
                cmd = when (lastCmd) {
                    'M' -> 'L'
                    'm' -> 'l'
                    else -> lastCmd
                }
            }
            when (cmd) {
                'M', 'm' -> {
                    var first = true
                    while (cur.hasNextNumber()) {
                        val nx = cur.nextFloat() + if (cmd == 'm') cx else 0f
                        val ny = cur.nextFloat() + if (cmd == 'm') cy else 0f
                        if (first) {
                            out.add(SvgCmd.MoveTo(nx, ny))
                            sx = nx; sy = ny
                            first = false
                        } else {
                            out.add(SvgCmd.LineTo(nx, ny))
                        }
                        cx = nx; cy = ny
                    }
                    lastCtrlX = cx; lastCtrlY = cy
                }
                'L', 'l' -> {
                    while (cur.hasNextNumber()) {
                        val nx = cur.nextFloat() + if (cmd == 'l') cx else 0f
                        val ny = cur.nextFloat() + if (cmd == 'l') cy else 0f
                        out.add(SvgCmd.LineTo(nx, ny))
                        cx = nx; cy = ny
                    }
                    lastCtrlX = cx; lastCtrlY = cy
                }
                'H', 'h' -> {
                    while (cur.hasNextNumber()) {
                        val nx = cur.nextFloat() + if (cmd == 'h') cx else 0f
                        out.add(SvgCmd.LineTo(nx, cy))
                        cx = nx
                    }
                    lastCtrlX = cx; lastCtrlY = cy
                }
                'V', 'v' -> {
                    while (cur.hasNextNumber()) {
                        val ny = cur.nextFloat() + if (cmd == 'v') cy else 0f
                        out.add(SvgCmd.LineTo(cx, ny))
                        cy = ny
                    }
                    lastCtrlX = cx; lastCtrlY = cy
                }
                'C', 'c' -> {
                    while (cur.hasNextNumber()) {
                        val rel = cmd == 'c'
                        val c1x = cur.nextFloat() + if (rel) cx else 0f
                        val c1y = cur.nextFloat() + if (rel) cy else 0f
                        val c2x = cur.nextFloat() + if (rel) cx else 0f
                        val c2y = cur.nextFloat() + if (rel) cy else 0f
                        val nx = cur.nextFloat() + if (rel) cx else 0f
                        val ny = cur.nextFloat() + if (rel) cy else 0f
                        out.add(SvgCmd.CubicTo(c1x, c1y, c2x, c2y, nx, ny))
                        lastCtrlX = c2x; lastCtrlY = c2y
                        cx = nx; cy = ny
                    }
                }
                'S', 's' -> {
                    while (cur.hasNextNumber()) {
                        val rel = cmd == 's'
                        val c1x = if (lastCmd in "CcSs") 2f * cx - lastCtrlX else cx
                        val c1y = if (lastCmd in "CcSs") 2f * cy - lastCtrlY else cy
                        val c2x = cur.nextFloat() + if (rel) cx else 0f
                        val c2y = cur.nextFloat() + if (rel) cy else 0f
                        val nx = cur.nextFloat() + if (rel) cx else 0f
                        val ny = cur.nextFloat() + if (rel) cy else 0f
                        out.add(SvgCmd.CubicTo(c1x, c1y, c2x, c2y, nx, ny))
                        lastCtrlX = c2x; lastCtrlY = c2y
                        cx = nx; cy = ny
                        lastCmd = cmd
                    }
                }
                'Q', 'q' -> {
                    while (cur.hasNextNumber()) {
                        val rel = cmd == 'q'
                        val c1x = cur.nextFloat() + if (rel) cx else 0f
                        val c1y = cur.nextFloat() + if (rel) cy else 0f
                        val nx = cur.nextFloat() + if (rel) cx else 0f
                        val ny = cur.nextFloat() + if (rel) cy else 0f
                        out.add(SvgCmd.QuadTo(c1x, c1y, nx, ny))
                        lastCtrlX = c1x; lastCtrlY = c1y
                        cx = nx; cy = ny
                    }
                }
                'T', 't' -> {
                    while (cur.hasNextNumber()) {
                        val rel = cmd == 't'
                        val c1x = if (lastCmd in "QqTt") 2f * cx - lastCtrlX else cx
                        val c1y = if (lastCmd in "QqTt") 2f * cy - lastCtrlY else cy
                        val nx = cur.nextFloat() + if (rel) cx else 0f
                        val ny = cur.nextFloat() + if (rel) cy else 0f
                        out.add(SvgCmd.QuadTo(c1x, c1y, nx, ny))
                        lastCtrlX = c1x; lastCtrlY = c1y
                        cx = nx; cy = ny
                        lastCmd = cmd
                    }
                }
                'A', 'a' -> {
                    while (cur.hasNextNumber()) {
                        val rel = cmd == 'a'
                        val rx = cur.nextFloat().toDouble()
                        val ry = cur.nextFloat().toDouble()
                        val rot = cur.nextFloat().toDouble()
                        val large = cur.nextFlag()
                        val sweep = cur.nextFlag()
                        val nx = cur.nextFloat() + if (rel) cx else 0f
                        val ny = cur.nextFloat() + if (rel) cy else 0f
                        arcToCubic(out, cx.toDouble(), cy.toDouble(), rx, ry, rot, large, sweep, nx.toDouble(), ny.toDouble())
                        cx = nx; cy = ny
                        lastCtrlX = cx; lastCtrlY = cy
                    }
                }
                'Z', 'z' -> {
                    out.add(SvgCmd.Close)
                    cx = sx; cy = sy
                    lastCtrlX = cx; lastCtrlY = cy
                }
                else -> cur.i++
            }
            lastCmd = cmd
        }
        return out
    }
}

/** Embedded 24x24 Lucide/Phosphor SVG path catalogue (zero external drawable/emoji/font dependencies). */
object FreedomIconPaths {
    private val rawPaths: Map<FreedomIconId, String> = mapOf(
        FreedomIconId.SHIELD_CHECK to "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z M9 12l2 2 4-4",
        FreedomIconId.SHIELD_OFF to "m2 2 20 20 M5 5a1 1 0 0 0-1 1v7c0 5 3.5 7.5 7.67 8.94a1 1 0 0 0 .67.01c2.35-.82 4.48-1.97 5.9-3.71 M9.309 3.652A12.252 12.252 0 0 0 11.24 2.28a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1v7a9.784 9.784 0 0 1-.08 1.264",
        FreedomIconId.RADAR to "M19.07 4.93A10 10 0 0 0 6.99 3.34 M4 6h.01 M2.29 9.62A10 10 0 1 0 21.31 8.35 M16.24 7.76A6 6 0 1 0 8.23 16.67 M12 18h.01 M17.99 11.66A6 6 0 0 1 15.77 16.67 M12 10a2 2 0 1 0 0 4a2 2 0 1 0 0-4z M13.41 10.59 19.07 4.93",
        FreedomIconId.SLIDERS to "M21 4h-7 M10 4H3 M21 12h-9 M8 12H3 M21 20h-5 M12 20H3 M14 2v4 M8 10v4 M16 18v4",
        FreedomIconId.ACTIVITY to "M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2",
        FreedomIconId.TERMINAL to "m4 17 6-6-6-6 M12 19h8",
        FreedomIconId.GLOBE to "M12 2a10 10 0 1 0 0 20a10 10 0 1 0 0-20z M12 2a14.5 14.5 0 0 0 0 20a14.5 14.5 0 0 0 0-20 M2 12h20",
        FreedomIconId.ZAP to "M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z",
        FreedomIconId.SERVER to "M4 2h16a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z M4 14h16a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-4a2 2 0 0 1 2-2z M6 6h.01 M6 18h.01",
        FreedomIconId.SPLIT to "M16 3h5v5 M8 3H3v5 M12 22v-8.3a4 4 0 0 0-1.172-2.872L3 3 M15 9l6-6",
        FreedomIconId.WIFI to "M12 20h.01 M2 8.82a15 15 0 0 1 20 0 M5 12.859a10 10 0 0 1 14 0 M8.5 16.429a5 5 0 0 1 7 0",
        FreedomIconId.ETHERNET to "m15 20 3-3h2a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h2l3 3z M6 8v1 M10 8v1 M14 8v1 M18 8v1",
        FreedomIconId.EYE_OFF to "M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49 M14.084 14.158a3 3 0 0 1-4.242-4.242 M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143 M2 2l20 20",
        FreedomIconId.LINK_2_OFF to "M9 17H7A5 5 0 0 1 7 7 M15 7h2a5 5 0 0 1 4 8 M8 12h4 M2 2l20 20",
        FreedomIconId.FINGERPRINT to "M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4 M14 13.12c0 2.38 0 6.38-1 8.88 M17.29 21.02c.12-.6.43-2.3.5-3.02 M2 12a10 10 0 0 1 18-6 M2 16h.01 M21.8 16c.2-2 .131-5.354 0-6 M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2 M8.65 22c.21-.66.45-1.32.57-2 M9 6.8a6 6 0 0 1 9 5.2v2",
        FreedomIconId.MAP_PIN_OFF to "M12.75 7.09a3 3 0 0 1 2.16 2.16 M17.072 17.072c-1.634 2.17-3.527 3.912-4.471 4.727a1 1 0 0 1-1.202 0C9.539 20.193 4 14.993 4 10a8 8 0 0 1 1.432-4.568 M2 2l20 20 M8.475 2.818A8 8 0 0 1 20 10c0 1.183-.31 2.377-.81 3.533 M9.13 9.13a3 3 0 0 0 3.74 3.74",
        FreedomIconId.LOCK to "M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z M7 11V7a5 5 0 0 1 10 0v4",
        FreedomIconId.KEY_ROUND to "M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z M16.5 7.5a.5.5 0 1 0 0 1a.5.5 0 1 0 0-1z",
        FreedomIconId.PLAY to "M6 4l14 8-14 8V4z",
        FreedomIconId.SQUARE to "M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z",
        FreedomIconId.REFRESH_CW to "M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8 M21 3v5h-5 M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16 M8 16H3v5",
        FreedomIconId.COPY to "M10 8h10a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H10a2 2 0 0 1-2-2V10a2 2 0 0 1 2-2z M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2",
        FreedomIconId.DOWNLOAD to "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4 M7 10l5 5 5-5 M12 15V3",
        FreedomIconId.CHECK_CIRCLE to "M12 2a10 10 0 1 0 0 20a10 10 0 1 0 0-20z M9 12l2 2 4-4",
        FreedomIconId.ALERT_TRIANGLE to "m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3 M12 9v4 M12 17h.01",
        FreedomIconId.INFO to "M12 2a10 10 0 1 0 0 20a10 10 0 1 0 0-20z M12 16v-4 M12 8h.01",
        FreedomIconId.EXTERNAL_LINK to "M15 3h6v6 M10 14 21 3 M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6",
        FreedomIconId.ARROW_DOWN to "M12 5v14 M19 12l-7 7-7-7",
        FreedomIconId.ARROW_UP to "M12 19V5 M5 12l7-7 7 7",
        FreedomIconId.CHEVRON_DOWN to "m6 9 6 6 6-6",
        FreedomIconId.CHEVRON_UP to "m18 15-6-6-6 6",
        FreedomIconId.BUG to "m8 2 1.88 1.88 M14.12 3.88 16 2 M9 7.13v-1a3.003 3.003 0 1 1 6 0v1 M12 20c-3.3 0-6-2.7-6-6v-3a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v3c0 3.3-2.7 6-6 6 M12 20v-9 M6.53 9C4.6 8.8 3 7.1 3 5 M6 13H2 M3 21c0-2.1 1.7-3.9 3.8-4 M20.97 5c0 2.1-1.6 3.8-3.5 4 M22 13h-4 M17.2 17c2.1.1 3.8 1.9 3.8 4",
        FreedomIconId.SPARKLES to "M9.937 15.5A2 2 0 0 0 8.5 14.063l-6.135-1.582a.5.5 0 0 1 0-.962L8.5 9.936A2 2 0 0 0 9.937 8.5l1.582-6.135a.5.5 0 0 1 .963 0L14.063 8.5A2 2 0 0 0 15.5 9.937l6.135 1.581a.5.5 0 0 1 0 .964L15.5 14.063a2 2 0 0 0-1.437 1.437l-1.582 6.135a.5.5 0 0 1-.963 0z M20 3v4 M22 5h-4 M4 17v2 M5 18H3",
        FreedomIconId.CPU to "M6 4h12a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z M9 9h6v6H9z M15 2v2 M15 20v2 M2 15h2 M2 9h2 M20 15h2 M20 9h2 M9 2v2 M9 20v2",
    )

    private val parsedCache = ConcurrentHashMap<FreedomIconId, List<SvgCmd>>()

    fun pathData(id: FreedomIconId): String = rawPaths[id] ?: "M12 2a10 10 0 1 0 0 20a10 10 0 1 0 0-20z"

    fun commands(id: FreedomIconId): List<SvgCmd> =
        parsedCache.computeIfAbsent(id) { SvgPathParser.parse(pathData(it)) }
}

// ------------------------------------------------------------------ user-mode TUN TCP/UDP/DoH bridge

/**
 * Zero-dependency IPv4 + TCP/UDP packet parser, RFC 1071 / RFC 1624 checksum calculator,
 * packet synthesizer, and L7 Desync segment reassembler for the user-mode TUN bridge.
 */
object IpPackets {
    const val PROTO_ICMP = 1
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17
    const val PROTO_ICMPV6 = 58

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    data class Ipv4Header(
        val ihl: Int,
        val totalLen: Int,
        val ttl: Int,
        val proto: Int,
        val srcIp: Int,
        val dstIp: Int,
    )

    data class TcpSegment(
        val ip: Ipv4Header,
        val srcPort: Int,
        val dstPort: Int,
        val seq: Long,
        val ack: Long,
        val dataOffset: Int,
        val flags: Int,
        val window: Int,
        val payload: ByteArray,
    )

    data class UdpDatagram(
        val ip: Ipv4Header,
        val srcPort: Int,
        val dstPort: Int,
        val payload: ByteArray,
    )

    fun u8(b: ByteArray, off: Int): Int = b[off].toInt() and 0xFF
    fun u16(b: ByteArray, off: Int): Int = ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)
    fun u32(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xFFL) shl 24) or
            ((b[off + 1].toLong() and 0xFFL) shl 16) or
            ((b[off + 2].toLong() and 0xFFL) shl 8) or
            (b[off + 3].toLong() and 0xFFL)

    fun putU16(b: ByteArray, off: Int, v: Int) {
        b[off] = ((v ushr 8) and 0xFF).toByte()
        b[off + 1] = (v and 0xFF).toByte()
    }

    fun putU32(b: ByteArray, off: Int, v: Long) {
        b[off] = ((v ushr 24) and 0xFFL).toByte()
        b[off + 1] = ((v ushr 16) and 0xFFL).toByte()
        b[off + 2] = ((v ushr 8) and 0xFFL).toByte()
        b[off + 3] = (v and 0xFFL).toByte()
    }

    fun ipToBytes(ip: Int): ByteArray = byteArrayOf(
        ((ip ushr 24) and 0xFF).toByte(),
        ((ip ushr 16) and 0xFF).toByte(),
        ((ip ushr 8) and 0xFF).toByte(),
        (ip and 0xFF).toByte(),
    )

    fun ipToString(ip: Int): String =
        "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"

    fun parseIpLiteral(s: String): Int? {
        val parts = s.trim().substringBefore(':').split('.')
        if (parts.size != 4) return null
        var acc = 0
        for (p in parts) {
            val n = p.toIntOrNull() ?: return null
            if (n !in 0..255) return null
            acc = (acc shl 8) or n
        }
        return acc
    }

    fun parseIpv4(raw: ByteArray): Ipv4Header? {
        if (raw.size < 20) return null
        val ver = (raw[0].toInt() ushr 4) and 0x0F
        if (ver != 4) return null
        val ihl = (raw[0].toInt() and 0x0F) * 4
        if (ihl < 20 || raw.size < ihl) return null
        val totalLen = u16(raw, 2)
        if (totalLen < ihl || totalLen > raw.size) return null
        val ttl = u8(raw, 8)
        val proto = u8(raw, 9)
        val srcIp = u32(raw, 12).toInt()
        val dstIp = u32(raw, 16).toInt()
        return Ipv4Header(ihl, totalLen, ttl, proto, srcIp, dstIp)
    }

    fun parseTcp(raw: ByteArray, ip: Ipv4Header? = parseIpv4(raw)): TcpSegment? {
        val ip_ = ip ?: return null
        if (ip.proto != PROTO_TCP || ip.totalLen < ip.ihl + 20) return null
        val base = ip.ihl
        val dataOff = ((raw[base + 12].toInt() ushr 4) and 0x0F) * 4
        if (dataOff < 20 || ip.totalLen < base + dataOff) return null
        val srcPort = u16(raw, base)
        val dstPort = u16(raw, base + 2)
        val seq = u32(raw, base + 4)
        val ack = u32(raw, base + 8)
        val flags = u8(raw, base + 13)
        val window = u16(raw, base + 14)
        val payload = raw.copyOfRange(base + dataOff, ip.totalLen)
        return TcpSegment(ip, srcPort, dstPort, seq, ack, dataOff, flags, window, payload)
    }

    fun parseUdp(raw: ByteArray, ip: Ipv4Header? = null): UdpDatagram? {
        val ip = ip ?: parseIpv4(raw) ?: return null
        if (ip.proto != PROTO_UDP || ip.totalLen < ip.ihl + 8) return null
        val base = ip.ihl
        val srcPort = u16(raw, base)
        val dstPort = u16(raw, base + 2)
        val udpLen = u16(raw, base + 4)
        val end = minOf(ip.totalLen, if (udpLen >= 8) base + udpLen else ip.totalLen)
        if (end < base + 8) return null
        val payload = raw.copyOfRange(base + 8, end)
        return UdpDatagram(ip, srcPort, dstPort, payload)
    }

    /** RFC 1071 16-bit one's-complement checksum over `buf[off until off + len]`. */
    fun ipv4Checksum(buf: ByteArray, off: Int = 0, len: Int = buf.size - off): Int {
        var sum = 0L
        var i = 0
        while (i + 1 < len) {
            sum += u16(buf, off + i).toLong()
            i += 2
        }
        if (i < len) {
            sum += ((buf[off + i].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    /** Computes or verifies TCP/UDP transport checksum over IPv4 pseudo-header + L4 segment. */
    fun transportChecksumV4(
        srcIp: Int,
        dstIp: Int,
        proto: Int,
        buf: ByteArray,
        off: Int = 0,
        len: Int = buf.size - off,
    ): Int {
        var sum = 0L
        sum += ((srcIp ushr 16) and 0xFFFF).toLong()
        sum += (srcIp and 0xFFFF).toLong()
        sum += ((dstIp ushr 16) and 0xFFFF).toLong()
        sum += (dstIp and 0xFFFF).toLong()
        sum += (proto and 0xFF).toLong()
        sum += (len and 0xFFFF).toLong()
        var i = 0
        while (i + 1 < len) {
            sum += u16(buf, off + i).toLong()
            i += 2
        }
        if (i < len) {
            sum += ((buf[off + i].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    /** Skips a (possibly compressed) DNS name starting at [pos]; returns the offset after it or -1. */
    private fun skipDnsName(msg: ByteArray, start: Int): Int {
        var pos = start
        var guard = 0
        while (pos < msg.size && guard++ < 128) {
            val len = msg[pos].toInt() and 0xFF
            when {
                len == 0 -> return pos + 1
                (len and 0xC0) == 0xC0 -> return if (pos + 2 <= msg.size) pos + 2 else -1
                (len and 0xC0) != 0 -> return -1
                else -> pos += 1 + len
            }
        }
        return -1
    }

    /**
     * Extracts A (4-byte) and AAAA (16-byte) RDATA from the answer section of a DNS response.
     * Returns null when the message is malformed.
     */
    fun dnsAnswerAddresses(msg: ByteArray): List<ByteArray>? {
        if (msg.size < 12) return null
        val qd = u16(msg, 4)
        val an = u16(msg, 6)
        var pos = 12
        repeat(qd) {
            pos = skipDnsName(msg, pos)
            if (pos < 0 || pos + 4 > msg.size) return null
            pos += 4
        }
        val out = ArrayList<ByteArray>()
        repeat(an) {
            pos = skipDnsName(msg, pos)
            if (pos < 0 || pos + 10 > msg.size) return null
            val type = u16(msg, pos)
            val rdLen = u16(msg, pos + 8)
            pos += 10
            if (pos + rdLen > msg.size) return null
            if ((type == 1 && rdLen == 4) || (type == 28 && rdLen == 16)) {
                out.add(msg.copyOfRange(pos, pos + rdLen))
            }
            pos += rdLen
        }
        return out
    }

    /**
     * True when a DNS response points to a known ISP block/warning page, sinkhole, or
     * private/link-local/CGNAT DNS-rebinding target (`195.175.254.0/24`, `127/8`, `10/8`,
     * `172.16/12`, `192.168/16`, `169.254/16`, `100.64/10`, `::`, `::1`, `fe80::/10`, `fc00::/7`,
     * or `2a01:358:4014:a00::/64`).
     */
    fun containsPoisonedDns(payload: ByteArray): Boolean {
        val addrs = dnsAnswerAddresses(payload) ?: return false
        for (a in addrs) {
            val b0 = a[0].toInt() and 0xFF
            if (a.size == 4) {
                val b1 = a[1].toInt() and 0xFF
                val b2 = a[2].toInt() and 0xFF
                if (b0 == 195 && b1 == 175 && b2 == 254) return true
                if (b0 == 127 || b0 == 10 || b0 == 0) return true
                if (b0 == 172 && b1 in 16..31) return true
                if (b0 == 192 && b1 == 168) return true
                if (b0 == 169 && b1 == 254) return true
                if (b0 == 100 && b1 in 64..127) return true
            } else {
                if (a.copyOfRange(0, 15).all { it.toInt() == 0 }) return true // :: and ::1
                if (b0 == 0xFE && (a[1].toInt() and 0xC0) == 0x80) return true // fe80::/10
                if ((b0 and 0xFE) == 0xFC) return true // fc00::/7
                val tt = byteArrayOf(0x2a, 0x01, 0x03, 0x58, 0x40, 0x14, 0x0a, 0x00)
                if (a.copyOfRange(0, 8).contentEquals(tt)) return true
            }
        }
        return false
    }

    /** Smallest TTL found in the answer section (seconds), or null. */
    fun dnsMinTtl(msg: ByteArray): Long? {
        if (msg.size < 12) return null
        val qd = u16(msg, 4)
        val an = u16(msg, 6)
        var pos = 12
        repeat(qd) {
            pos = skipDnsName(msg, pos)
            if (pos < 0 || pos + 4 > msg.size) return null
            pos += 4
        }
        var min: Long? = null
        repeat(an) {
            pos = skipDnsName(msg, pos)
            if (pos < 0 || pos + 10 > msg.size) return min
            val ttl = u32(msg, pos + 4)
            val rdLen = u16(msg, pos + 8)
            min = if (min == null) ttl else minOf(min!!, ttl)
            pos += 10 + rdLen
        }
        return min
    }

    /**
     * Synthesizes an ICMPv4 Destination Unreachable (Type 3, Code 3 port unreachable) for an
     * outgoing IPv4 packet, so e.g. QUIC (UDP 443) clients fall back to TCP immediately.
     */
    fun buildIcmpv4Unreachable(origPacket: ByteArray, code: Int = 3): ByteArray? {
        val ip = parseIpv4(origPacket) ?: return null
        val quoteLen = minOf(origPacket.size, ip.ihl + 8)
        val icmpLen = 8 + quoteLen
        val out = ByteArray(20 + icmpLen)
        out[0] = 0x45
        putU16(out, 2, out.size)
        out[8] = 64
        out[9] = PROTO_ICMP.toByte()
        putU32(out, 12, ip.dstIp.toLong() and 0xFFFFFFFFL)
        putU32(out, 16, ip.srcIp.toLong() and 0xFFFFFFFFL)
        putU16(out, 10, checksum(out, 0, 20))
        out[20] = 3
        out[21] = code.toByte()
        System.arraycopy(origPacket, 0, out, 28, quoteLen)
        putU16(out, 22, checksum(out, 20, icmpLen))
        return out
    }

    /** RFC 1071 Internet checksum over [len] bytes at [off]. */
    fun checksum(buf: ByteArray, off: Int, len: Int): Int {
        var sum = 0L
        var i = 0
        while (i + 1 < len) {
            sum += u16(buf, off + i).toLong()
            i += 2
        }
        if (i < len) sum += ((buf[off + i].toInt() and 0xFF) shl 8).toLong()
        while ((sum ushr 16) != 0L) sum = (sum and 0xFFFFL) + (sum ushr 16)
        return (sum.inv() and 0xFFFFL).toInt()
    }

    /**
     * Locates the SNI host name inside a single TLS ClientHello record. Returns
     * `(offset, length)` of the host bytes within [p], or null.
     */
    fun findClientHelloSni(p: ByteArray): Pair<Int, Int>? {
        if (p.size < 48 || (p[0].toInt() and 0xFF) != 0x16 || (p[5].toInt() and 0xFF) != 0x01) return null
        var pos = 5 + 4 + 2 + 32
        if (pos >= p.size) return null
        pos += 1 + (p[pos].toInt() and 0xFF) // session id
        if (pos + 2 > p.size) return null
        pos += 2 + u16(p, pos) // cipher suites
        if (pos + 1 > p.size) return null
        pos += 1 + (p[pos].toInt() and 0xFF) // compression methods
        if (pos + 2 > p.size) return null
        val extEnd = minOf(p.size, pos + 2 + u16(p, pos))
        pos += 2
        while (pos + 4 <= extEnd) {
            val type = u16(p, pos)
            val len = u16(p, pos + 2)
            if (type == 0 && pos + 9 <= extEnd) {
                val nameLen = u16(p, pos + 7)
                val nameOff = pos + 9
                return if (nameOff + nameLen <= p.size && nameLen > 0) nameOff to nameLen else null
            }
            pos += 4 + len
        }
        return null
    }

    /** Splits [payload] at the given (sorted, deduplicated, in-range) byte offsets. */
    fun splitAt(payload: ByteArray, offsets: Collection<Int>): List<ByteArray> {
        val cuts = offsets.filter { it in 1 until payload.size }.distinct().sorted()
        if (cuts.isEmpty()) return listOf(payload)
        val out = ArrayList<ByteArray>(cuts.size + 1)
        var prev = 0
        for (c in cuts + payload.size) {
            out.add(payload.copyOfRange(prev, c))
            prev = c
        }
        return out
    }

    /**
     * Full stream-level DPI evasion plan for the first client payload of a TCP flow:
     * TCP chunk boundaries from the native engine (if any) plus a guaranteed cut in the middle
     * of the SNI host (TLS) or `Host:` value (HTTP), followed by TLS record-layer
     * fragmentation so even TCP-reassembling middleboxes never see the SNI in one record.
     */
    fun planFirstPayload(payload: ByteArray, nativeChunks: List<ByteArray>): List<ByteArray> {
        val cuts = ArrayList<Int>()
        var acc = 0
        for (i in 0 until nativeChunks.size - 1) {
            acc += nativeChunks[i].size
            cuts.add(acc)
        }
        val sni = findClientHelloSni(payload)
        if (sni != null) {
            cuts.add(sni.first + maxOf(1, sni.second / 2))
            cuts.add(sni.first - 2)
        } else {
            val text = String(payload, 0, minOf(payload.size, 2048), Charsets.ISO_8859_1)
            val h = text.indexOf("\r\nHost:", ignoreCase = true)
            if (h >= 0) {
                cuts.add(h + 2)
                val valStart = h + 7
                val valEnd = text.indexOf("\r\n", valStart).let { if (it < 0) text.length else it }
                cuts.add(valStart + maxOf(1, (valEnd - valStart) / 2))
            } else if (payload.size > 2) {
                cuts.add(2)
            }
        }
        val chunks = splitAt(payload, cuts)
        return if (sni != null) fragmentTlsClientHelloRecords(payload, chunks) else chunks
    }

    /** RFC 4443 / RFC 8200 IPv6 pseudo-header transport checksum. */
    fun transportChecksumV6(
        srcIp: ByteArray,
        dstIp: ByteArray,
        nextHeader: Int,
        buf: ByteArray,
        off: Int = 0,
        len: Int = buf.size - off,
    ): Int {
        var sum = 0L
        for (i in 0 until 16 step 2) {
            sum += u16(srcIp, i).toLong()
            sum += u16(dstIp, i).toLong()
        }
        sum += ((len ushr 16) and 0xFFFF).toLong()
        sum += (len and 0xFFFF).toLong()
        sum += (nextHeader and 0xFF).toLong()
        var i = 0
        while (i + 1 < len) {
            sum += u16(buf, off + i).toLong()
            i += 2
        }
        if (i < len) {
            sum += ((buf[off + i].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    /** Synthesizes an ICMPv6 Destination Unreachable (Type 1, Code 3, RFC 4443) for incoming IPv6 packets so dual-stack apps instantly select IPv4. */
    fun buildIcmpv6Unreachable(origPacket: ByteArray): ByteArray? {
        if (origPacket.size < 40 || ((origPacket[0].toInt() ushr 4) and 0x0F) != 6) return null
        val origSrc = origPacket.copyOfRange(8, 24)
        val origDst = origPacket.copyOfRange(24, 40)
        val invokeLen = minOf(origPacket.size, 1200)
        val icmpBodyLen = 8 + invokeLen
        val totalLen = 40 + icmpBodyLen
        val out = ByteArray(totalLen)
        out[0] = 0x60
        putU16(out, 4, icmpBodyLen)
        out[6] = PROTO_ICMPV6.toByte()
        out[7] = 64
        System.arraycopy(origDst, 0, out, 8, 16)
        System.arraycopy(origSrc, 0, out, 24, 16)
        out[40] = 1 // Type 1: Destination Unreachable
        out[41] = 3 // Code 3: Address Unreachable
        System.arraycopy(origPacket, 0, out, 48, invokeLen)
        val csum = transportChecksumV6(origDst, origSrc, PROTO_ICMPV6, out, 40, icmpBodyLen)
        putU16(out, 42, if (csum == 0) 0xFFFF else csum)
        return out
    }

    /** Synthesizes a valid IPv4 + UDP packet with computed IPv4 and UDP checksums. */
    fun buildIpv4Udp(
        srcIp: Int,
        dstIp: Int,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        ttl: Int = 64,
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45
        putU16(pkt, 2, totalLen)
        putU16(pkt, 4, 0x2468)
        putU16(pkt, 6, 0x4000)
        pkt[8] = ttl.toByte()
        pkt[9] = PROTO_UDP.toByte()
        putU32(pkt, 12, srcIp.toLong() and 0xFFFFFFFFL)
        putU32(pkt, 16, dstIp.toLong() and 0xFFFFFFFFL)
        putU16(pkt, 10, ipv4Checksum(pkt, 0, 20))

        putU16(pkt, 20, srcPort)
        putU16(pkt, 22, dstPort)
        putU16(pkt, 24, udpLen)
        System.arraycopy(payload, 0, pkt, 28, payload.size)
        val csum = transportChecksumV4(srcIp, dstIp, PROTO_UDP, pkt, 20, udpLen)
        putU16(pkt, 26, if (csum == 0) 0xFFFF else csum)
        return pkt
    }

    /** Synthesizes a valid IPv4 + TCP segment (with optional MSS option on SYN+ACK). */
    fun buildIpv4Tcp(
        srcIp: Int,
        dstIp: Int,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        window: Int = 65535,
        payload: ByteArray = ByteArray(0),
        mssOption: Int = 0,
        ttl: Int = 64,
    ): ByteArray {
        val tcpHdrLen = if (mssOption > 0) 24 else 20
        val totalLen = 20 + tcpHdrLen + payload.size
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45
        putU16(pkt, 2, totalLen)
        putU16(pkt, 4, 0x1357)
        putU16(pkt, 6, 0x4000)
        pkt[8] = ttl.toByte()
        pkt[9] = PROTO_TCP.toByte()
        putU32(pkt, 12, srcIp.toLong() and 0xFFFFFFFFL)
        putU32(pkt, 16, dstIp.toLong() and 0xFFFFFFFFL)
        putU16(pkt, 10, ipv4Checksum(pkt, 0, 20))

        putU16(pkt, 20, srcPort)
        putU16(pkt, 22, dstPort)
        putU32(pkt, 24, seq and 0xFFFFFFFFL)
        putU32(pkt, 28, ack and 0xFFFFFFFFL)
        pkt[32] = (((tcpHdrLen / 4) shl 4) and 0xF0).toByte()
        pkt[33] = (flags and 0xFF).toByte()
        putU16(pkt, 34, window)
        if (mssOption > 0) {
            pkt[40] = 0x02
            pkt[41] = 0x04
            putU16(pkt, 42, mssOption)
        }
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, pkt, 20 + tcpHdrLen, payload.size)
        }
        val csum = transportChecksumV4(srcIp, dstIp, PROTO_TCP, pkt, 20, tcpHdrLen + payload.size)
        putU16(pkt, 36, csum)
        return pkt
    }

    /**
     * Extracts genuine split payload chunks in ascending TCP sequence number order from a
     * `DesyncResult` (filtering out low-TTL and BadSum decoy packets meant for raw sockets)
     * so user-mode `VpnService.protect()`ed stream sockets transmit SNI/ECH/Host splits
     * without stream corruption.
     */
    fun extractOrderedStreamChunks(
        origPacket: ByteArray,
        origPayload: ByteArray,
        res: DesyncResult?,
    ): List<ByteArray> {
        if (origPayload.isEmpty()) return emptyList()
        val origIp = parseIpv4(origPacket)
        if (res != null && res.status == Codes.OK && !res.dropped && origIp != null && res.packets.isNotEmpty()) {
            val realSegments = ArrayList<Pair<Long, ByteArray>>()
            for (pkt in res.packets) {
                val ip = parseIpv4(pkt) ?: continue
                if (ip.ttl != origIp.ttl) continue // filter out FakeAutoTtl decoy
                if (transportChecksumV4(ip.srcIp, ip.dstIp, PROTO_TCP, pkt, ip.ihl, ip.totalLen - ip.ihl) != 0) {
                    continue // filter out FakeBadSum decoy
                }
                val tcp = parseTcp(pkt, ip) ?: continue
                if (tcp.payload.isNotEmpty()) {
                    realSegments.add(tcp.seq to tcp.payload)
                }
            }
            if (realSegments.isNotEmpty()) {
                realSegments.sortBy { it.first }
                val total = realSegments.sumOf { it.second.size }
                if (total == origPayload.size) {
                    val combined = ByteArray(total)
                    var pos = 0
                    for ((_, seg) in realSegments) {
                        System.arraycopy(seg, 0, combined, pos, seg.size)
                        pos += seg.size
                    }
                    if (combined.contentEquals(origPayload)) {
                        return realSegments.map { it.second }
                    }
                }
            }
        }
        if (origPayload.size > 2) {
            val splitAt = minOf(2, origPayload.size - 1)
            return listOf(origPayload.copyOfRange(0, splitAt), origPayload.copyOfRange(splitAt, origPayload.size))
        }
        return listOf(origPayload)
    }

    /**
     * Fragments a single TLS 1.2/1.3 `ClientHello` record (`0x16 0x03 0x01..0x04 <len:2>`) across
     * multiple valid `TLSPlaintext` handshake records (RFC 5246 §6.2.1 / RFC 8446 §5.1) aligned
     * with the TCP split chunks so stateful TCP-reassembling ISP middleboxes never see an intact
     * SNI (`0x0000`) or ECH (`0xfe0d`) extension in a single TLS record.
     */
    fun fragmentTlsClientHelloRecords(origPayload: ByteArray, tcpChunks: List<ByteArray>): List<ByteArray> {
        if (origPayload.size < 43 ||
            (origPayload[0].toInt() and 0xFF) != 0x16 ||
            (origPayload[1].toInt() and 0xFF) != 0x03 ||
            (origPayload[2].toInt() and 0xFF) > 0x04 ||
            (origPayload[5].toInt() and 0xFF) != 0x01
        ) {
            return tcpChunks
        }
        val recLen = u16(origPayload, 3)
        if (origPayload.size < 5 + recLen || recLen <= 8 || tcpChunks.size <= 1) {
            return tcpChunks
        }
        val hs = origPayload.copyOfRange(5, 5 + recLen)
        val trailing = if (origPayload.size > 5 + recLen) {
            origPayload.copyOfRange(5 + recLen, origPayload.size)
        } else {
            ByteArray(0)
        }
        val splitPoints = ArrayList<Int>()
        var cursor = 0
        for (i in 0 until tcpChunks.size - 1) {
            cursor += tcpChunks[i].size
            val hsOff = cursor - 5
            if (hsOff in 6 until hs.size) {
                splitPoints.add(hsOff)
            }
        }
        if (splitPoints.isEmpty() && hs.size > 16) {
            splitPoints.add((hs.size / 2).coerceIn(6, hs.size - 1))
        }
        val uniqueSplits = splitPoints.distinct().sorted()
        if (uniqueSplits.isEmpty()) return tcpChunks
        val records = ArrayList<ByteArray>(uniqueSplits.size + 1)
        var prev = 0
        val boundaries = uniqueSplits + hs.size
        for ((idx, sp) in boundaries.withIndex()) {
            if (sp <= prev || sp > hs.size) continue
            val sliceLen = sp - prev
            val isLast = idx == boundaries.lastIndex
            val extra = if (isLast) trailing.size else 0
            val rec = ByteArray(5 + sliceLen + extra)
            rec[0] = 0x16
            rec[1] = origPayload[1]
            rec[2] = origPayload[2]
            putU16(rec, 3, sliceLen)
            System.arraycopy(hs, prev, rec, 5, sliceLen)
            if (extra > 0) {
                System.arraycopy(trailing, 0, rec, 5 + sliceLen, extra)
            }
            records.add(rec)
            prev = sp
        }
        return if (records.size > 1) records else tcpChunks
    }

    /** Extracts the lowercase QNAME from a standard DNS wire query packet, or null. */
    fun parseDnsQuestionName(msg: ByteArray): String? {
        if (msg.size < 13 || u16(msg, 4) == 0) return null
        val sb = StringBuilder()
        var pos = 12
        var guard = 0
        while (pos < msg.size && guard++ < 128) {
            val len = msg[pos].toInt() and 0xFF
            if (len == 0) break
            if ((len and 0xC0) != 0) return null
            if (pos + 1 + len > msg.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 1..len) {
                val c = (msg[pos + i].toInt() and 0xFF)
                sb.append(if (c in 65..90) (c + 32).toChar() else c.toChar())
            }
            pos += 1 + len
        }
        return if (sb.isEmpty()) null else sb.toString()
    }

    /** Extracts the DNS QTYPE (e.g. `1`=A, `28`=AAAA) from a standard DNS wire query, or null. */
    fun parseDnsQuestionType(msg: ByteArray): Int? {
        if (msg.size < 13 || u16(msg, 4) == 0) return null
        val end = skipDnsName(msg, 12)
        if (end < 13 || end + 4 > msg.size) return null
        return u16(msg, end)
    }

    /** Synthesizes a fast local NXDOMAIN DNS answer (RCODE=3) preserving query ID and question. */
    fun buildDnsNxdomain(query: ByteArray): ByteArray {
        if (query.size < 12) return query.copyOf()
        val end = skipDnsName(query, 12)
        val qEnd = if (end in 13..(query.size - 4)) end + 4 else query.size
        val out = ByteArray(qEnd)
        System.arraycopy(query, 0, out, 0, qEnd)
        out[2] = ((query[2].toInt() and 0x01) or 0x81).toByte() // QR=1, copy RD
        out[3] = 0x83.toByte() // RA=1, RCODE=3 (NXDOMAIN)
        out[4] = 0; out[5] = if (qEnd > 12) 1 else 0
        out[6] = 0; out[7] = 0
        out[8] = 0; out[9] = 0
        out[10] = 0; out[11] = 0
        return out
    }

    /** Synthesizes an empty NOERROR/NODATA DNS answer (ANCOUNT=0) to suppress AAAA leaks when IPv6 is unbridged. */
    fun buildDnsNodataAaaa(query: ByteArray): ByteArray {
        if (query.size < 12) return query.copyOf()
        val end = skipDnsName(query, 12)
        val qEnd = if (end in 13..(query.size - 4)) end + 4 else query.size
        val out = ByteArray(qEnd)
        System.arraycopy(query, 0, out, 0, qEnd)
        out[2] = ((query[2].toInt() and 0x01) or 0x81).toByte() // QR=1, copy RD
        out[3] = 0x80.toByte() // RA=1, RCODE=0 (NOERROR, NODATA)
        out[4] = 0; out[5] = if (qEnd > 12) 1 else 0
        out[6] = 0; out[7] = 0
        out[8] = 0; out[9] = 0
        out[10] = 0; out[11] = 0
        return out
    }

    /**
     * Fragments an IPv4 packet larger than [mtu] into valid RFC 791 IPv4 fragments whose sizes never
     * exceed [mtu]. Returns a single-element list when the packet already fits within [mtu].
     */
    fun fragmentIpv4(pkt: ByteArray, mtu: Int): List<ByteArray> {
        if (pkt.size <= mtu || pkt.size < 20 || mtu < 68) return listOf(pkt)
        if (((pkt[0].toInt() ushr 4) and 0x0F) != 4) return listOf(pkt)
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        if (ihl < 20 || ihl >= pkt.size) return listOf(pkt)
        val maxPayload = ((mtu - ihl) / 8) * 8
        if (maxPayload <= 0) return listOf(pkt)
        val payloadLen = pkt.size - ihl
        val out = ArrayList<ByteArray>((payloadLen + maxPayload - 1) / maxPayload)
        var off = 0
        while (off < payloadLen) {
            val chunkLen = minOf(maxPayload, payloadLen - off)
            val more = (off + chunkLen) < payloadLen
            val frag = ByteArray(ihl + chunkLen)
            System.arraycopy(pkt, 0, frag, 0, ihl)
            System.arraycopy(pkt, ihl + off, frag, ihl, chunkLen)
            putU16(frag, 2, frag.size)
            val flagsAndOff = (if (more) 0x2000 else 0) or ((off / 8) and 0x1FFF)
            putU16(frag, 6, flagsAndOff)
            putU16(frag, 10, 0)
            putU16(frag, 10, ipv4Checksum(frag, 0, ihl))
            out.add(frag)
            off += chunkLen
        }
        return out
    }

    private val TRACKER_SUFFIXES = arrayOf(
        "doubleclick.net", "googlesyndication.com", "google-analytics.com",
        "analytics.google.com", "adservice.google.com", "app-measurement.com", "appsflyer.com",
        "adjust.com", "taboola.com", "outbrain.com", "criteo.com", "pubmatic.com",
        "rubiconproject.com", "scorecardresearch.com", "quantserve.com", "unityads.unity3d.com",
        "ads-api.tiktok.com", "analytics.tiktok.com", "ads.reddit.com", "telemetry.mozilla.org",
        "fpjs.io", "fingerprintjs.com", "fingerprint.com", "location.services.mozilla.com",
        "mls.services.mozilla.com", "diagmon.samsung.com",
        "metrics.icloud.com", "metrics.apple.com", "crashlytics.com", "firebase-settings.crashlytics.com",
        "vortex.data.microsoft.com", "telemetry.microsoft.com", "data.mistat.xiaomi.com",
        "tracking.miui.com", "singular.net", "kochava.com", "inmobi.com", "applovin.com",
        "ironsrc.com", "vungle.com", "browser-intake-datadoghq.com",
    )

    /** True when [host] matches a known advertising, fingerprinting, geo-beacon, or telemetry domain. */
    fun isTrackerOrAdDomainFallback(host: String): Boolean {
        val h = host.lowercase(java.util.Locale.US).trimEnd('.')
        return TRACKER_SUFFIXES.any { s -> h == s || h.endsWith(".$s") }
    }

    fun isTrackerOrAdDomain(host: String): Boolean = AdblockEngine.checkDomain(host).blocked

    /** True when [payload] is a classic STUN Binding Request / IP Discovery packet (`0x0001`). */
    fun isStunBindingRequest(payload: ByteArray): Boolean {
        if (payload.size < 20) return false
        val msgType = u16(payload, 0)
        if (msgType != 0x0001) return false
        val magic = u32(payload, 4)
        return magic == 0x2112A442L || payload.size == 74
    }

    /** Builds a 74-byte STUN UDP IP Discovery packet (`0x00 0x01 0x00 0x46` + SSRC). */
    fun buildStunIpDiscovery(ssrc: Int, address: String = "", port: Int = 0): ByteArray {
        val pkt = ByteArray(74)
        putU16(pkt, 0, 0x0001)
        putU16(pkt, 2, 70)
        putU32(pkt, 4, ssrc.toLong() and 0xFFFFFFFFL)
        val addrBytes = address.toByteArray(Charsets.UTF_8)
        System.arraycopy(addrBytes, 0, pkt, 8, minOf(addrBytes.size, 63))
        putU16(pkt, 72, port)
        return pkt
    }

    /** Builds a real-time UDP protocol handshake datagram (`0x05` + offline framing magic). */
    fun buildRealtimeUdpHandshake(totalSize: Int = 48): ByteArray {
        val size = maxOf(18, totalSize)
        val pkt = ByteArray(size)
        pkt[0] = 0x05
        val magic = byteArrayOf(
            0x00, 0xFF.toByte(), 0xFF.toByte(), 0x00,
            0xFE.toByte(), 0xFE.toByte(), 0xFE.toByte(), 0xFE.toByte(),
            0xFD.toByte(), 0xFD.toByte(), 0xFD.toByte(), 0xFD.toByte(),
            0x12, 0x34, 0x56, 0x78,
        )
        System.arraycopy(magic, 0, pkt, 1, magic.size)
        pkt[17] = 11
        return pkt
    }

    /** True when [port] is a known STUN/TURN/mDNS/SSDP IP-discovery/local-leak UDP port. */
    fun isLeakRiskUdpPort(port: Int): Boolean =
        port == 3478 || port == 3479 || port == 5349 || port == 5353 || port == 1900 || (port in 19302..19309)

    /** True when [port] is a STUN/TURN TCP port that can expose client IP addresses. */
    fun isLeakRiskTcpPort(port: Int): Boolean =
        port == 3478 || port == 3479 || port == 5349

    private fun csumAdjust16(csum: Int, oldVal: Int, newVal: Int): Int {
        var sum = (csum.inv() and 0xFFFF) + (oldVal.inv() and 0xFFFF) + (newVal and 0xFFFF)
        sum = (sum ushr 16) + (sum and 0xFFFF)
        sum += (sum ushr 16)
        return sum.inv() and 0xFFFF
    }

    private fun csumAdjust32(csum: Int, oldVal: Int, newVal: Int): Int {
        val mid = csumAdjust16(csum, (oldVal ushr 16) and 0xFFFF, (newVal ushr 16) and 0xFFFF)
        return csumAdjust16(mid, oldVal and 0xFFFF, newVal and 0xFFFF)
    }

    /**
     * Layer-3 NAT translation on an IPv4 packet (`srcIp` and/or `dstIp`) with RFC 1624
     * incremental IPv4 and TCP/UDP checksum updates and optional TCP SYN MSS clamping.
     */
    fun rewriteIpv4Nat(
        pkt: ByteArray,
        newSrcIp: Int? = null,
        newDstIp: Int? = null,
        clampMss: Int = 0,
    ): ByteArray? {
        val ip = parseIpv4(pkt) ?: return null
        if (pkt.size < ip.totalLen) return null
        val out = pkt.copyOfRange(0, ip.totalLen)
        var ipCsum = u16(out, 10)
        val proto = ip.proto
        val ihl = ip.ihl
        var l4CsumOff = -1
        var l4Csum = 0
        if (proto == PROTO_TCP && out.size >= ihl + 20) {
            l4CsumOff = ihl + 16
            l4Csum = u16(out, l4CsumOff)
        } else if (proto == PROTO_UDP && out.size >= ihl + 8) {
            l4CsumOff = ihl + 6
            l4Csum = u16(out, l4CsumOff)
        }

        if (newSrcIp != null && newSrcIp != ip.srcIp) {
            putU32(out, 12, newSrcIp.toLong() and 0xFFFFFFFFL)
            ipCsum = csumAdjust32(ipCsum, ip.srcIp, newSrcIp)
            if (l4CsumOff >= 0 && (proto == PROTO_TCP || l4Csum != 0)) {
                l4Csum = csumAdjust32(l4Csum, ip.srcIp, newSrcIp)
            }
        }
        if (newDstIp != null && newDstIp != ip.dstIp) {
            putU32(out, 16, newDstIp.toLong() and 0xFFFFFFFFL)
            ipCsum = csumAdjust32(ipCsum, ip.dstIp, newDstIp)
            if (l4CsumOff >= 0 && (proto == PROTO_TCP || l4Csum != 0)) {
                l4Csum = csumAdjust32(l4Csum, ip.dstIp, newDstIp)
            }
        }
        if (clampMss > 0 && proto == PROTO_TCP && out.size >= ihl + 24) {
            val dataOff = ((out[ihl + 12].toInt() ushr 4) and 0x0F) * 4
            val flags = out[ihl + 13].toInt() and 0xFF
            if ((flags and TCP_SYN) != 0 && dataOff >= 24 && ihl + dataOff <= out.size) {
                var pos = ihl + 20
                val end = ihl + dataOff
                while (pos < end) {
                    val kind = out[pos].toInt() and 0xFF
                    if (kind == 0) break
                    if (kind == 1) {
                        pos++
                        continue
                    }
                    if (pos + 1 >= end) break
                    val optLen = out[pos + 1].toInt() and 0xFF
                    if (optLen < 2 || pos + optLen > end) break
                    if (kind == 2 && optLen == 4 && pos + 4 <= end) {
                        val curMss = u16(out, pos + 2)
                        if (curMss > clampMss) {
                            putU16(out, pos + 2, clampMss)
                            l4Csum = csumAdjust16(l4Csum, curMss, clampMss)
                        }
                        break
                    }
                    pos += optLen
                }
            }
        }
        putU16(out, 10, ipCsum)
        if (l4CsumOff >= 0) {
            if (proto == PROTO_UDP) {
                if (u16(out, l4CsumOff) != 0) {
                    putU16(out, l4CsumOff, if (l4Csum == 0) 0xFFFF else l4Csum)
                }
            } else {
                putU16(out, l4CsumOff, l4Csum)
            }
        }
        return out
    }

    /**
     * Strips privacy-leaking IP/geo headers (`X-Forwarded-For`, `Forwarded`, `Via`,
     * `X-Real-IP`, `Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `X-Geo-Location`,
     * `X-Requested-With`, etc.) from plaintext HTTP/1.x requests.
     */
    private val TRACKING_QUERY_KEYS = setOf(
        "fbclid", "gclid", "gbraid", "wbraid", "dclid", "msclkid", "ttclid",
        "twclid", "yclid", "igshid", "mc_cid", "mc_eid", "_hsenc", "_hsmi",
        "mkt_tok", "ref_src", "ref_url", "spm", "si", "oly_enc_id", "oly_anon_id",
        "vero_id", "wickedid",
    )

    fun stripUrlTrackingParamsFromRequestLine(requestLine: String): Pair<String, Boolean> {
        val sp1 = requestLine.indexOf(' ')
        if (sp1 <= 0) return requestLine to false
        val sp2 = requestLine.indexOf(' ', sp1 + 1)
        if (sp2 <= sp1 + 1) return requestLine to false
        val target = requestLine.substring(sp1 + 1, sp2)
        val qIdx = target.indexOf('?')
        if (qIdx < 0 || qIdx == target.lastIndex) return requestLine to false
        val path = target.substring(0, qIdx)
        val query = target.substring(qIdx + 1)
        val parts = query.split('&')
        val kept = ArrayList<String>(parts.size)
        var stripped = false
        for (part in parts) {
            if (part.isEmpty()) continue
            val eq = part.indexOf('=')
            val key = (if (eq >= 0) part.substring(0, eq) else part).lowercase(java.util.Locale.US)
            if (key.startsWith("utm_") || key in TRACKING_QUERY_KEYS) {
                stripped = true
            } else {
                kept.add(part)
            }
        }
        if (!stripped) return requestLine to false
        val newTarget = if (kept.isEmpty()) path else "$path?${kept.joinToString("&")}"
        return "${requestLine.substring(0, sp1 + 1)}$newTarget${requestLine.substring(sp2)}" to true
    }

    data class HttpSanitizeResult(
        val bytes: ByteArray,
        val modified: Boolean,
        val leakBlocked: Boolean,
        val paramsStripped: Boolean,
        val personaApplied: Boolean,
    )

    fun readBoundedHttpLine(input: InputStream, maxLen: Int = 8192): String {
        val sb = StringBuilder()
        while (true) {
            val c = input.read()
            if (c < 0) throw IOException("EOF")
            if (c == '\n'.code) break
            if (c != '\r'.code && sb.length < maxLen) {
                sb.append(c.toChar())
            }
        }
        return sb.toString()
    }

    fun stripPlainHttpAltSvc(payload: ByteArray): Pair<ByteArray, Boolean> {
        if (payload.size < 16) return payload to false
        if (payload[0].toInt() != 'H'.code || payload[1].toInt() != 'T'.code ||
            payload[2].toInt() != 'T'.code || payload[3].toInt() != 'P'.code
        ) {
            return payload to false
        }
        val headText = String(payload, 0, minOf(payload.size, 8192), Charsets.ISO_8859_1)
        val hdrEnd = headText.indexOf("\r\n\r\n")
        if (hdrEnd <= 0) return payload to false
        val lines = headText.substring(0, hdrEnd).split("\r\n")
        if (lines.isEmpty() || !lines[0].startsWith("HTTP/1.")) return payload to false
        var stripped = false
        val kept = ArrayList<String>(lines.size)
        kept.add(lines[0])
        for (i in 1 until lines.size) {
            val line = lines[i]
            val lower = line.lowercase(java.util.Locale.US)
            if (lower.startsWith("alt-svc:") && lower.contains("h3")) {
                stripped = true
            } else {
                kept.add(line)
            }
        }
        if (!stripped) return payload to false
        val newHead = (kept.joinToString("\r\n") + "\r\n\r\n").toByteArray(Charsets.ISO_8859_1)
        val bodyOff = hdrEnd + 4
        val bodyLen = payload.size - bodyOff
        val out = ByteArray(newHead.size + bodyLen)
        System.arraycopy(newHead, 0, out, 0, newHead.size)
        if (bodyLen > 0) System.arraycopy(payload, bodyOff, out, newHead.size, bodyLen)
        return out to true
    }

    fun sanitizePlainHttpHeadersDetailed(
        payload: ByteArray,
        stripTrackingParams: Boolean = true,
    ): HttpSanitizeResult {
        val untouched = HttpSanitizeResult(payload, modified = false, leakBlocked = false, paramsStripped = false, personaApplied = false)
        if (payload.size < 16) return untouched
        val b0 = payload[0].toInt() and 0xFF
        if (b0 < 0x41 || b0 > 0x5A) return untouched // not uppercase ASCII HTTP method
        val headText = String(payload, 0, minOf(payload.size, 8192), Charsets.ISO_8859_1)
        val hdrEnd = headText.indexOf("\r\n\r\n")
        if (hdrEnd <= 0) return untouched
        val headerBlock = headText.substring(0, hdrEnd)
        val lines = headerBlock.split("\r\n")
        if (lines.isEmpty() || !lines[0].contains("HTTP/1.")) return untouched
        var leakRemoved = false
        val kept = ArrayList<String>(lines.size + 2)
        val (cleanReqLine, reqChanged) = if (stripTrackingParams) {
            stripUrlTrackingParamsFromRequestLine(lines[0])
        } else {
            lines[0] to false
        }
        if (reqChanged) leakRemoved = true
        kept.add(cleanReqLine)
        for (i in 1 until lines.size) {
            val line = lines[i]
            val lower = line.lowercase(java.util.Locale.US)
            if (lower.startsWith("x-forwarded-for:") ||
                lower.startsWith("forwarded:") ||
                lower.startsWith("via:") ||
                lower.startsWith("x-real-ip:") ||
                lower.startsWith("client-ip:") ||
                lower.startsWith("true-client-ip:") ||
                lower.startsWith("cf-connecting-ip:") ||
                lower.startsWith("x-originating-ip:") ||
                lower.startsWith("x-client-ip:")
            ) {
                leakRemoved = true
            } else {
                kept.add(line)
            }
        }
        if (!leakRemoved) return untouched
        val newHead = (kept.joinToString("\r\n") + "\r\n\r\n").toByteArray(Charsets.ISO_8859_1)
        val bodyOff = hdrEnd + 4
        val bodyLen = payload.size - bodyOff
        val out = ByteArray(newHead.size + bodyLen)
        System.arraycopy(newHead, 0, out, 0, newHead.size)
        if (bodyLen > 0) System.arraycopy(payload, bodyOff, out, newHead.size, bodyLen)
        return HttpSanitizeResult(
            bytes = out,
            modified = true,
            leakBlocked = true,
            paramsStripped = reqChanged,
            personaApplied = false,
        )
    }

    fun sanitizePlainHttpHeaders(
        payload: ByteArray,
        stripTrackingParams: Boolean = true,
    ): ByteArray = sanitizePlainHttpHeadersDetailed(payload, stripTrackingParams).bytes

    /** Backwards-compatible helper stripping forwarding/client-IP headers from HTTP/1.x payloads. */
    fun stripPlainHttpClientIpHeaders(payload: ByteArray): ByteArray =
        sanitizePlainHttpHeaders(payload, stripTrackingParams = false)
}

const val FAIL_CLOSED_MESSAGE = "Özel röle kurulamadı, bağlantı koruması etkin"

/**
 * Core routing modes in Freedom Network v1.0.0:
 * - [DIRECT_DPI]: Direct DPI bypass + DoH3 + TLS/ECH fragmentation + full dynamic UDP NAT (VoIP/STUN-safe)
 * - [CUSTOM_RELAY]: Personal `freedom://` / SOCKS5 / HTTP / HTTPS exit relay (IP masked, strict fail-closed)
 * - [FREEDOM_CLOUD]: Managed Freedom Pro (4 devices) / Freedom Max (6 devices) zero-signature AEAD cloud tunnel
 */
enum class TunnelMode(
    val id: String,
    val titleTr: String,
    val subtitleTr: String,
    val requiresIpMasking: Boolean,
) {
    DIRECT_DPI(
        id = "direct_dpi",
        titleTr = "Doğrudan DPI",
        subtitleTr = "DoH3 Temiz DNS + TLS/ECH Parçalama + Tam Dinamik UDP NAT",
        requiresIpMasking = false,
    ),
    CUSTOM_RELAY(
        id = "custom_relay",
        titleTr = "Özel Röle",
        subtitleTr = "Kişisel freedom:// / SOCKS5 / HTTPS Çıkış Rölesi (Fail-Closed)",
        requiresIpMasking = true,
    ),
    FREEDOM_CLOUD(
        id = "freedom_cloud",
        titleTr = "Freedom Cloud",
        subtitleTr = "Yönetilen Sıfır-İmzalı Bulut Tüneli (Pro 4 Cihaz / Max 6 Cihaz)",
        requiresIpMasking = true,
    );

    companion object {
        fun fromId(raw: String?): TunnelMode {
            val clean = raw?.trim()?.lowercase(java.util.Locale.US).orEmpty()
            return when (clean) {
                "freedom_cloud", "cloud", "pro", "max" -> FREEDOM_CLOUD
                "custom_relay", "relay" -> CUSTOM_RELAY
                else -> DIRECT_DPI
            }
        }
    }
}

/**
 * Coalesces rapid-fire UI settings updates into a single dispatch after [delayMs] of inactivity
 * (default 250 ms), eliminating redundant service/proxy reconfiguration storms.
 */
class SettingsDebouncer(
    private val delayMs: Long = 250L,
    private val onFlush: () -> Unit,
) : AutoCloseable {
    private val lock = Any()
    private val closed = AtomicBoolean(false)
    private var pending: java.util.concurrent.ScheduledFuture<*>? = null
    private val scheduler: java.util.concurrent.ScheduledExecutorService =
        Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "freedom-settings-debounce").apply { isDaemon = true }
        }

    fun trigger() {
        if (closed.get() || scheduler.isShutdown) return
        synchronized(lock) {
            if (closed.get() || scheduler.isShutdown) return
            pending?.cancel(false)
            runCatching {
                pending = scheduler.schedule(
                    {
                        if (!closed.get()) {
                            runCatching { onFlush() }
                        }
                    },
                    delayMs.coerceAtLeast(0L),
                    TimeUnit.MILLISECONDS,
                )
            }
        }
    }

    fun cancelPending() {
        synchronized(lock) {
            pending?.cancel(false)
            pending = null
        }
    }

    fun flushNow() {
        cancelPending()
        if (!closed.get()) {
            runCatching { onFlush() }
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        cancelPending()
        runCatching { scheduler.shutdownNow() }
    }
}

/**
 * Validated manual upstream exit relay descriptor strictly for `CUSTOM_RELAY` mode
 * (`freedom://`, `aead://`, `wss-e2e://`, `socks5://`, `http://`, `https://`).
 */
data class ExitRelayConfig(
    val scheme: String,
    val host: String,
    val port: Int,
    val username: String = "",
    val password: String = "",
    val path: String = "/ws",
    val sid: String = "",
) {
    fun isLoopback(): Boolean =
        host == "127.0.0.1" || host.equals("localhost", ignoreCase = true) || host == "::1"

    fun relaySecret(): String = when {
        username.isNotEmpty() && password.isNotEmpty() -> "$username:$password"
        password.isNotEmpty() -> password
        else -> username
    }

    fun label(): String = when (scheme) {
        "freedom" -> "FREEDOM $host:$port"
        "freedom+tls" -> "TROJAN-TLS $host:$port"
        "aead" -> "AEAD $host:$port"
        "wss-e2e" -> "WSS-E2E $host:$port$path"
        else -> "${scheme.uppercase(java.util.Locale.US)} $host:$port"
    }

    companion object {
        private val HEX_64 = Regex("^[0-9a-fA-F]{64}$")
        private val HEX_16 = Regex("^[0-9a-fA-F]{16}$")

        fun parse(raw: String): ExitRelayConfig? {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return null
            val normalized = if ("://" in trimmed) trimmed else "socks5://$trimmed"
            val uri = runCatching { java.net.URI(normalized) }.getOrNull() ?: return null
            val rawScheme = (uri.scheme ?: "socks5").lowercase(java.util.Locale.US)
            val scheme = when (rawScheme) {
                "freedom" -> "freedom"
                "freedom+tls" -> "freedom+tls"
                "socks", "socks5", "socks5h" -> "socks5"
                "http" -> "http"
                "https" -> "https"
                "aead", "fn-aead", "ss2022" -> "aead"
                "wss-e2e", "ws-e2e", "wss" -> "wss-e2e"
                else -> return null
            }
            val host = uri.host?.trim('[', ']')?.takeIf { it.isNotEmpty() } ?: return null
            val defaultPort = when (scheme) {
                "freedom+tls" -> 9928
                "freedom", "aead" -> 9929
                "socks5" -> 1080
                "https", "wss-e2e" -> 443
                else -> 8080
            }
            val port = if (uri.port > 0) uri.port else defaultPort
            if (port !in 1..65535) return null
            val userInfo = uri.userInfo.orEmpty()
            val user = userInfo.substringBefore(':')
            val pass = if (':' in userInfo) userInfo.substringAfter(':') else ""
            if (scheme == "freedom" || scheme == "freedom+tls") {
                if (pass.isNotEmpty() || !HEX_64.matches(user)) return null
                val sidVal = uri.rawQuery.orEmpty().split('&')
                    .mapNotNull { kv ->
                        val eq = kv.indexOf('=')
                        if (eq > 0 && kv.substring(0, eq) == "sid") kv.substring(eq + 1) else null
                    }
                    .firstOrNull()
                    ?.takeIf { HEX_16.matches(it) }
                    ?: return null
                return ExitRelayConfig(
                    scheme = scheme,
                    host = host,
                    port = port,
                    username = user.lowercase(java.util.Locale.US),
                    password = "",
                    path = "",
                    sid = sidVal.lowercase(java.util.Locale.US),
                )
            }
            if ((scheme == "aead" || scheme == "wss-e2e") && user.isEmpty() && pass.isEmpty()) {
                return null
            }
            val cleanPath = uri.rawPath?.trim()?.takeIf { it.isNotEmpty() }?.let {
                if (it.startsWith("/")) it else "/$it"
            } ?: "/ws"
            return ExitRelayConfig(scheme, host, port, user, pass, cleanPath)
        }
    }
}

/**
 * RFC 8484 DoH client that needs **no DNS of its own**: endpoints are IP literals
 * (`https://1.1.1.1/dns-query`) or well-known resolver names mapped to their anycast IPs, so
 * the ISP resolver (which may return poisoned sinkhole IPs such as `195.175.254.2`) is never
 * consulted and a VPN TUN cannot recurse into itself. Every socket is passed to
 * [protectSocket] (Android `VpnService.protect`). Requests send minimal zero-fingerprint headers
 * over pooled HTTP/1.1 keep-alive connections and verify server identity via HTTPS SAN rules.
 */
class DirectDohClient(
    private val protectSocket: (Socket) -> Boolean = { true },
    private val sslFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
    private val verifier: ((String, SSLSession) -> Boolean)? = null,
    private val bindSocket: (Socket) -> Unit = {},
) : DohClient, AutoCloseable {
    private class Conn(val key: String, val sock: SSLSocket, val input: java.io.BufferedInputStream, val out: OutputStream)

    private val idle = ConcurrentHashMap<String, java.util.concurrent.ConcurrentLinkedQueue<Conn>>()

    override fun post(url: String, body: ByteArray, timeoutMs: Int): DohResponse {
        val start = System.nanoTime()
        fun rtt() = (System.nanoTime() - start) / 1000
        val uri = runCatching { java.net.URI(url) }.getOrNull() ?: return DohResponse(6, 0, EncProtocol.DOH, null)
        val host = uri.host?.trim('[', ']') ?: return DohResponse(6, 0, EncProtocol.DOH, null)
        val port = if (uri.port > 0) uri.port else 443
        val path = (uri.rawPath ?: "/dns-query").ifEmpty { "/dns-query" }
        val key = "$host:$port"
        for (attempt in 0 until 2) {
            val pooled = if (attempt == 0) idle[key]?.poll() else null
            val conn = pooled ?: try {
                open(host, port, timeoutMs)
            } catch (_: SocketTimeoutException) {
                return DohResponse(2, rtt(), EncProtocol.DOH, null)
            } catch (_: ConnectException) {
                return DohResponse(4, rtt(), EncProtocol.DOH, null)
            } catch (_: SSLHandshakeException) {
                return DohResponse(5, rtt(), EncProtocol.DOH, null)
            } catch (_: IOException) {
                return DohResponse(5, rtt(), EncProtocol.DOH, null)
            }
            try {
                conn.sock.soTimeout = timeoutMs
                val hostHeader = if (host.contains(':')) "[$host]" else host
                val head = "POST $path HTTP/1.1\r\nHost: $hostHeader\r\n" +
                    "Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n" +
                    "Content-Length: ${body.size}\r\nConnection: keep-alive\r\n\r\n"
                conn.out.write(head.toByteArray(Charsets.US_ASCII))
                conn.out.write(body)
                conn.out.flush()
                val (status, headers, respBody) = readResponse(conn.input)
                val keep = !headers["connection"].orEmpty().equals("close", ignoreCase = true)
                if (keep) {
                    val q = idle.getOrPut(key) { java.util.concurrent.ConcurrentLinkedQueue() }
                    if (q.size < MAX_IDLE_PER_HOST) q.offer(conn) else closeConn(conn)
                } else {
                    closeConn(conn)
                }
                val type = headers["content-type"].orEmpty()
                return if (status == 200 && type.startsWith("application/dns-message", ignoreCase = true) && respBody.size >= 12) {
                    DohResponse(1, rtt(), EncProtocol.DOH, respBody)
                } else {
                    DohResponse(6, rtt(), EncProtocol.DOH, null)
                }
            } catch (e: IOException) {
                closeConn(conn)
                if (pooled == null) {
                    return DohResponse(if (e is SocketTimeoutException) 2 else 5, rtt(), EncProtocol.DOH, null)
                }
                // stale keep-alive connection: retry once on a fresh one
            }
        }
        return DohResponse(5, rtt(), EncProtocol.DOH, null)
    }

    private fun open(host: String, port: Int, timeoutMs: Int): Conn {
        val ip = IpPackets.parseIpLiteral(host)?.let { InetAddress.getByAddress(IpPackets.ipToBytes(it)) }
            ?: BOOTSTRAP[host.lowercase(java.util.Locale.US)]?.let { InetAddress.getByAddress(IpPackets.ipToBytes(IpPackets.parseIpLiteral(it)!!)) }
            ?: InetAddress.getByName(host)
        val raw = Socket()
        try {
            raw.bind(null)
            protectSocket(raw)
            bindSocket(raw)
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(ip, port), timeoutMs)
            raw.soTimeout = timeoutMs
            val ssl = sslFactory.createSocket(raw, host, port, true) as SSLSocket
            val params = ssl.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            ssl.sslParameters = params
            ssl.startHandshake()
            val v = verifier
            if (v != null && !v(host, ssl.session)) {
                runCatching { ssl.close() }
                throw SSLPeerUnverifiedException("DoH host verification failed: $host")
            }
            return Conn("$host:$port", ssl, java.io.BufferedInputStream(ssl.inputStream), java.io.BufferedOutputStream(ssl.outputStream))
        } catch (e: IOException) {
            runCatching { raw.close() }
            throw e
        }
    }

    private fun readLine(input: java.io.InputStream): String = IpPackets.readBoundedHttpLine(input)

    private fun readExact(input: java.io.InputStream, n: Int): ByteArray {
        val out = ByteArray(n)
        var r = 0
        while (r < n) {
            val k = input.read(out, r, n - r)
            if (k < 0) throw IOException("EOF")
            r += k
        }
        return out
    }

    private fun readResponse(input: java.io.InputStream): Triple<Int, Map<String, String>, ByteArray> {
        val statusLine = readLine(input)
        val status = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: throw IOException("bad status")
        val headers = HashMap<String, String>()
        while (true) {
            val line = readLine(input)
            if (line.isEmpty()) break
            val i = line.indexOf(':')
            if (i > 0) headers[line.substring(0, i).trim().lowercase(java.util.Locale.US)] = line.substring(i + 1).trim()
        }
        val body = if (headers["transfer-encoding"].orEmpty().contains("chunked", ignoreCase = true)) {
            val acc = ByteArrayOutputStream()
            while (true) {
                val size = readLine(input).substringBefore(';').trim().toIntOrNull(16) ?: throw IOException("bad chunk")
                if (size == 0) {
                    while (readLine(input).isNotEmpty()) { /* trailers */ }
                    break
                }
                if (acc.size() + size > Wire.MAX_BYTES) throw IOException("too large")
                acc.write(readExact(input, size))
                readLine(input)
            }
            acc.toByteArray()
        } else {
            val len = headers["content-length"]?.toIntOrNull() ?: throw IOException("no length")
            if (len < 0 || len > Wire.MAX_BYTES) throw IOException("bad length")
            readExact(input, len)
        }
        return Triple(status, headers, body)
    }

    private fun closeConn(c: Conn) {
        runCatching { c.sock.close() }
    }

    /** Pre-warms 1 persistent TLS keep-alive socket per DoH endpoint so first DNS queries avoid handshake latency. */
    fun warmUp(urls: List<String>, timeoutMs: Int = 2500) {
        for (url in urls) {
            runCatching {
                val uri = java.net.URI(url)
                val host = uri.host?.trim('[', ']') ?: return@runCatching
                val port = if (uri.port > 0) uri.port else 443
                val key = "$host:$port"
                val q = idle.getOrPut(key) { java.util.concurrent.ConcurrentLinkedQueue() }
                if (q.isEmpty()) {
                    val conn = open(host, port, timeoutMs)
                    if (q.size < MAX_IDLE_PER_HOST) q.offer(conn) else closeConn(conn)
                }
            }
        }
    }

    /** Flushes all pooled keep-alive sockets bound to the previous network interface. */
    fun resetPool() {
        for (q in idle.values) while (true) closeConn(q.poll() ?: break)
        idle.clear()
    }

    override fun close() = resetPool()

    companion object {
        private const val MAX_IDLE_PER_HOST = 4

        /** Anycast addresses of public resolvers, used instead of a DNS lookup for their names. */
        val BOOTSTRAP = mapOf(
            "cloudflare-dns.com" to "1.1.1.1",
            "one.one.one.one" to "1.1.1.1",
            "security.cloudflare-dns.com" to "1.1.1.2",
            "dns.google" to "8.8.8.8",
            "dns.google.com" to "8.8.8.8",
            "dns.quad9.net" to "9.9.9.9",
            "dns.adguard-dns.com" to "94.140.14.14",
        )
    }
}

/**
 * Deterministic physical network selector (Ethernet > Wi-Fi > Cellular) and transition filter.
 * Prevents spurious TCP resets on VALIDATED flips or secondary link updates by signaling a
 * transition ONLY when the best physical network handle or its primary IPv4 address truly changes.
 */
class PhysicalNetworkTracker {
    data class Entry(
        val handle: Long,
        val priority: Int,
        val validated: Boolean,
        val primaryIpv4: String,
    )

    data class Evaluation(
        val bestHandle: Long?,
        val bestIpv4: String,
        val underlyingChanged: Boolean,
        val shouldResetTunnel: Boolean,
    )

    private val lock = Any()
    private val entries = HashMap<Long, Entry>()
    private var committedHandle: Long? = null
    private var committedIpv4: String = ""
    private var initialized: Boolean = false

    fun seedInitial(handle: Long, priority: Int, validated: Boolean, primaryIpv4: String) {
        synchronized(lock) {
            entries[handle] = Entry(handle, priority, validated, primaryIpv4)
            val best = pickBestLocked()
            committedHandle = best?.handle
            committedIpv4 = best?.primaryIpv4.orEmpty()
            initialized = true
        }
    }

    fun upsert(handle: Long, priority: Int, validated: Boolean, primaryIpv4: String): Evaluation {
        synchronized(lock) {
            val prev = entries[handle]
            val resolvedIpv4 = primaryIpv4.ifEmpty { prev?.primaryIpv4.orEmpty() }
            entries[handle] = Entry(handle, priority, validated, resolvedIpv4)
            return evaluateLocked()
        }
    }

    fun updatePrimaryIpv4(handle: Long, primaryIpv4: String): Evaluation {
        synchronized(lock) {
            val prev = entries[handle] ?: return Evaluation(committedHandle, committedIpv4, false, false)
            if (prev.primaryIpv4 == primaryIpv4) {
                return Evaluation(committedHandle, committedIpv4, false, false)
            }
            entries[handle] = prev.copy(primaryIpv4 = primaryIpv4)
            return evaluateLocked()
        }
    }

    fun remove(handle: Long): Evaluation {
        synchronized(lock) {
            entries.remove(handle)
            return evaluateLocked()
        }
    }

    fun clear() {
        synchronized(lock) {
            entries.clear()
            committedHandle = null
            committedIpv4 = ""
            initialized = false
        }
    }

    private fun pickBestLocked(): Entry? =
        entries.values.maxWithOrNull(
            compareBy<Entry> { it.priority }
                .thenBy { if (it.validated) 1 else 0 }
                .thenBy { if (it.primaryIpv4.isNotEmpty()) 1 else 0 }
                .thenBy { it.handle },
        )

    private fun evaluateLocked(): Evaluation {
        val best = pickBestLocked()
        val bestHandle = best?.handle
        val bestIpv4 = best?.primaryIpv4.orEmpty()
        if (!initialized) {
            initialized = true
            committedHandle = bestHandle
            committedIpv4 = bestIpv4
            return Evaluation(bestHandle, bestIpv4, underlyingChanged = bestHandle != null, shouldResetTunnel = false)
        }
        val handleChanged = bestHandle != committedHandle
        val ipv4Changed = bestHandle != null &&
            bestIpv4.isNotEmpty() &&
            committedIpv4.isNotEmpty() &&
            bestIpv4 != committedIpv4
        if (handleChanged) {
            committedHandle = bestHandle
            committedIpv4 = bestIpv4
        } else if (bestIpv4.isNotEmpty()) {
            committedIpv4 = bestIpv4
        }
        return Evaluation(
            bestHandle = bestHandle,
            bestIpv4 = bestIpv4,
            underlyingChanged = handleChanged,
            shouldResetTunnel = handleChanged || ipv4Changed,
        )
    }

    companion object {
        const val PRIORITY_ETHERNET = 3
        const val PRIORITY_WIFI = 2
        const val PRIORITY_CELLULAR = 1
        const val PRIORITY_OTHER = 0
    }
}

/** Canonical virtual TUN interface & encrypted DNS defaults shared by Android & Windows. */
object TunDefaults {
    const val VPN_CLIENT_IP = "10.215.173.1"
    const val VPN_DNS_IP = "10.215.173.2"
    val DEFAULT_DOH_ENDPOINTS = listOf(
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query",
        "https://9.9.9.9/dns-query",
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query",
        "https://dns.quad9.net/dns-query",
    )
    val DEFAULT_DNS_SERVERS = listOf("1.1.1.1", "8.8.8.8", "9.9.9.9")
}

/**
 * Localhost verified TLS 1.3 bridge for `https://` Custom Relays (`HTTP CONNECT` over TLS).
 *
 * Rust `TunEngine` strictly rejects raw `https://` relay URIs so it can NEVER accidentally send
 * plaintext `CONNECT` or `Proxy-Authorization` headers on port 443. When the user configures an
 * `https://user:pass@host:port` relay, Android (`FreedomVpnService`) and Windows
 * (`WindowsTunnelController`) start this bridge on `127.0.0.1:<ephemeral>` and pass
 * `http://user:pass@127.0.0.1:<ephemeral>` to Rust `TunEngine`. Every accepted loopback socket is
 * wrapped in a verified platform TLS 1.3 `SSLSocket` (HTTPS hostname verification + SNI + optional
 * `VpnService.protect()` / physical network bind) before any HTTP CONNECT bytes leave the device.
 */
class HttpsRelayTlsBridge(
    val target: ExitRelayConfig,
    private val sslFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
    private val protectSocket: ((Socket) -> Boolean)? = null,
    private val bindSocket: ((Socket) -> Unit)? = null,
    private val hostnameVerifier: ((String, SSLSession) -> Boolean)? = null,
    private val dohClient: DohClient? = null,
    private val dohEndpoints: List<String> = TunDefaults.DEFAULT_DOH_ENDPOINTS,
) : java.io.Closeable {
    private val running = AtomicBoolean(true)
    private val server: java.net.ServerSocket =
        java.net.ServerSocket(0, 64, InetAddress.getByName("127.0.0.1"))
    private val pool: ExecutorService = Executors.newCachedThreadPool { r ->
        Thread(r, "freedom-https-relay-tls").apply { isDaemon = true }
    }

    val localPort: Int get() = server.localPort
    val isRunning: Boolean get() = running.get() && !server.isClosed

    init {
        pool.execute { acceptLoop() }
    }

    /** Loopback `http://` URI passed to Rust `TunEngine` (auth preserved if configured). */
    fun localHttpUri(): String {
        val auth = if (target.username.isNotEmpty() || target.password.isNotEmpty()) {
            val u = java.net.URLEncoder.encode(target.username, "UTF-8").replace("+", "%20")
            val pw = java.net.URLEncoder.encode(target.password, "UTF-8").replace("+", "%20")
            "$u:$pw@"
        } else {
            ""
        }
        return "http://${auth}127.0.0.1:$localPort"
    }

    private fun isPoisonedRelayIpv4(raw: ByteArray): Boolean {
        if (raw.size != 4) return false
        val b0 = raw[0].toInt() and 0xFF
        val b1 = raw[1].toInt() and 0xFF
        val b2 = raw[2].toInt() and 0xFF
        return b0 == 0 || b0 == 127 || (b0 == 195 && b1 == 175 && b2 == 254)
    }

    private fun buildRelayDnsQueryA(host: String): ByteArray? {
        val labels = host.trimEnd('.').split('.').filter { it.isNotEmpty() }
        if (labels.isEmpty()) return null
        val out = ByteArrayOutputStream(64)
        out.write(0); out.write(0)
        out.write(0x01); out.write(0x00)
        out.write(0); out.write(1)
        out.write(0); out.write(0); out.write(0); out.write(0); out.write(0); out.write(0)
        for (l in labels) {
            val lb = l.toByteArray(Charsets.US_ASCII)
            if (lb.size > 63) return null
            out.write(lb.size); out.write(lb)
        }
        out.write(0); out.write(0); out.write(1); out.write(0); out.write(1)
        return out.toByteArray()
    }

    private fun resolveRelayHost(host: String): InetAddress {
        val trimmed = host.trim()
        val literalV4 = IpPackets.parseIpLiteral(trimmed)
        if (literalV4 != null) return InetAddress.getByAddress(IpPackets.ipToBytes(literalV4))
        if (trimmed.contains(':') || trimmed.equals("localhost", ignoreCase = true)) {
            return InetAddress.getByName(trimmed)
        }
        val client = dohClient
        if (client != null && dohEndpoints.isNotEmpty()) {
            val q = buildRelayDnsQueryA(trimmed.lowercase(java.util.Locale.US))
            if (q != null) {
                for (ep in dohEndpoints) {
                    val r = runCatching { client.post(ep, q, 2400) }.getOrNull()
                    val body = r?.body
                    if (r != null && r.transport == 1 && body != null && body.size >= 12 &&
                        !IpPackets.containsPoisonedDns(body)
                    ) {
                        val rawList = IpPackets.dnsAnswerAddresses(body).orEmpty()
                        val clean = rawList.firstOrNull { !isPoisonedRelayIpv4(it) }
                        if (clean != null) {
                            return InetAddress.getByAddress(clean)
                        }
                    }
                }
            }
        }
        val fallback = InetAddress.getAllByName(trimmed).firstOrNull { !isPoisonedRelayIpv4(it.address) }
            ?: throw java.io.IOException("HTTPS relay hostname resolved only to poisoned/invalid IP: $trimmed")
        return fallback
    }

    private fun acceptLoop() {
        while (running.get() && !server.isClosed) {
            val local = try {
                server.accept()
            } catch (_: Throwable) {
                break
            }
            if (!running.get()) {
                runCatching { local.close() }
                break
            }
            pool.execute { bridgeOne(local) }
        }
    }

    private fun bridgeOne(local: Socket) {
        var tls: SSLSocket? = null
        try {
            local.tcpNoDelay = true
            val raw = Socket()
            raw.tcpNoDelay = true
            protectSocket?.invoke(raw)
            bindSocket?.invoke(raw)
            val resolvedAddr = resolveRelayHost(target.host)
            raw.connect(InetSocketAddress(resolvedAddr, target.port), 6_000)

            val wrapped = sslFactory.createSocket(raw, target.host, target.port, true) as SSLSocket
            tls = wrapped
            val params = wrapped.sslParameters
            val isIpLiteral = target.host.all { it.isDigit() || it == '.' || it == ':' }
            if (!isIpLiteral) {
                params.serverNames = listOf(javax.net.ssl.SNIHostName(target.host))
            }
            if (hostnameVerifier == null) {
                params.endpointIdentificationAlgorithm = "HTTPS"
            }
            wrapped.sslParameters = params
            wrapped.startHandshake()
            if (hostnameVerifier != null && !hostnameVerifier.invoke(target.host, wrapped.session)) {
                throw SSLPeerUnverifiedException("HTTPS relay hostname verification failed for ${target.host}")
            }

            val done = CountDownLatch(1)
            val downstream = pool.submit {
                try {
                    splice(wrapped.getInputStream(), local.getOutputStream())
                } finally {
                    runCatching { local.shutdownOutput() }
                    done.countDown()
                }
            }
            try {
                splice(local.getInputStream(), wrapped.getOutputStream())
            } finally {
                runCatching { wrapped.shutdownOutput() }
            }
            done.await(3, TimeUnit.SECONDS)
            downstream.cancel(true)
        } catch (_: Throwable) {
            // Connection reset or TLS handshake rejection — close both sides fail-closed.
        } finally {
            runCatching { tls?.close() }
            runCatching { local.close() }
        }
    }

    private fun splice(src: InputStream, dst: OutputStream) {
        val buf = ByteArray(16 * 1024)
        while (running.get()) {
            val n = try {
                src.read(buf)
            } catch (_: Throwable) {
                -1
            }
            if (n <= 0) break
            try {
                dst.write(buf, 0, n)
                dst.flush()
            } catch (_: Throwable) {
                break
            }
        }
    }

    override fun close() {
        if (running.compareAndSet(true, false)) {
            runCatching { server.close() }
            pool.shutdownNow()
        }
    }
}

/**
 * Pure-JVM/Android RFC 8439 ChaCha20-Poly1305 + HKDF-SHA256 streaming AEAD tunnel codec.
 * Byte-for-byte wire-compatible with Rust `aead_tunnel`:
 * - Starts with 32 random salt bytes (zero static magic/TLS/HTTP/SSH signature).
 * - Separate C2S and S2C keys derived via HKDF-SHA256(`salt`, `SHA-256("freedom-aead-v1|" + secret)`).
 * - Length-encrypted frames: `[enc(len_u16_be)+16B tag][enc(payload)+16B tag]` with monotonic 96-bit nonces.
 * - First encrypted frame carries remote-DNS `CONNECT` (`host`, `port`, UTC timestamp, random padding).
 */
object AeadTunnelCodec {
    const val PROTOCOL_VERSION: Int = 0x01
    const val CMD_TCP_CONNECT: Int = 0x01
    const val CMD_ENTROPY_ECHO: Int = 0x02
    const val STATUS_OK: Int = 0x00
    const val STATUS_CONNECT_FAILED: Int = 0x01
    const val MAX_FRAME_PAYLOAD: Int = 16_384
    const val MAX_TIME_SKEW_SECS: Long = 180L

    private val PSK_DOMAIN_SEP = "freedom-aead-v1|".toByteArray(Charsets.UTF_8)
    private val C2S_INFO = "fn-c2s".toByteArray(Charsets.US_ASCII)
    private val S2C_INFO = "fn-s2c".toByteArray(Charsets.US_ASCII)
    private val rng = java.security.SecureRandom()

    fun sha256(data: ByteArray): ByteArray =
        java.security.MessageDigest.getInstance("SHA-256").digest(data)

    fun hmacSha256(key: ByteArray, msg: ByteArray): ByteArray {
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        mac.init(javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(msg)
    }

    fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray =
        hmacSha256(if (salt.isEmpty()) ByteArray(32) else salt, ikm)

    fun hkdfExpand32(prk: ByteArray, info: ByteArray): ByteArray {
        val input = ByteArray(info.size + 1)
        System.arraycopy(info, 0, input, 0, info.size)
        input[info.size] = 0x01
        return hmacSha256(prk, input)
    }

    fun derivePsk(secret: String): ByteArray {
        val sb = secret.toByteArray(Charsets.UTF_8)
        val combined = ByteArray(PSK_DOMAIN_SEP.size + sb.size)
        System.arraycopy(PSK_DOMAIN_SEP, 0, combined, 0, PSK_DOMAIN_SEP.size)
        System.arraycopy(sb, 0, combined, PSK_DOMAIN_SEP.size, sb.size)
        val psk = sha256(combined)
        java.util.Arrays.fill(sb, 0.toByte())
        java.util.Arrays.fill(combined, 0.toByte())
        return psk
    }

    fun deriveSessionKeys(psk: ByteArray, salt: ByteArray): Pair<ByteArray, ByteArray> {
        val prk = hkdfExtract(salt, psk)
        val c2s = hkdfExpand32(prk, C2S_INFO)
        val s2c = hkdfExpand32(prk, S2C_INFO)
        java.util.Arrays.fill(prk, 0.toByte())
        return c2s to s2c
    }

    fun nonceFromSeq(seq: Long): ByteArray {
        val n = ByteArray(12)
        var v = seq
        for (i in 0 until 8) {
            n[4 + i] = (v and 0xFFL).toByte()
            v = v ushr 8
        }
        return n
    }

    fun seal(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray = ByteArray(0),
        plaintext: ByteArray,
        off: Int = 0,
        len: Int = plaintext.size,
    ): ByteArray {
        val cipher = javax.crypto.Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(
            javax.crypto.Cipher.ENCRYPT_MODE,
            javax.crypto.spec.SecretKeySpec(key, "ChaCha20"),
            javax.crypto.spec.IvParameterSpec(nonce),
        )
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(plaintext, off, len)
    }

    fun open(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray = ByteArray(0),
        ctAndTag: ByteArray,
        off: Int = 0,
        len: Int = ctAndTag.size,
    ): ByteArray {
        val cipher = javax.crypto.Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(
            javax.crypto.Cipher.DECRYPT_MODE,
            javax.crypto.spec.SecretKeySpec(key, "ChaCha20"),
            javax.crypto.spec.IvParameterSpec(nonce),
        )
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(ctAndTag, off, len)
    }

    fun readExact(inp: InputStream, n: Int): ByteArray {
        val out = ByteArray(n)
        var got = 0
        while (got < n) {
            val k = inp.read(out, got, n - got)
            if (k < 0) throw java.io.EOFException("Unexpected EOF")
            got += k
        }
        return out
    }

    class Half(keyBytes: ByteArray) {
        private val key = keyBytes.copyOf(32)
        private var seq = 0L
        private val lock = java.util.concurrent.locks.ReentrantLock()

        fun writeFrame(out: OutputStream, data: ByteArray, off: Int = 0, len: Int = data.size) {
            lock.lock()
            try {
                if (len == 0) {
                    writeSingleChunk(out, data, off, 0)
                    return
                }
                var pos = off
                var rem = len
                while (rem > 0) {
                    val take = minOf(rem, MAX_FRAME_PAYLOAD)
                    writeSingleChunk(out, data, pos, take)
                    pos += take
                    rem -= take
                }
            } finally {
                lock.unlock()
            }
        }

        private fun writeSingleChunk(out: OutputStream, data: ByteArray, off: Int, len: Int) {
            val nLen = nonceFromSeq(seq)
            val nPay = nonceFromSeq(seq + 1L)
            seq += 2L
            val lenBytes = byteArrayOf(((len ushr 8) and 0xFF).toByte(), (len and 0xFF).toByte())
            val encLen = seal(key, nLen, plaintext = lenBytes)
            val encPay = seal(key, nPay, plaintext = data, off = off, len = len)
            val wire = ByteArray(encLen.size + encPay.size)
            System.arraycopy(encLen, 0, wire, 0, encLen.size)
            System.arraycopy(encPay, 0, wire, encLen.size, encPay.size)
            out.write(wire)
            out.flush()
        }

        fun readFrame(inp: InputStream): ByteArray? {
            lock.lock()
            try {
                val hdr = ByteArray(18)
                var got = 0
                while (got < 18) {
                    val k = inp.read(hdr, got, 18 - got)
                    if (k < 0) {
                        if (got == 0) return null
                        throw java.io.EOFException("Truncated AEAD length header")
                    }
                    got += k
                }
                val nLen = nonceFromSeq(seq)
                val nPay = nonceFromSeq(seq + 1L)
                seq += 2L
                val lenPt = try {
                    open(key, nLen, ctAndTag = hdr)
                } catch (e: Throwable) {
                    throw java.io.IOException("AEAD length authentication failed", e)
                }
                val payLen = ((lenPt[0].toInt() and 0xFF) shl 8) or (lenPt[1].toInt() and 0xFF)
                if (payLen > MAX_FRAME_PAYLOAD) {
                    throw java.io.IOException("AEAD frame exceeds max size: $payLen")
                }
                val payWire = readExact(inp, payLen + 16)
                return try {
                    open(key, nPay, ctAndTag = payWire)
                } catch (e: Throwable) {
                    throw java.io.IOException("AEAD payload authentication failed", e)
                }
            } finally {
                lock.unlock()
            }
        }

        fun zeroize() {
            lock.lock()
            try {
                java.util.Arrays.fill(key, 0.toByte())
            } finally {
                lock.unlock()
            }
        }
    }

    fun encodeConnectRequest(cmd: Int, host: String, port: Int): ByteArray {
        val hostBytes = host.toByteArray(Charsets.UTF_8)
        if (hostBytes.isEmpty() || hostBytes.size > 255) {
            throw java.io.IOException("Invalid remote host length")
        }
        val padLen = rng.nextInt(48)
        val pad = ByteArray(padLen).also { rng.nextBytes(it) }
        val ts = System.currentTimeMillis() / 1000L
        val out = ByteArray(14 + hostBytes.size + padLen)
        out[0] = PROTOCOL_VERSION.toByte()
        out[1] = cmd.toByte()
        for (i in 0 until 8) {
            out[2 + i] = ((ts ushr ((7 - i) * 8)) and 0xFFL).toByte()
        }
        out[10] = hostBytes.size.toByte()
        System.arraycopy(hostBytes, 0, out, 11, hostBytes.size)
        out[11 + hostBytes.size] = ((port ushr 8) and 0xFF).toByte()
        out[12 + hostBytes.size] = (port and 0xFF).toByte()
        out[13 + hostBytes.size] = padLen.toByte()
        System.arraycopy(pad, 0, out, 14 + hostBytes.size, padLen)
        return out
    }

    data class ConnectRequest(val cmd: Int, val timestampSec: Long, val host: String, val port: Int)

    fun decodeConnectRequest(frame: ByteArray): ConnectRequest? {
        if (frame.size < 14 || (frame[0].toInt() and 0xFF) != PROTOCOL_VERSION) return null
        val cmd = frame[1].toInt() and 0xFF
        var ts = 0L
        for (i in 0 until 8) {
            ts = (ts shl 8) or (frame[2 + i].toLong() and 0xFFL)
        }
        val hostLen = frame[10].toInt() and 0xFF
        if (hostLen == 0 || frame.size < 14 + hostLen) return null
        val host = String(frame, 11, hostLen, Charsets.UTF_8)
        val port = ((frame[11 + hostLen].toInt() and 0xFF) shl 8) or (frame[12 + hostLen].toInt() and 0xFF)
        val padLen = frame[13 + hostLen].toInt() and 0xFF
        if (frame.size != 14 + hostLen + padLen) return null
        return ConnectRequest(cmd, ts, host, port)
    }

    fun encodeConnectReply(status: Int): ByteArray {
        val padLen = rng.nextInt(24)
        val pad = ByteArray(padLen).also { rng.nextBytes(it) }
        val out = ByteArray(3 + padLen)
        out[0] = PROTOCOL_VERSION.toByte()
        out[1] = status.toByte()
        out[2] = padLen.toByte()
        System.arraycopy(pad, 0, out, 3, padLen)
        return out
    }

    class TunnelSession(
        private val rawIn: InputStream,
        private val rawOut: OutputStream,
        private val tx: Half,
        private val rx: Half,
        private val onClose: () -> Unit,
    ) : java.io.Closeable {
        private val closed = AtomicBoolean(false)

        val inputStream: InputStream = object : InputStream() {
            private var cur: ByteArray = ByteArray(0)
            private var pos: Int = 0

            override fun read(): Int {
                val one = ByteArray(1)
                val n = read(one, 0, 1)
                return if (n < 0) -1 else (one[0].toInt() and 0xFF)
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (len == 0) return 0
                while (pos >= cur.size) {
                    val next = rx.readFrame(rawIn) ?: return -1
                    cur = next
                    pos = 0
                }
                val take = minOf(len, cur.size - pos)
                System.arraycopy(cur, pos, b, off, take)
                pos += take
                return take
            }
        }

        val outputStream: OutputStream = object : OutputStream() {
            override fun write(b: Int) {
                tx.writeFrame(rawOut, byteArrayOf(b.toByte()), 0, 1)
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                if (len > 0) tx.writeFrame(rawOut, b, off, len)
            }

            override fun flush() {
                rawOut.flush()
            }
        }

        override fun close() {
            if (closed.compareAndSet(false, true)) {
                tx.zeroize()
                rx.zeroize()
                runCatching { onClose() }
            }
        }
    }

    fun clientHandshake(
        rawIn: InputStream,
        rawOut: OutputStream,
        secret: String,
        cmd: Int,
        dstHost: String,
        dstPort: Int,
        onClose: () -> Unit,
    ): TunnelSession {
        val psk = derivePsk(secret)
        val salt = ByteArray(32).also { rng.nextBytes(it) }
        val (c2s, s2c) = deriveSessionKeys(psk, salt)
        java.util.Arrays.fill(psk, 0.toByte())

        val tx = Half(c2s)
        val rx = Half(s2c)
        java.util.Arrays.fill(c2s, 0.toByte())
        java.util.Arrays.fill(s2c, 0.toByte())
        try {
            rawOut.write(salt)
            val req = encodeConnectRequest(cmd, dstHost, dstPort)
            tx.writeFrame(rawOut, req)
            val reply = rx.readFrame(rawIn)
                ?: throw java.io.IOException("AEAD relay closed handshake")
            if (reply.size < 2 || (reply[0].toInt() and 0xFF) != PROTOCOL_VERSION || (reply[1].toInt() and 0xFF) != STATUS_OK) {
                throw java.io.IOException("AEAD relay rejected target ($dstHost:$dstPort)")
            }
            return TunnelSession(rawIn, rawOut, tx, rx, onClose)
        } catch (t: Throwable) {
            tx.zeroize()
            rx.zeroize()
            throw t
        }
    }
}

/**
 * RFC 6455 Binary WebSocket (`opcode = 0x02`) stream adapter used by `wss-e2e://`.
 * Outer HTTP/1.1 Upgrade carries ZERO credentials — all auth, target DNS, and payload stay inside
 * the inner `AeadTunnelCodec` binary frames, keeping traffic E2E encrypted even across SSL-MITM NGFWs.
 */
object WebSocketBinaryTransport {
    private const val WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    private val rng = java.security.SecureRandom()

    fun computeAcceptKey(clientKey: String): String {
        val sha1 = java.security.MessageDigest.getInstance("SHA-1")
            .digest((clientKey.trim() + WS_GUID).toByteArray(Charsets.US_ASCII))
        return java.util.Base64.getEncoder().encodeToString(sha1)
    }

    fun clientUpgrade(
        inp: InputStream,
        out: OutputStream,
        hostHeader: String,
        wsPath: String,
    ) {
        val keyRaw = ByteArray(16).also { rng.nextBytes(it) }
        val clientKey = java.util.Base64.getEncoder().encodeToString(keyRaw)
        val expectedAccept = computeAcceptKey(clientKey)
        val path = if (wsPath.startsWith("/")) wsPath else "/$wsPath"
        val req = buildString {
            append("GET ").append(path).append(" HTTP/1.1\r\n")
            append("Host: ").append(hostHeader).append("\r\n")
            append("Upgrade: websocket\r\n")
            append("Connection: Upgrade\r\n")
            append("Sec-WebSocket-Key: ").append(clientKey).append("\r\n")
            append("Sec-WebSocket-Version: 13\r\n\r\n")
        }
        out.write(req.toByteArray(Charsets.US_ASCII))
        out.flush()

        val statusLine = IpPackets.readBoundedHttpLine(inp, 4096)
        if (!statusLine.startsWith("HTTP/1.1 101")) {
            throw java.io.IOException("WebSocket upgrade failed: $statusLine")
        }
        var acceptOk = false
        while (true) {
            val line = IpPackets.readBoundedHttpLine(inp, 4096)
            if (line.isEmpty()) break
            if (line.startsWith("Sec-WebSocket-Accept:", ignoreCase = true)) {
                val v = line.substringAfter(':').trim()
                if (v == expectedAccept) acceptOk = true
            }
        }
        if (!acceptOk) {
            throw java.io.IOException("WebSocket Sec-WebSocket-Accept mismatch")
        }
    }

    fun writeFrame(
        out: OutputStream,
        opcode: Int,
        data: ByteArray,
        off: Int,
        len: Int,
        maskClient: Boolean,
    ) {
        val header = ByteArrayOutputStream(14 + len)
        header.write(0x80 or (opcode and 0x0F))
        val maskBit = if (maskClient) 0x80 else 0x00
        when {
            len < 126 -> header.write(maskBit or len)
            len <= 65535 -> {
                header.write(maskBit or 126)
                header.write((len ushr 8) and 0xFF)
                header.write(len and 0xFF)
            }
            else -> {
                header.write(maskBit or 127)
                val l = len.toLong()
                for (i in 7 downTo 0) header.write(((l ushr (i * 8)) and 0xFFL).toInt())
            }
        }
        if (maskClient) {
            val mask = ByteArray(4).also { rng.nextBytes(it) }
            header.write(mask)
            val masked = ByteArray(len)
            for (i in 0 until len) {
                masked[i] = (data[off + i].toInt() xor mask[i and 3].toInt()).toByte()
            }
            header.write(masked)
        } else {
            header.write(data, off, len)
        }
        synchronized(out) {
            out.write(header.toByteArray())
            out.flush()
        }
    }

    class WsBinaryInputStream(
        private val rawIn: InputStream,
        private val pongOut: OutputStream?,
        private val pongMasked: Boolean,
    ) : InputStream() {
        private var cur: ByteArray = ByteArray(0)
        private var pos: Int = 0

        private fun readNextFrame(): ByteArray? {
            while (true) {
                val b0 = rawIn.read()
                if (b0 < 0) return null
                val b1 = rawIn.read()
                if (b1 < 0) throw java.io.EOFException("Truncated WS header")
                val opcode = b0 and 0x0F
                val masked = (b1 and 0x80) != 0
                val len7 = b1 and 0x7F
                val payLen: Int = when {
                    len7 < 126 -> len7
                    len7 == 126 -> {
                        val b = AeadTunnelCodec.readExact(rawIn, 2)
                        ((b[0].toInt() and 0xFF) shl 8) or (b[1].toInt() and 0xFF)
                    }
                    else -> {
                        val b = AeadTunnelCodec.readExact(rawIn, 8)
                        var v = 0L
                        for (i in 0 until 8) v = (v shl 8) or (b[i].toLong() and 0xFFL)
                        if (v < 0L || v > 1_048_576L) throw java.io.IOException("WS frame too large: $v")
                        v.toInt()
                    }
                }
                val mask = if (masked) AeadTunnelCodec.readExact(rawIn, 4) else null
                val payload = if (payLen > 0) AeadTunnelCodec.readExact(rawIn, payLen) else ByteArray(0)
                if (mask != null) {
                    for (i in payload.indices) {
                        payload[i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()
                    }
                }
                when (opcode) {
                    0x08 -> return null
                    0x09 -> pongOut?.let { writeFrame(it, 0x0A, payload, 0, payload.size, pongMasked) }
                    0x0A -> {}
                    0x02, 0x00 -> return payload
                    else -> throw java.io.IOException("Unexpected WS opcode=$opcode")
                }
            }
        }

        override fun read(): Int {
            val one = ByteArray(1)
            val n = read(one, 0, 1)
            return if (n < 0) -1 else (one[0].toInt() and 0xFF)
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            while (pos >= cur.size) {
                val next = readNextFrame() ?: return -1
                cur = next
                pos = 0
            }
            val take = minOf(len, cur.size - pos)
            System.arraycopy(cur, pos, b, off, take)
            pos += take
            return take
        }
    }

    class WsBinaryOutputStream(
        private val rawOut: OutputStream,
        private val maskClient: Boolean,
    ) : OutputStream() {
        override fun write(b: Int) {
            writeFrame(rawOut, 0x02, byteArrayOf(b.toByte()), 0, 1, maskClient)
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            if (len > 0) writeFrame(rawOut, 0x02, b, off, len, maskClient)
        }

        override fun flush() {
            synchronized(rawOut) { rawOut.flush() }
        }
    }
}

/**
 * Localhost HTTP CONNECT -> `aead://` / `wss-e2e://` bridge for Rust `TunEngine` (Android VPN &
 * Windows Wintun). Accepts loopback `CONNECT dst:port HTTP/1.1` from `TunEngine` and tunnels every
 * flow over signatureless high-port AEAD TCP (`aead://`) or dual-layer MITM-resilient WebSocket E2E
 * (`wss-e2e://`) with remote DNS resolution inside the encrypted tunnel.
 */
class AeadRelayLocalBridge(
    val target: ExitRelayConfig,
    private val sslFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
    private val protectSocket: ((Socket) -> Boolean)? = null,
    private val bindSocket: ((Socket) -> Unit)? = null,
    private val dohClient: DohClient? = null,
    private val dohEndpoints: List<String> = TunDefaults.DEFAULT_DOH_ENDPOINTS,
) : java.io.Closeable {
    private val running = AtomicBoolean(true)
    private val server: java.net.ServerSocket =
        java.net.ServerSocket(0, 64, InetAddress.getByName("127.0.0.1"))
    private val pool: ExecutorService = Executors.newCachedThreadPool { r ->
        Thread(r, "freedom-aead-bridge").apply { isDaemon = true }
    }

    val localPort: Int get() = server.localPort
    val isRunning: Boolean get() = running.get() && !server.isClosed

    init {
        pool.execute { acceptLoop() }
    }

    fun localHttpUri(): String = "http://127.0.0.1:$localPort"

    private fun isPoisonedRelayIpv4(raw: ByteArray): Boolean {
        if (raw.size != 4) return false
        val b0 = raw[0].toInt() and 0xFF
        val b1 = raw[1].toInt() and 0xFF
        val b2 = raw[2].toInt() and 0xFF
        return b0 == 0 || b0 == 127 || (b0 == 195 && b1 == 175 && b2 == 254)
    }

    private fun resolveRelayHost(host: String): InetAddress {
        val trimmed = host.trim()
        val literalV4 = IpPackets.parseIpLiteral(trimmed)
        if (literalV4 != null) return InetAddress.getByAddress(IpPackets.ipToBytes(literalV4))
        if (trimmed.contains(':') || trimmed.equals("localhost", ignoreCase = true)) {
            return InetAddress.getByName(trimmed)
        }
        val client = dohClient
        if (client != null && dohEndpoints.isNotEmpty()) {
            val q = Doh.query(trimmed.lowercase(java.util.Locale.US), 1)
            if (q != null) {
                for (ep in dohEndpoints) {
                    val r = runCatching { client.post(ep, q, 2400) }.getOrNull()
                    val body = r?.body
                    if (r != null && r.transport == 1 && body != null && body.size >= 12 &&
                        !IpPackets.containsPoisonedDns(body)
                    ) {
                        val clean = IpPackets.dnsAnswerAddresses(body).orEmpty().firstOrNull { !isPoisonedRelayIpv4(it) }
                        if (clean != null) return InetAddress.getByAddress(clean)
                    }
                }
            }
        }
        return InetAddress.getAllByName(trimmed).firstOrNull { !isPoisonedRelayIpv4(it.address) }
            ?: throw java.io.IOException("AEAD relay hostname resolved only to poisoned/invalid IP: $trimmed")
    }

    private fun acceptLoop() {
        while (running.get() && !server.isClosed) {
            val local = try {
                server.accept()
            } catch (_: Throwable) {
                break
            }
            if (!running.get()) {
                runCatching { local.close() }
                break
            }
            pool.execute { bridgeOne(local) }
        }
    }

    private fun bridgeOne(local: Socket) {
        var session: AeadTunnelCodec.TunnelSession? = null
        var transportSock: Socket? = null
        try {
            local.tcpNoDelay = true
            local.soTimeout = 30_000
            val lin = java.io.BufferedInputStream(local.getInputStream(), 8192)
            val lout = local.getOutputStream()
            val reqLine = IpPackets.readBoundedHttpLine(lin, 4096)
            val parts = reqLine.split(' ')
            if (parts.size < 2 || !parts[0].equals("CONNECT", ignoreCase = true)) {
                lout.write("HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".toByteArray(Charsets.US_ASCII))
                lout.flush()
                return
            }
            while (IpPackets.readBoundedHttpLine(lin, 4096).isNotEmpty()) {}
            val authority = parts[1].trim()
            val (dstHost, dstPort) = if (authority.startsWith("[")) {
                val closeIdx = authority.indexOf(']')
                if (closeIdx <= 1) return
                authority.substring(1, closeIdx) to (authority.substring(closeIdx + 1).removePrefix(":").toIntOrNull() ?: 443)
            } else {
                val colon = authority.lastIndexOf(':')
                if (colon <= 0) authority to 443
                else authority.substring(0, colon) to (authority.substring(colon + 1).toIntOrNull() ?: 443)
            }

            val raw = Socket()
            raw.tcpNoDelay = true
            protectSocket?.invoke(raw)
            bindSocket?.invoke(raw)
            val resolvedAddr = resolveRelayHost(target.host)
            raw.connect(InetSocketAddress(resolvedAddr, target.port), 6_000)
            raw.soTimeout = 60_000

            val activeSock: Socket = if (target.scheme == "wss-e2e") {
                val ssl = sslFactory.createSocket(raw, target.host, target.port, true) as SSLSocket
                val params = ssl.sslParameters
                val isIp = target.host.all { it.isDigit() || it == '.' || it == ':' }
                if (!isIp) params.serverNames = listOf(javax.net.ssl.SNIHostName(target.host))
                params.endpointIdentificationAlgorithm = "HTTPS"
                ssl.sslParameters = params
                ssl.startHandshake()
                ssl
            } else {
                raw
            }
            transportSock = activeSock

            val (carrierIn, carrierOut) = if (target.scheme == "wss-e2e") {
                val hostHdr = if (target.port == 443) target.host else "${target.host}:${target.port}"
                WebSocketBinaryTransport.clientUpgrade(activeSock.getInputStream(), activeSock.getOutputStream(), hostHdr, target.path)
                val wsIn = WebSocketBinaryTransport.WsBinaryInputStream(activeSock.getInputStream(), activeSock.getOutputStream(), pongMasked = true)
                val wsOut = WebSocketBinaryTransport.WsBinaryOutputStream(activeSock.getOutputStream(), maskClient = true)
                wsIn to wsOut
            } else {
                activeSock.getInputStream() to activeSock.getOutputStream()
            }

            val tun = AeadTunnelCodec.clientHandshake(
                rawIn = carrierIn,
                rawOut = carrierOut,
                secret = target.relaySecret(),
                cmd = AeadTunnelCodec.CMD_TCP_CONNECT,
                dstHost = dstHost,
                dstPort = dstPort,
                onClose = { runCatching { activeSock.close() } },
            )
            session = tun
            lout.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.US_ASCII))
            lout.flush()
            local.soTimeout = 90_000

            val done = CountDownLatch(1)
            val downstream = pool.submit {
                try {
                    splice(tun.inputStream, lout)
                } finally {
                    runCatching { local.shutdownOutput() }
                    done.countDown()
                }
            }
            try {
                splice(lin, tun.outputStream)
            } finally {
                runCatching { tun.close() }
            }
            done.await(3, TimeUnit.SECONDS)
            downstream.cancel(true)
        } catch (_: Throwable) {
            runCatching {
                local.getOutputStream().write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".toByteArray(Charsets.US_ASCII))
                local.getOutputStream().flush()
            }
        } finally {
            runCatching { session?.close() }
            runCatching { transportSock?.close() }
            runCatching { local.close() }
        }
    }

    private fun splice(src: InputStream, dst: OutputStream) {
        val buf = ByteArray(16 * 1024)
        while (running.get()) {
            val n = try {
                src.read(buf)
            } catch (_: Throwable) {
                -1
            }
            if (n <= 0) break
            try {
                dst.write(buf, 0, n)
                dst.flush()
            } catch (_: Throwable) {
                break
            }
        }
    }

    override fun close() {
        if (running.compareAndSet(true, false)) {
            runCatching { server.close() }
            pool.shutdownNow()
        }
    }
}

// ==================================================================================
// WINDOWS PLATFORM SECTION
// ==================================================================================

/** Windows platform services: native IP Helper detection, Windows cert store, and poison-resilient DoH probing. */
object WindowsPlatform {
    val trustContext: Pair<SSLContext, String> by lazy {
        try {
            val ks = KeyStore.getInstance("Windows-ROOT")
            ks.load(null, null)
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(ks)
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, tmf.trustManagers, null)
            ctx to "Windows sertifika deposu"
        } catch (_: Exception) {
            val defaultTmf = runCatching {
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(null as KeyStore?) }
            }.getOrNull()
            val hasDefaultIssuers = defaultTmf?.trustManagers
                ?.filterIsInstance<javax.net.ssl.X509TrustManager>()
                ?.any { it.acceptedIssuers.isNotEmpty() } == true
            if (hasDefaultIssuers) {
                SSLContext.getDefault() to "JDK güven deposu"
            } else {
                val fallbackCtx = runCatching {
                    val pem = File("/etc/ssl/certs/ca-certificates.crt")
                    val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
                    if (pem.exists()) {
                        val cf = java.security.cert.CertificateFactory.getInstance("X.509")
                        pem.inputStream().use { inp ->
                            cf.generateCertificates(inp).forEachIndexed { idx, cert ->
                                ks.setCertificateEntry("sys-ca-$idx", cert)
                            }
                        }
                    }
                    if (ks.size() > 0) {
                        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
                        SSLContext.getInstance("TLS").apply { init(null, tmf.trustManagers, null) }
                    } else null
                }.getOrNull()
                (fallbackCtx ?: SSLContext.getDefault()) to "JDK güven deposu"
            }
        }
    }

    val trust: Pair<SSLSocketFactory, String> get() = trustContext.first.socketFactory to trustContext.second

    fun dohClient(): DohClient = JdkDohClient(trustContext.first)

    private fun isIspPoisonedIp(host: String, addr: InetAddress): Boolean {
        val h = host.lowercase(Locale.US)
        val isLocalName = h == "localhost" || h.endsWith(".local") || h.endsWith(".test") || h.endsWith(".internal")
        val raw = addr.address
        if (raw.size == 4) {
            val b0 = raw[0].toInt() and 0xFF
            val b1 = raw[1].toInt() and 0xFF
            val b2 = raw[2].toInt() and 0xFF
            if (b0 == 195 && b1 == 175 && b2 == 254) return true
            if (b0 == 0) return true
            if (!isLocalName && (b0 == 127 || b0 == 10 || (b0 == 172 && b1 in 16..31) || (b0 == 192 && b1 == 168) || (b0 == 169 && b1 == 254))) {
                return true
            }
            return false
        }
        if (raw.size == 16) {
            if (!isLocalName && raw.copyOfRange(0, 15).all { it.toInt() == 0 }) return true
            val tt = byteArrayOf(0x2a, 0x01, 0x03, 0x58, 0x40, 0x14, 0x0a, 0x00)
            if (raw.copyOfRange(0, 8).contentEquals(tt)) return true
        }
        return false
    }

    private fun dohResolveClean(host: String, timeoutMs: Int): List<InetAddress> {
        val q = Doh.query(host, qtype = 1) ?: return emptyList()
        val out = ArrayList<InetAddress>()
        runCatching {
            DirectDohClient(sslFactory = trust.first).use { client ->
                for (ep in arrayOf("https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", "https://9.9.9.9/dns-query")) {
                    val r = client.post(ep, q, timeoutMs.coerceIn(800, 3500))
                    val b = r.body
                    if (r.transport == 1 && b != null && !IpPackets.containsPoisonedDns(b)) {
                        IpPackets.dnsAnswerAddresses(b)?.forEach { raw ->
                            runCatching { out.add(InetAddress.getByAddress(raw)) }
                        }
                        if (out.isNotEmpty()) break
                    }
                }
            }
        }
        return out
    }

    fun prober(): TlsProber = TlsProber(trust.first, { host, port, timeout ->
        val literal = IpPackets.parseIpLiteral(host) != null || host.contains(':')
        if (literal) {
            return@TlsProber Socket().apply {
                tcpNoDelay = true
                connect(InetSocketAddress(host, port), timeout)
            }
        }
        val sysCandidates = runCatching {
            InetAddress.getAllByName(host).filter { !isIspPoisonedIp(host, it) }
        }.getOrDefault(emptyList())
        val ordered = (sysCandidates.ifEmpty { dohResolveClean(host, timeout) })
            .sortedBy { if (it is Inet4Address) 0 else 1 }
        if (ordered.isEmpty()) {
            throw IOException("Temiz DNS adresi çözümlenemedi: $host")
        }
        var lastErr: IOException? = null
        val perTry = maxOf(800, timeout / minOf(ordered.size, 3))
        for (addr in ordered.take(3)) {
            val s = Socket()
            try {
                s.tcpNoDelay = true
                s.connect(InetSocketAddress(addr, port), perTry)
                return@TlsProber s
            } catch (e: IOException) {
                runCatching { s.close() }
                lastErr = e
            }
        }
        throw lastErr ?: IOException("Bağlantı başarısız: $host:$port")
    })

    fun environment(dnsOverride: List<String> = emptyList()): EnvironmentInfo {
        val rec = Native.detectEnvironment()?.let { runCatching { Wire.decode(it) }.getOrNull() }
        var env = rec?.let { EnvironmentInfo.fromRecord(it) } ?: EnvironmentInfo()
        if (rec?.status?.toInt() != Codes.OK) env = jdkFallback(env)
        if (env.osVersion.isEmpty()) env = env.copy(osVersion = System.getProperty("os.version") ?: "")
        if (dnsOverride.isNotEmpty()) env = env.copy(dnsServers = dnsOverride)
        return env
    }

    /**
     * Public-CA-only SSLContext (JDK `cacerts` or Linux `/etc/ssl/certs`, NEVER `Windows-ROOT`).
     * Used for two critical security invariants:
     * 1. `HttpsRelayTlsBridge` MUST NOT trust enterprise SSL-MITM CAs (such as `CN=fatihca` / `CN=MEB-CERT-IZM`)
     *    so Custom Relay credentials can never be leaked to a middlebox proxy.
     * 2. Comparing peer certificates against [publicCaTrustManager] lets Freedom Network detect active
     *    corporate SSL/TLS inspection and extract the exact intercepting CA CN.
     */
    val publicCaTrustManager: javax.net.ssl.X509TrustManager? by lazy {
        val defaultTm = runCatching {
            TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(null as KeyStore?)
            }.trustManagers.filterIsInstance<javax.net.ssl.X509TrustManager>()
                .firstOrNull { it.acceptedIssuers.isNotEmpty() }
        }.getOrNull()
        if (defaultTm != null) {
            defaultTm
        } else {
            runCatching {
                val pem = File("/etc/ssl/certs/ca-certificates.crt")
                if (!pem.exists()) return@runCatching null
                val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
                val cf = java.security.cert.CertificateFactory.getInstance("X.509")
                pem.inputStream().use { inp ->
                    cf.generateCertificates(inp).forEachIndexed { idx, cert ->
                        ks.setCertificateEntry("pub-ca-$idx", cert)
                    }
                }
                if (ks.size() <= 0) return@runCatching null
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                    init(ks)
                }.trustManagers.filterIsInstance<javax.net.ssl.X509TrustManager>().firstOrNull()
            }.getOrNull()
        }
    }

    val publicCaTrustContext: SSLContext by lazy {
        val tm = publicCaTrustManager
        if (tm != null) {
            runCatching {
                SSLContext.getInstance("TLS").apply { init(null, arrayOf(tm), null) }
            }.getOrDefault(SSLContext.getDefault())
        } else {
            SSLContext.getDefault()
        }
    }

    private val CORPORATE_MITM_CA_MARKERS = listOf(
        "meb-cert", "fatihca", "mebca", "yegitek", "fortinet", "fortigate", "palo alto",
        "zscaler", "forcepoint", "sophos", "bluecoat", "barracuda", "netskope", "kaspersky",
        "checkpoint", "cisco umbrella", "mcafee", "websense", "smoothwall", "securly", "iboss",
    )

    internal fun isCorporateMitmIssuer(issuerDn: String): Boolean {
        val lower = issuerDn.lowercase(Locale.US)
        return CORPORATE_MITM_CA_MARKERS.any { it in lower }
    }

    internal fun extractCn(dn: String): String {
        val part = dn.split(',').map { it.trim() }.firstOrNull { it.startsWith("CN=", ignoreCase = true) }
        return part ?: dn.take(64)
    }

    internal fun isVirtualAdapterName(name: String): Boolean {
        val lower = name.lowercase(Locale.US)
        return lower.contains("vmware") || lower.contains("vmnet") || lower.contains("virtualbox") ||
            lower.contains("vbox") || lower.contains("vethernet") || lower.contains("hyper-v") ||
            lower.contains("wsl") || lower.contains("wintun") || lower.contains("freedom network") ||
            lower.contains("tailscale") || lower.contains("zerotier") || lower.contains("loopback") ||
            lower.contains("npcap")
    }

    fun buildEffectiveDohEndpoints(customDns: String): List<String> {
        val out = ArrayList<String>(8)
        val trimmed = customDns.trim()
        if (trimmed.startsWith("https://")) out.add(trimmed)
        for (ep in TunDefaults.DEFAULT_DOH_ENDPOINTS) {
            if (ep !in out) out.add(ep)
        }
        // Alternative less-frequently-categorized DoH providers for restrictive firewalls
        for (alt in listOf(
            "https://dns.adguard-dns.com/dns-query",
            "https://doh.mullvad.net/dns-query",
            "https://dns.nextdns.io/dns-query",
        )) {
            if (alt !in out) out.add(alt)
        }
        return out
    }

    fun queryConfiguredLocalDnsUdp(dnsServerIp: String, wireQuery: ByteArray, timeoutMs: Int = 1200): ByteArray? {
        val cleanIp = dnsServerIp.trim().substringBefore(':')
        val parsed = IpPackets.parseIpLiteral(cleanIp) ?: return null
        val addr = runCatching { InetAddress.getByAddress(IpPackets.ipToBytes(parsed)) }.getOrNull() ?: return null
        return runCatching {
            DatagramSocket().use { sock ->
                sock.soTimeout = timeoutMs.coerceIn(300, 3000)
                val req = DatagramPacket(wireQuery, wireQuery.size, addr, 53)
                sock.send(req)
                val buf = ByteArray(1500)
                val resp = DatagramPacket(buf, buf.size)
                sock.receive(resp)
                val reply = buf.copyOf(resp.length)
                if (reply.size >= 12 && !IpPackets.containsPoisonedDns(reply)) reply else null
            }
        }.getOrNull()
    }

    data class SslMitmInspection(
        val host: String,
        val reachable: Boolean,
        val mitmDetected: Boolean,
        val issuerCn: String = "",
        val detail: String = "",
    )

    data class WindowsFirewallAudit(
        val sslMitmDetected: Boolean = false,
        val mitmIssuerCn: String = "",
        val sslBypassHosts: List<String> = emptyList(),
        val dohStatus: String = "Bilinmiyor",
        val dohBlocked503: Boolean = false,
        val externalUdp53Open: Boolean = false,
        val localDnsServer: String = "",
        val localDnsOpen: Boolean = false,
        val dot853Status: String = "Bilinmiyor",
        val altTls8443Status: String = "Bilinmiyor",
        val quicUdp443Open: Boolean = false,
        val elevatedForWintun: Boolean = false,
        val hkcuProxyWritable: Boolean = true,
        val hkcuProxyDetail: String = "",
        val highPortEntropyReport: String = "",
        val wsBinaryProbeReport: String = "",
        val summaryBadge: String = "",
        val recommendationsTr: List<String> = emptyList(),
    )

    internal fun inspectSslMitm(host: String, port: Int = 443, timeoutMs: Int = 1600): SslMitmInspection {
        var peerChain: Array<java.security.cert.X509Certificate>? = null
        val captureTm = object : javax.net.ssl.X509TrustManager {
            override fun checkClientTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {
                peerChain = chain
            }
            override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
        }
        return try {
            val ctx = SSLContext.getInstance("TLS").apply { init(null, arrayOf(captureTm), null) }
            Socket().use { raw ->
                raw.tcpNoDelay = true
                raw.connect(InetSocketAddress(host, port), timeoutMs)
                raw.soTimeout = timeoutMs
                (ctx.socketFactory.createSocket(raw, host, port, true) as SSLSocket).use { ssl ->
                    val params = ssl.sslParameters
                    params.serverNames = listOf(javax.net.ssl.SNIHostName(host))
                    ssl.sslParameters = params
                    ssl.startHandshake()
                }
            }
            val chain = peerChain
            if (chain.isNullOrEmpty()) {
                return SslMitmInspection(host, reachable = true, mitmDetected = false, detail = "Sertifika alınamadı")
            }
            val issuerDn = chain[0].issuerX500Principal?.name.orEmpty()
            val issuerCn = extractCn(issuerDn)
            val publicOk = publicCaTrustManager?.let { tm ->
                runCatching { tm.checkServerTrusted(chain, "RSA"); true }.getOrDefault(false)
            } ?: true
            val mitm = !publicOk || isCorporateMitmIssuer(issuerDn) ||
                chain.any { isCorporateMitmIssuer(it.subjectX500Principal?.name.orEmpty()) }
            SslMitmInspection(
                host = host,
                reachable = true,
                mitmDetected = mitm,
                issuerCn = issuerCn,
                detail = if (mitm) "SSL MITM ($issuerCn)" else "Doğrudan ($issuerCn)",
            )
        } catch (e: IOException) {
            SslMitmInspection(host, reachable = false, mitmDetected = false, detail = e.javaClass.simpleName)
        }
    }

    private fun probeTcpTlsStatus(host: String, port: Int, timeoutMs: Int = 1300): String {
        return try {
            Socket().use { raw ->
                raw.tcpNoDelay = true
                raw.connect(InetSocketAddress(host, port), timeoutMs)
                raw.soTimeout = timeoutMs
                try {
                    (trust.first.createSocket(raw, host, port, true) as SSLSocket).use { ssl ->
                        ssl.startHandshake()
                    }
                    "Açık"
                } catch (e: SSLHandshakeException) {
                    "SSL/MITM Hatası"
                } catch (e: IOException) {
                    val m = e.message.orEmpty().lowercase(Locale.US)
                    if ("reset" in m || "closed" in m || "aborted" in m) "L7 DPI RST" else "L7 Drop/Zaman Aşımı"
                }
            }
        } catch (_: SocketTimeoutException) {
            "L4 Drop (Zaman Aşımı)"
        } catch (_: IOException) {
            "Engelli/RST"
        }
    }

    private fun probeDohHttpStatus(url: String, timeoutMs: Int = 1600): Pair<Int, Boolean> {
        val q = Doh.query("example.com", 1) ?: return -1 to false
        return try {
            val client = HttpClient.newBuilder()
                .sslContext(trustContext.first)
                .followRedirects(HttpClient.Redirect.NEVER)
                .proxy(ProxySelector.of(null))
                .connectTimeout(Duration.ofMillis(timeoutMs.toLong()))
                .build()
            val req = HttpRequest.newBuilder(URI(url))
                .timeout(Duration.ofMillis(timeoutMs.toLong()))
                .header("Content-Type", "application/dns-message")
                .header("Accept", "application/dns-message")
                .POST(HttpRequest.BodyPublishers.ofByteArray(q))
                .build()
            val resp = client.send(req, HttpResponse.BodyHandlers.ofByteArray())
            val bodyLower = String(resp.body(), 0, minOf(resp.body().size, 2048), Charsets.UTF_8).lowercase(Locale.US)
            val isMebBlock = resp.statusCode() == 503 && (
                "meb" in bodyLower || "encrypted-dns" in bodyLower || "yegitek" in bodyLower || "yeğitek" in bodyLower || "erişim engeli" in bodyLower
                )
            resp.statusCode() to isMebBlock
        } catch (_: Throwable) {
            -1 to false
        }
    }

    /**
     * Streams [totalBytes] (default 1 MiB) of high-entropy random data over raw TCP to [hostPort]
     * (`host:port` or `aead://secret@host:port`) to verify whether an NGFW allows sustained
     * unclassified high-entropy traffic or injects a mid-stream `TCP RST` at a byte threshold.
     */
    fun probeHighPortEntropy(
        hostPort: String,
        totalBytes: Int = 1024 * 1024,
        timeoutMs: Int = 8000,
    ): String {
        val clean = hostPort.trim()
        if (clean.isEmpty()) return ""
        val parsedRelay = if ("://" in clean) ExitRelayConfig.parse(clean) else null
        val (host, port, secret) = if (parsedRelay != null) {
            Triple(parsedRelay.host, parsedRelay.port, parsedRelay.relaySecret())
        } else {
            val idx = clean.lastIndexOf(':')
            if (idx <= 0) return "Geçersiz --probe-port biçimi (ör. sunucu:9929 veya aead://sifre@sunucu:9929)"
            val h = clean.substring(0, idx).trim('[', ']')
            val p = clean.substring(idx + 1).toIntOrNull() ?: return "Geçersiz port: $clean"
            Triple(h, p, "")
        }
        val rng = SecureRandom()
        val chunk = ByteArray(16384)
        var sent = 0
        val t0 = System.nanoTime()
        return try {
            Socket().use { s ->
                s.tcpNoDelay = true
                s.connect(InetSocketAddress(host, port), minOf(timeoutMs, 5000))
                s.soTimeout = timeoutMs
                if (secret.isNotEmpty()) {
                    // Authenticated CMD_ENTROPY_ECHO roundtrip against Freedom AEAD relay server!
                    AeadTunnelCodec.clientHandshake(
                        rawIn = s.inputStream,
                        rawOut = s.outputStream,
                        secret = secret,
                        cmd = AeadTunnelCodec.CMD_ENTROPY_ECHO,
                        dstHost = "entropy-probe.local",
                        dstPort = port,
                        onClose = { runCatching { s.close() } },
                    ).use { tun ->
                        var echoed = 0
                        val rxBuf = ByteArray(16384)
                        while (sent < totalBytes) {
                            val n = minOf(chunk.size, totalBytes - sent)
                            rng.nextBytes(chunk)
                            tun.outputStream.write(chunk, 0, n)
                            sent += n
                            var got = 0
                            while (got < n) {
                                val r = tun.inputStream.read(rxBuf, 0, minOf(rxBuf.size, n - got))
                                if (r < 0) throw IOException("Sunucu $echoed baytta bağlantıyı kapattı")
                                got += r
                            }
                            echoed += got
                        }
                        val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                        val mbps = (sent.toDouble() * 8.0 / 1_000_000.0) / (ms.toDouble() / 1000.0)
                        String.format(Locale.US, "BAŞARILI (AEAD E2E Echo · %s:%d · %d KiB · %d ms · %.1f Mbps)", host, port, sent / 1024, ms, mbps)
                    }
                } else {
                    val out = s.outputStream
                    while (sent < totalBytes) {
                        val n = minOf(chunk.size, totalBytes - sent)
                        rng.nextBytes(chunk)
                        out.write(chunk, 0, n)
                        sent += n
                    }
                    out.flush()
                    val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                    val mbps = (sent.toDouble() * 8.0 / 1_000_000.0) / (ms.toDouble() / 1000.0)
                    String.format(Locale.US, "BAŞARILI (Ham Yüksek Entropi · %s:%d · %d KiB · %d ms · %.1f Mbps)", host, port, sent / 1024, ms, mbps)
                }
            }
        } catch (e: IOException) {
            val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
            "ENGELLENDİ / KOPTU ($host:$port · ${sent / 1024} KiB sonra · ${ms}ms · ${e.javaClass.simpleName}: ${e.message})"
        }
    }

    /**
     * Probes TCP/443 WebSocket (`101 Switching Protocols`) + masked binary frame transfer through
     * the system CA store (`Windows-ROOT`, intentionally tolerating corporate SSL-MITM like
     * `CN=MEB-CERT-IZM`), verifying whether `wss-e2e://` works as a fallback carrier on TCP/443.
     */
    fun probeWssBinary(
        wsUrl: String,
        totalBytes: Int = 256 * 1024,
        timeoutMs: Int = 8000,
        sslFactoryOverride: SSLSocketFactory? = null,
    ): String {
        val clean = wsUrl.trim()
        if (clean.isEmpty()) return ""
        val uri = runCatching { URI(clean) }.getOrNull()
            ?: return "Geçersiz --probe-ws URL (ör. wss://alanadin.com:443/ws veya wss-e2e://sifre@alanadin.com:443/ws)"
        val host = uri.host?.trim('[', ']')?.takeIf { it.isNotEmpty() } ?: return "Geçersiz --probe-ws sunucu adı"
        val scheme = uri.scheme?.lowercase(Locale.US).orEmpty()
        val useTls = scheme != "ws"
        val port = if (uri.port > 0) uri.port else if (useTls) 443 else 80
        val path = uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/ws"
        val secret = uri.userInfo.orEmpty()
        val rng = SecureRandom()
        val chunk = ByteArray(16384)
        var sent = 0
        val t0 = System.nanoTime()
        return try {
            Socket().use { raw ->
                raw.tcpNoDelay = true
                raw.connect(InetSocketAddress(host, port), minOf(timeoutMs, 5000))
                raw.soTimeout = timeoutMs
                val sock: Socket = if (useTls) {
                    val factory = sslFactoryOverride ?: trustContext.first.socketFactory
                    val ssl = factory.createSocket(raw, host, port, true) as SSLSocket
                    val p = ssl.sslParameters
                    val isIp = host.all { it.isDigit() || it == '.' || it == ':' }
                    if (!isIp) p.serverNames = listOf(javax.net.ssl.SNIHostName(host))
                    p.endpointIdentificationAlgorithm = "HTTPS"
                    ssl.sslParameters = p
                    ssl.startHandshake()
                    ssl
                } else {
                    raw
                }
                sock.use { s ->
                    val hostHdr = if ((useTls && port == 443) || (!useTls && port == 80)) host else "$host:$port"
                    WebSocketBinaryTransport.clientUpgrade(s.inputStream, s.outputStream, hostHdr, path)
                    val wsIn = WebSocketBinaryTransport.WsBinaryInputStream(s.inputStream, s.outputStream, pongMasked = true)
                    val wsOut = WebSocketBinaryTransport.WsBinaryOutputStream(s.outputStream, maskClient = true)
                    if (secret.isNotEmpty()) {
                        AeadTunnelCodec.clientHandshake(
                            rawIn = wsIn,
                            rawOut = wsOut,
                            secret = secret,
                            cmd = AeadTunnelCodec.CMD_ENTROPY_ECHO,
                            dstHost = "wss-probe.local",
                            dstPort = port,
                            onClose = { runCatching { s.close() } },
                        ).use { tun ->
                            val rxBuf = ByteArray(16384)
                            while (sent < totalBytes) {
                                val n = minOf(chunk.size, totalBytes - sent)
                                rng.nextBytes(chunk)
                                tun.outputStream.write(chunk, 0, n)
                                sent += n
                                var got = 0
                                while (got < n) {
                                    val r = tun.inputStream.read(rxBuf, 0, minOf(rxBuf.size, n - got))
                                    if (r < 0) throw IOException("WSS-E2E $sent baytta kapandı")
                                    got += r
                                }
                            }
                        }
                    } else {
                        while (sent < totalBytes) {
                            val n = minOf(chunk.size, totalBytes - sent)
                            rng.nextBytes(chunk)
                            wsOut.write(chunk, 0, n)
                            sent += n
                        }
                        wsOut.flush()
                    }
                    val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                    val tag = if (secret.isNotEmpty()) "WSS-E2E Echo" else "WSS 101 Binary"
                    "BAŞARILI ($tag · $host:$port$path · ${sent / 1024} KiB · ${ms}ms)"
                }
            }
        } catch (e: IOException) {
            val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
            "ENGELLENDİ / KOPTU ($host:$port$path · ${sent / 1024} KiB · ${ms}ms · ${e.javaClass.simpleName}: ${e.message})"
        }
    }

    /**
     * Runs a fast (<1.8s) parallel enterprise NGFW / SSL-MITM / port-matrix / HKCU GPO proxy audit
     * modeled on real MEB FATİH & corporate firewalls, plus optional 1 MiB high-entropy port probe
     * (`--probe-port`) and TCP/443 binary WebSocket probe (`--probe-ws`).
     */
    fun auditEnterpriseFirewall(
        customDohUrl: String = "",
        probePort: String = "",
        probeWsUrl: String = "",
    ): WindowsFirewallAudit {
        val env = environment()
        val localDns = env.dnsServers.firstOrNull { IpPackets.parseIpLiteral(it.substringBefore(':')) != null }.orEmpty()
        val pool = Executors.newVirtualThreadPerTaskExecutor()
        try {
            val fMitmEx = pool.submit<SslMitmInspection> { inspectSslMitm("example.com", 443, 1500) }
            val fMitmCf = pool.submit<SslMitmInspection> { inspectSslMitm("cloudflare.com", 443, 1500) }
            val fMitmGh = pool.submit<SslMitmInspection> { inspectSslMitm("github.com", 443, 1500) }
            val dohTarget = customDohUrl.trim().takeIf { it.startsWith("https://") } ?: "https://1.1.1.1/dns-query"
            val fDoh1 = pool.submit<Pair<Int, Boolean>> { probeDohHttpStatus(dohTarget, 1500) }
            val fDoh2 = pool.submit<Pair<Int, Boolean>> { probeDohHttpStatus("https://dns.google/dns-query", 1500) }
            val fExt53 = pool.submit<Boolean> {
                val q = Doh.query("example.com", 1) ?: return@submit false
                queryConfiguredLocalDnsUdp("1.1.1.1", q, 900) != null
            }
            val fLoc53 = pool.submit<Boolean> {
                if (localDns.isEmpty()) return@submit false
                val q = Doh.query("example.com", 1) ?: return@submit false
                queryConfiguredLocalDnsUdp(localDns, q, 900) != null
            }
            val fDot853 = pool.submit<String> { probeTcpTlsStatus("1.1.1.1", 853, 1200) }
            val fAlt8443 = pool.submit<String> { probeTcpTlsStatus("cloudflare.com", 8443, 1200) }
            val fQuic443 = pool.submit<Boolean> {
                runCatching {
                    DatagramSocket().use { s ->
                        s.soTimeout = 900
                        val probe = ByteArray(1200).apply {
                            this[0] = 0xC3.toByte()
                            this[4] = 0x01
                        }
                        s.send(DatagramPacket(probe, probe.size, InetAddress.getByName("1.1.1.1"), 443))
                        val rx = ByteArray(1500)
                        s.receive(DatagramPacket(rx, rx.size))
                        true
                    }
                }.getOrDefault(false)
            }
            val fHkcu = pool.submit<WindowsSystemProxy.HkcuProxyAudit> { WindowsSystemProxy.probeHkcuProxyWritable() }
            val fEntropy = if (probePort.isNotBlank()) {
                pool.submit<String> { probeHighPortEntropy(probePort) }
            } else null
            val fWs = if (probeWsUrl.isNotBlank()) {
                pool.submit<String> { probeWssBinary(probeWsUrl) }
            } else null

            val mEx = runCatching { fMitmEx.get(1800, TimeUnit.MILLISECONDS) }.getOrNull()
            val mCf = runCatching { fMitmCf.get(1800, TimeUnit.MILLISECONDS) }.getOrNull()
            val mGh = runCatching { fMitmGh.get(1800, TimeUnit.MILLISECONDS) }.getOrNull()
            val d1 = runCatching { fDoh1.get(1800, TimeUnit.MILLISECONDS) }.getOrDefault(-1 to false)
            val d2 = runCatching { fDoh2.get(1800, TimeUnit.MILLISECONDS) }.getOrDefault(-1 to false)
            val ext53 = runCatching { fExt53.get(1200, TimeUnit.MILLISECONDS) }.getOrDefault(false)
            val loc53 = runCatching { fLoc53.get(1200, TimeUnit.MILLISECONDS) }.getOrDefault(false)
            val dot853 = runCatching { fDot853.get(1500, TimeUnit.MILLISECONDS) }.getOrDefault("Zaman Aşımı")
            val alt8443 = runCatching { fAlt8443.get(1500, TimeUnit.MILLISECONDS) }.getOrDefault("Zaman Aşımı")
            val quic443 = runCatching { fQuic443.get(1200, TimeUnit.MILLISECONDS) }.getOrDefault(false)
            val hkcu = runCatching { fHkcu.get(2000, TimeUnit.MILLISECONDS) }
                .getOrDefault(WindowsSystemProxy.HkcuProxyAudit(writable = false, gpoRestricted = false, detail = "Sınanamadı"))
            val entropyRep = fEntropy?.let { runCatching { it.get(12_000, TimeUnit.MILLISECONDS) }.getOrDefault("Zaman Aşımı") }.orEmpty()
            val wsRep = fWs?.let { runCatching { it.get(12_000, TimeUnit.MILLISECONDS) }.getOrDefault("Zaman Aşımı") }.orEmpty()

            val mitmHit = listOfNotNull(mEx, mCf).firstOrNull { it.mitmDetected }
            val bypassHosts = listOfNotNull(mEx, mCf, mGh).filter { it.reachable && !it.mitmDetected }.map { it.host }
            val dohBlocked503 = d1.second || d2.second || (d1.first == 503 && d2.first == 503)
            val dohStatus = when {
                d1.first == 200 || d2.first == 200 -> "Açık (200 OK)"
                dohBlocked503 -> "503 Engelli (encrypted-dns)"
                d1.first > 0 -> "HTTP ${d1.first}"
                else -> "Erişilemiyor / SSL MITM"
            }
            val elevated = isProcessElevated()
            val recs = ArrayList<String>()
            if (mitmHit != null) {
                recs += "Aktif Kurumsal SSL İnceleme (MITM) tespit edildi (${mitmHit.issuerCn}). DIRECT_DPI (paket bölme) aktif MITM proxy'yi aşamaz."
                recs += "Birincil çözüm: İmzasız yüksek portlu şifreli röle (aead://sifre@SUNUCU_IP:9929) veya çift katmanlı MITM-dayanıklı wss-e2e://sifre@alanadin.com:443/ws kullanın."
            }
            if (dohBlocked503 || (!ext53 && dohStatus != "Açık (200 OK)")) {
                recs += "Genel DoH (503 encrypted-dns) ve harici UDP/53 engelli. aead:// veya wss-e2e:// Özel Röle modunda hedef DNS çözümlemesi tamamen uzak rölede yapılır (yerel DoH gerekmez)."
            }
            if (!quic443) {
                recs += "QUIC (UDP/443) engelli — HTTP/3 (QUIC) kapalı tutulmalı (varsayılan kapalı)."
            }
            if (mitmHit != null || dot853.contains("RST") || alt8443.contains("RST")) {
                recs += "443 dışı TLS (8443/853) L7 RST yiyor. TLS imzasız aead:// (örn. TCP/9929) veya TCP/443 üzerinden wss-e2e:// tercih edin."
            }
            if (!elevated) {
                if (hkcu.writable) {
                    recs += "Standart kullanıcı (Sıfır Yetki): Wintun atlanır, yerel 127.0.0.1 proxy + HKCU sistem proxy otomatik çalışır."
                } else {
                    recs += "Standart kullanıcı + HKCU Proxy GPO kısıtlı: Kontrol sekmesindeki 'Tarayıcıyı Proxy ile Aç' düğmesiyle izole tarayıcıyı tek tıkla başlatın."
                }
            }

            val badge = buildString {
                if (mitmHit != null) append("SSL-MITM (${mitmHit.issuerCn})") else append("Doğrudan TLS")
                append(" · DoH: $dohStatus")
                if (!quic443) append(" · QUIC Kapalı")
            }

            return WindowsFirewallAudit(
                sslMitmDetected = mitmHit != null,
                mitmIssuerCn = mitmHit?.issuerCn.orEmpty(),
                sslBypassHosts = bypassHosts,
                dohStatus = dohStatus,
                dohBlocked503 = dohBlocked503,
                externalUdp53Open = ext53,
                localDnsServer = localDns,
                localDnsOpen = loc53,
                dot853Status = dot853,
                altTls8443Status = alt8443,
                quicUdp443Open = quic443,
                elevatedForWintun = elevated,
                hkcuProxyWritable = hkcu.writable,
                hkcuProxyDetail = hkcu.detail,
                highPortEntropyReport = entropyRep,
                wsBinaryProbeReport = wsRep,
                summaryBadge = badge,
                recommendationsTr = recs,
            )
        } finally {
            pool.shutdownNow()
        }
    }

    fun formatFirewallAuditTr(a: WindowsFirewallAudit): String = buildString {
        appendLine("=== Kurumsal Güvenlik Duvarı & NGFW Denetimi ===")
        appendLine("SSL/TLS İnceleme (MITM): " + if (a.sslMitmDetected) "AKTİF (${a.mitmIssuerCn})" else "Yok (Doğrudan TLS)")
        if (a.sslBypassHosts.isNotEmpty()) {
            appendLine("SSL İnceleme İstisnası : ${a.sslBypassHosts.joinToString(", ")}")
        }
        appendLine("DoH (TCP/443)          : ${a.dohStatus}")
        appendLine("Harici DNS (UDP/53)    : " + if (a.externalUdp53Open) "Açık" else "L4 Engelli (Zaman Aşımı)")
        if (a.localDnsServer.isNotEmpty()) {
            appendLine("Yerel Ağ DNS (${a.localDnsServer}) : " + if (a.localDnsOpen) "Açık" else "Yanıt Yok")
        }
        appendLine("DoT (TCP/853)          : ${a.dot853Status}")
        appendLine("443 Dışı TLS (TCP/8443): ${a.altTls8443Status}")
        appendLine("QUIC / HTTP3 (UDP/443) : " + if (a.quicUdp443Open) "Açık" else "Engelli (Zaman Aşımı)")
        appendLine("Wintun Yönetici Yetkisi: " + if (a.elevatedForWintun) "Yönetici (Wintun Hazır)" else "Standart Kullanıcı (Sıfır Yetki Proxy Modu)")
        if (a.hkcuProxyDetail.isNotEmpty()) {
            appendLine("HKCU Proxy Yazılabilir : ${a.hkcuProxyDetail}")
        }
        if (a.highPortEntropyReport.isNotEmpty()) {
            appendLine("Yüksek Port Entropi 1MB: ${a.highPortEntropyReport}")
        }
        if (a.wsBinaryProbeReport.isNotEmpty()) {
            appendLine("TCP/443 WSS İkili Test : ${a.wsBinaryProbeReport}")
        }
        if (a.recommendationsTr.isNotEmpty()) {
            appendLine("Öneriler:")
            a.recommendationsTr.forEach { appendLine("  - $it") }
        }
    }

    private val cachedElevation: Boolean by lazy {
        val os = System.getProperty("os.name").orEmpty().lowercase(Locale.US)
        if ("win" !in os) return@lazy false
        runCatching {
            val p = ProcessBuilder("net", "session")
                .redirectErrorStream(true)
                .start()
            p.inputStream.close()
            p.waitFor(1500, TimeUnit.MILLISECONDS) && p.exitValue() == 0
        }.getOrDefault(false)
    }

    fun isProcessElevated(): Boolean = cachedElevation

    fun relaunchElevated(): Boolean {
        val os = System.getProperty("os.name").orEmpty().lowercase(Locale.US)
        if ("win" !in os) return false
        return runCatching {
            val exe = File(System.getProperty("user.dir"), "FreedomNetwork.exe")
            val target = if (exe.exists()) exe.absolutePath else ProcessHandle.current().info().command().orElse("FreedomNetwork.exe")
            val escaped = target.replace("'", "''")
            ProcessBuilder(
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle", "Hidden",
                "-Command", "Start-Process -FilePath '$escaped' -Verb RunAs",
            ).start()
            true
        }.getOrDefault(false)
    }

    private fun jdkFallback(base: EnvironmentInfo): EnvironmentInfo {
        val candidates = runCatching {
            NetworkInterface.networkInterfaces().toList()
                .filter { it.isUp && !it.isLoopback && !it.isVirtual }
                .sortedBy { if (isVirtualAdapterName(it.displayName.orEmpty()) || isVirtualAdapterName(it.name.orEmpty())) 1 else 0 }
        }.getOrDefault(emptyList())
        val ni = candidates.firstOrNull { n -> n.inetAddresses.toList().any { !it.isLinkLocalAddress } }
            ?: return base.copy(osName = System.getProperty("os.name") ?: base.osName)
        val addrs = ni.inetAddresses.toList()
        return base.copy(
            osName = System.getProperty("os.name") ?: base.osName,
            interfaceName = ni.name,
            mtu = runCatching { ni.mtu }.getOrDefault(0),
            hasIpv4 = if (addrs.any { it is Inet4Address && !it.isLinkLocalAddress }) YES else NO,
            hasIpv6 = if (addrs.any { it is Inet6Address && !it.isLinkLocalAddress && !it.isSiteLocalAddress && (it.address[0].toInt() and 0xE0) == 0x20 }) YES else NO,
        )
    }
}

private fun splitList(s: String): List<String> =
    s.split('\n', ',', ' ', ';').map { it.trim() }.filter { it.isNotEmpty() }

/** RFC 8484 DoH/DoH3 over the JDK HTTP client with the Windows trust store. */
class JdkDohClient(private val ssl: SSLContext) : DohClient {
    private val client: HttpClient by lazy {
        HttpClient.newBuilder()
            .sslContext(ssl)
            .version(PREFERRED)
            .followRedirects(HttpClient.Redirect.NEVER)
            .proxy(ProxySelector.of(null))
            .connectTimeout(Duration.ofSeconds(5))
            .build()
    }

    override fun post(url: String, body: ByteArray, timeoutMs: Int): DohResponse {
        val attempted = if (PREFERRED.name == "HTTP_3") EncProtocol.DOH3 else EncProtocol.DOH
        val start = System.nanoTime()
        fun rtt() = (System.nanoTime() - start) / 1000
        return try {
            val req = HttpRequest.newBuilder(URI(url))
                .timeout(Duration.ofMillis(timeoutMs.toLong()))
                .header("Content-Type", "application/dns-message")
                .header("Accept", "application/dns-message")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                .build()
            val resp = client.send(req, HttpResponse.BodyHandlers.ofByteArray())
            val proto = if (resp.version().name == "HTTP_3") EncProtocol.DOH3 else EncProtocol.DOH
            val type = resp.headers().firstValue("content-type").orElse("")
            if (resp.statusCode() == 200 && type.startsWith("application/dns-message", ignoreCase = true)) {
                val b = resp.body()
                DohResponse(1, rtt(), proto, if (b.size > Wire.MAX_BYTES) b.copyOf(Wire.MAX_BYTES) else b)
            } else {
                DohResponse(6, rtt(), proto, null)
            }
        } catch (_: HttpTimeoutException) {
            DohResponse(2, rtt(), attempted, null)
        } catch (_: ConnectException) {
            DohResponse(4, rtt(), attempted, null)
        } catch (_: IOException) {
            DohResponse(5, rtt(), attempted, null)
        } catch (_: IllegalArgumentException) {
            DohResponse(6, rtt(), attempted, null)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            DohResponse(5, rtt(), attempted, null)
        }
    }

    companion object {
        val PREFERRED: HttpClient.Version =
            runCatching { HttpClient.Version.valueOf("HTTP_3") }.getOrDefault(HttpClient.Version.HTTP_2)
    }
}

/** Freedom Network v1.0.0 outbound routing modes: Direct DPI & Custom Relay only. */
enum class WindowsRouteMode(
    val id: String,
    val titleTr: String,
    val subtitleTr: String,
    val requiresIpMasking: Boolean,
) {
    DIRECT_DPI(
        id = "direct_dpi",
        titleTr = "Doğrudan DPI",
        subtitleTr = "DoH3 Temiz DNS + Çoklu TLS/ECH Kayıt Bölme",
        requiresIpMasking = false,
    ),
    CUSTOM_RELAY(
        id = "custom_relay",
        titleTr = "Özel Röle",
        subtitleTr = "Kişisel SOCKS5 / HTTP / HTTPS Çıkış Rölesi · Fail-Closed",
        requiresIpMasking = true,
    );

    companion object {
        fun fromId(raw: String?): WindowsRouteMode {
            val clean = raw?.trim()?.lowercase(Locale.US).orEmpty()
            return when (clean) {
                "custom_relay", "relay" -> CUSTOM_RELAY
                else -> DIRECT_DPI
            }
        }
    }
}

/** Silent background rotating file logger for Windows (`%LOCALAPPDATA%/FreedomNetwork/Log/`). */
object WindowsFileLogger {
    private const val MAX_BYTES = 2L * 1024L * 1024L
    private val lock = ReentrantLock()
    private val timeFmt = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)
    }
    private val URL_CREDS_REGEX = Regex("""(?i)((?:freedom|socks5h?|socks|https?|fn-aead|aead|ss2022|wss?-e2e|wss?)://)([^/\s@:]+(?::[^/\s@]*)?)@""")
    private val KV_SECRET_REGEX = Regex("""(?i)(password|passwd|pwd|pass|token|auth_key|session_key|secret|sid)\s*([=:])\s*([^\s,;&"'}\]]+)""")

    fun sanitize(raw: String): String {
        var s = URL_CREDS_REGEX.replace(raw, "$1[REDACTED]@")
        s = KV_SECRET_REGEX.replace(s, "$1$2[REDACTED]")
        return s
    }

    fun logDir(): File = File(WindowsBrowserLauncher.appDataDir(), "Log").apply { runCatching { mkdirs() } }

    fun log(tag: String, msg: String) {
        val ts = timeFmt.get()!!.format(Date())
        val line = "[$ts] [$tag] ${sanitize(msg)}\n".toByteArray(Charsets.UTF_8)
        lock.lock()
        try {
            val f = File(logDir(), "Debug_Log.txt")
            if (f.exists() && f.length() + line.size > MAX_BYTES) {
                val bak = File(logDir(), "Debug_Log.txt.1")
                if (bak.exists()) bak.delete()
                f.renameTo(bak)
            }
            java.io.FileOutputStream(f, true).use { it.write(line) }
        } catch (_: Throwable) {
        } finally {
            lock.unlock()
        }
    }
}

/** Isolated Chromium Launcher for Chrome / Edge / Brave on Windows. */
object WindowsBrowserLauncher {
    data class BrowserInstall(val name: String, val exePath: String)

    fun appDataDir(): File {
        val localAppData = System.getenv("LOCALAPPDATA")?.takeIf { it.isNotBlank() }
        val base = if (localAppData != null) File(localAppData) else File(System.getProperty("java.io.tmpdir"), "freedom-network")
        return File(base, "FreedomNetwork").apply { runCatching { mkdirs() } }
    }

    fun defaultProfileDir(): File = File(appDataDir(), "BrowserProfile").apply { runCatching { mkdirs() } }

    fun detectBrowsers(): List<BrowserInstall> {
        val pf = System.getenv("ProgramFiles")?.takeIf { it.isNotBlank() } ?: "C:\\Program Files"
        val pf86 = System.getenv("ProgramFiles(x86)")?.takeIf { it.isNotBlank() } ?: "C:\\Program Files (x86)"
        val local = System.getenv("LOCALAPPDATA")?.takeIf { it.isNotBlank() } ?: ""
        val candidates = listOf(
            "Google Chrome" to listOf(
                "$pf\\Google\\Chrome\\Application\\chrome.exe",
                "$pf86\\Google\\Chrome\\Application\\chrome.exe",
                "$local\\Google\\Chrome\\Application\\chrome.exe",
            ),
            "Microsoft Edge" to listOf(
                "$pf86\\Microsoft\\Edge\\Application\\msedge.exe",
                "$pf\\Microsoft\\Edge\\Application\\msedge.exe",
            ),
            "Brave" to listOf(
                "$pf\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
                "$pf86\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
                "$local\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
            ),
        )
        val found = ArrayList<BrowserInstall>()
        for ((name, paths) in candidates) {
            val hit = paths.firstOrNull { p -> p.isNotBlank() && File(p).let { it.exists() && it.isFile } }
            if (hit != null) found.add(BrowserInstall(name, hit))
        }
        return found
    }

    fun prepareProfilePreferences(profileRoot: File = defaultProfileDir()): File {
        val defDir = File(profileRoot, "Default").apply { mkdirs() }
        val prefFile = File(defDir, "Preferences")
        val json = """
            {
              "webrtc": {
                "ip_handling_policy": "disable_non_proxied_udp",
                "multiple_routes_enabled": false,
                "nonproxied_udp_enabled": false
              },
              "async_dns": {
                "enabled": false
              },
              "dns_over_https": {
                "mode": "off"
              }
            }
        """.trimIndent()
        prefFile.writeText(json, Charsets.UTF_8)
        return prefFile
    }

    fun buildLaunchArgs(
        exePath: String,
        proxyPort: Int,
        initialUrl: String = "",
        profileRoot: File = defaultProfileDir(),
    ): List<String> {
        val args = ArrayList<String>(12)
        args.add(exePath)
        args.add("--user-data-dir=${profileRoot.absolutePath}")
        args.add("--proxy-server=http://127.0.0.1:$proxyPort")
        args.add("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")
        args.add("--disable-quic")
        args.add("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
        args.add("--disable-features=AsyncDns,UseDnsHttpsSvcb")
        args.add("--no-first-run")
        args.add("--no-default-browser-check")
        if (initialUrl.isNotBlank()) args.add(initialUrl.trim())
        return args
    }

    /**
     * Launches an isolated Chromium browser (Chrome / Edge / Brave) pre-configured with
     * `--proxy-server=http://127.0.0.1:<port>`, `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`,
     * `--disable-quic`, and WebRTC non-proxied UDP disabled. Works with zero admin rights even if
     * Group Policy (GPO) blocks HKCU `Internet Settings` writes!
     */
    fun launchWithProxy(proxyPort: Int, initialUrl: String = ""): Pair<Boolean, String> {
        if (proxyPort !in 1..65535) return false to "Geçersiz yerel proxy portu"
        val browser = detectBrowsers().firstOrNull()
            ?: return false to "Chrome, Edge veya Brave bulunamadı"
        return runCatching {
            prepareProfilePreferences()
            val args = buildLaunchArgs(browser.exePath, proxyPort, initialUrl)
            ProcessBuilder(args).start()
            WindowsFileLogger.log("BrowserLauncher", "İzole tarayıcı başlatıldı: ${browser.name} (127.0.0.1:$proxyPort)")
            true to "${browser.name} proxy ile açıldı (127.0.0.1:$proxyPort)"
        }.getOrElse { e ->
            false to "Tarayıcı başlatılamadı: ${e.message}"
        }
    }
}

/**
 * Windows 10/11 Local Proxy Engine (HTTP / HTTPS CONNECT / SOCKS5):
 * 1. `DIRECT_DPI`: Poison-filtered DoH3 + Happy Eyeballs + multi-record TLS SNI/ECH fragmentation + Rust Adblock.
 * 2. `CUSTOM_RELAY`: Zero local DNS/DoH lookup `aead://` / `wss-e2e://` / `socks5://` / `http://` / `https://` exit relay (Strict Fail-Closed).
 */
class WindowsNextGenProxy(
    private val port: Int = 0,
    routeMode: WindowsRouteMode = WindowsRouteMode.DIRECT_DPI,
    @Volatile private var customRelayUri: String = "",
    @Volatile private var blockTrackers: Boolean = true,
    @Volatile private var stripUrlParams: Boolean = true,
    @Volatile private var blockQuicAndLeaks: Boolean = false,
    private val dohEndpoints: List<String> = TunDefaults.DEFAULT_DOH_ENDPOINTS,
    private val upstreamDnsServers: List<String> = TunDefaults.DEFAULT_DNS_SERVERS,
    private val dohClient: DohClient? = null,
    private val onRouteUpdated: ((String, Boolean) -> Unit)? = null,
    private val forceDirectForLoopback: Boolean = true,
    private val allowLoopbackDns: Boolean = false,
    private val preferredDesyncMode: Int = DesyncMode.REALITY_VISION,
    private val relayRecoveryIntervalMs: Long = 6_000L,
    @Volatile private var allowLocalDnsFallbackOnDohBlock: Boolean = false,
    private val wssSslFactory: SSLSocketFactory? = null,
) : AutoCloseable {
    private interface UpstreamChannel : Closeable {
        val inputStream: InputStream
        val outputStream: OutputStream
        fun setSoTimeout(ms: Int)
        fun shutdownOutput()
        fun sendUrgentData(byte: Int)
    }

    private class TcpSocketChannel(val sock: Socket) : UpstreamChannel {
        override val inputStream: InputStream get() = sock.inputStream
        override val outputStream: OutputStream get() = sock.outputStream
        override fun setSoTimeout(ms: Int) { sock.soTimeout = ms }
        override fun shutdownOutput() { runCatching { sock.shutdownOutput() } }
        override fun sendUrgentData(byte: Int) { runCatching { sock.sendUrgentData(byte) } }
        override fun close() { runCatching { sock.close() } }
    }

    private class AeadUpstreamChannel(
        val sock: Socket,
        val session: AeadTunnelCodec.TunnelSession,
    ) : UpstreamChannel {
        override val inputStream: InputStream get() = session.inputStream
        override val outputStream: OutputStream get() = session.outputStream
        override fun setSoTimeout(ms: Int) { sock.soTimeout = ms }
        override fun shutdownOutput() { runCatching { sock.shutdownOutput() } }
        override fun sendUrgentData(byte: Int) {}
        override fun close() {
            runCatching { session.close() }
            runCatching { sock.close() }
        }
    }

    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private var internalDoh: DirectDohClient? = null
    private val rng = SecureRandom()
    private val ioPool: ExecutorService = Executors.newVirtualThreadPerTaskExecutor()

    @Volatile var activeRouteMode: WindowsRouteMode = routeMode
        private set
    val routeMode: WindowsRouteMode get() = activeRouteMode
    @Volatile private var activeRelay: ExitRelayConfig? =
        if (routeMode == WindowsRouteMode.CUSTOM_RELAY) ExitRelayConfig.parse(customRelayUri) else null
    @Volatile var failClosedBlocked: Boolean =
        (routeMode == WindowsRouteMode.CUSTOM_RELAY && activeRelay == null)
        private set
    val failClosedLocked: Boolean get() = failClosedBlocked
    val failClosedMessage: String = FAIL_CLOSED_MESSAGE
    @Volatile var routeLabel: String = when (routeMode) {
        WindowsRouteMode.DIRECT_DPI -> WindowsRouteMode.DIRECT_DPI.titleTr
        WindowsRouteMode.CUSTOM_RELAY -> activeRelay?.label() ?: FAIL_CLOSED_MESSAGE
    }
        private set
    @Volatile var isIpMasked: Boolean = (!failClosedBlocked && routeMode == WindowsRouteMode.CUSTOM_RELAY && activeRelay != null)
        private set
    @Volatile var localPort: Int = 0
        private set
    @Volatile var dnsFallbackActive: Boolean = false
        private set
    val isActive: Boolean get() = running.get() && localPort > 0

    private val dnsCache = ConcurrentHashMap<String, Pair<Long, List<InetAddress>>>()
    private val dohCooldownUntil = ConcurrentHashMap<String, Long>()
    private val dohFailStreaks = ConcurrentHashMap<String, AtomicInteger>()
    private val hostStrategyCache = ConcurrentHashMap<String, Pair<Int, Long>>()

    private fun getCachedHostStrategy(hostKey: String): Int {
        val now = System.currentTimeMillis()
        val entry = hostStrategyCache[hostKey] ?: return 0
        if (now - entry.second < 15L * 60_000L) return entry.first.coerceIn(0, 3)
        hostStrategyCache.remove(hostKey)
        return 0
    }

    private fun recordWorkingHostStrategy(hostKey: String, level: Int) {
        val now = System.currentTimeMillis()
        if (hostStrategyCache.size >= 2048) {
            hostStrategyCache.entries.removeIf { now - it.value.second >= 15L * 60_000L }
            if (hostStrategyCache.size >= 2048) hostStrategyCache.clear()
        }
        hostStrategyCache[hostKey] = level.coerceIn(0, 3) to now
    }

    val connections = AtomicLong(0L)
    val tlsSplit = AtomicLong(0L)
    val tlsAdaptiveRetries = AtomicLong(0L)
    val httpSplit = AtomicLong(0L)
    val fakeSent = AtomicLong(0L)
    val rstDropped = AtomicLong(0L)
    val visionSplice = AtomicLong(0L)
    val trackersBlocked = AtomicLong(0L)
    val paramsStripped = AtomicLong(0L)
    val leaksBlocked = AtomicLong(0L)
    val dohResolved = AtomicLong(0L)
    val poisonedDnsBlocked = AtomicLong(0L)
    val bytesUp = AtomicLong(0L)
    val bytesDown = AtomicLong(0L)

    private fun engageFailClosedLock(reason: String) {
        failClosedBlocked = true
        isIpMasked = false
        routeLabel = FAIL_CLOSED_MESSAGE
        WindowsFileLogger.log("FailClosed", "Sıkı Fail-Closed Kilit ($reason): $routeLabel")
        onRouteUpdated?.invoke(routeLabel, false)
    }

    fun switchToUnmaskedMode() {
        activeRelay = null
        activeRouteMode = WindowsRouteMode.DIRECT_DPI
        failClosedBlocked = false
        isIpMasked = false
        routeLabel = WindowsRouteMode.DIRECT_DPI.titleTr
        onRouteUpdated?.invoke(routeLabel, false)
    }

    fun updateSettings(
        customRelayUri: String? = null,
        blockTrackers: Boolean? = null,
        stripUrlParams: Boolean? = null,
        blockQuicAndLeaks: Boolean? = null,
        routeMode: WindowsRouteMode? = null,
        allowLocalDnsFallbackOnDohBlock: Boolean? = null,
    ) {
        if (blockTrackers != null) this.blockTrackers = blockTrackers
        if (stripUrlParams != null) this.stripUrlParams = stripUrlParams
        if (blockQuicAndLeaks != null) this.blockQuicAndLeaks = blockQuicAndLeaks
        if (allowLocalDnsFallbackOnDohBlock != null) {
            this.allowLocalDnsFallbackOnDohBlock = allowLocalDnsFallbackOnDohBlock
            if (!allowLocalDnsFallbackOnDohBlock) dnsFallbackActive = false
        }
        if (customRelayUri != null) this.customRelayUri = customRelayUri.trim()
        val targetMode = routeMode ?: activeRouteMode
        val modeChanged = routeMode != null && routeMode != activeRouteMode
        if (modeChanged) {
            activeRouteMode = targetMode
            if (targetMode != WindowsRouteMode.CUSTOM_RELAY) activeRelay = null
        }
        when (targetMode) {
            WindowsRouteMode.CUSTOM_RELAY -> {
                if (customRelayUri != null || modeChanged) {
                    val parsed = ExitRelayConfig.parse(this.customRelayUri)
                    this.activeRelay = parsed
                    if (parsed != null) {
                        this.failClosedBlocked = false
                        this.isIpMasked = true
                        this.routeLabel = parsed.label()
                        onRouteUpdated?.invoke(this.routeLabel, true)
                    } else {
                        engageFailClosedLock("Özel röle URI geçersiz veya boş")
                    }
                }
            }
            WindowsRouteMode.DIRECT_DPI -> {
                if (modeChanged) switchToUnmaskedMode()
            }
        }
    }

    fun statusSnapshot(): ProxyStatus = ProxyStatus(
        status = Codes.OK,
        active = isActive,
        port = localPort,
        mode = preferredDesyncMode,
        connections = connections.get(),
        tlsSplit = tlsSplit.get(),
        httpSplit = httpSplit.get(),
        fakeSent = fakeSent.get(),
        rstDropped = rstDropped.get(),
        visionSplice = visionSplice.get(),
        trackersBlocked = trackersBlocked.get(),
        paramsStripped = paramsStripped.get(),
    )

    fun start(): Int {
        if (!running.compareAndSet(false, true)) return localPort
        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port.coerceIn(0, 65535)), 128)
        serverSocket = ss
        localPort = ss.localPort
        if (dohClient == null) {
            internalDoh = DirectDohClient(sslFactory = WindowsPlatform.publicCaTrustContext.socketFactory)
        }
        when (activeRouteMode) {
            WindowsRouteMode.CUSTOM_RELAY -> {
                if (activeRelay == null) {
                    engageFailClosedLock("Özel röle yapılandırılmamış")
                } else {
                    failClosedBlocked = false
                    onRouteUpdated?.invoke(routeLabel, isIpMasked)
                }
            }
            WindowsRouteMode.DIRECT_DPI -> {
                failClosedBlocked = false
                isIpMasked = false
                onRouteUpdated?.invoke(routeLabel, false)
            }
        }
        acceptThread = Thread({ acceptLoop(ss) }, "freedom-proxy-accept").apply {
            isDaemon = true
            start()
        }
        return localPort
    }

    private fun acceptLoop(ss: ServerSocket) {
        while (running.get() && !ss.isClosed) {
            val client = try { ss.accept() } catch (_: Throwable) { break }
            ioPool.execute {
                runCatching {
                    client.tcpNoDelay = true
                    client.soTimeout = 30_000
                    handleClient(client)
                }.onFailure { runCatching { client.close() } }
            }
        }
    }

    private fun isPoisonedBytes(host: String, raw: ByteArray): Boolean {
        val h = host.lowercase(Locale.US)
        val allowLocal = h == "localhost" || h.endsWith(".local") || h.endsWith(".test") || h.endsWith(".internal")
        if (raw.size == 4) {
            val b0 = raw[0].toInt() and 0xFF
            val b1 = raw[1].toInt() and 0xFF
            val b2 = raw[2].toInt() and 0xFF
            if (b0 == 195 && b1 == 175 && b2 == 254) return true
            if (b0 == 0) return true
            if (!allowLocal && (b0 == 127 || b0 == 10 || (b0 == 172 && b1 in 16..31) || (b0 == 192 && b1 == 168) || (b0 == 169 && b1 == 254) || (b0 == 100 && b1 in 64..127))) {
                return true
            }
            return false
        }
        if (raw.size == 16) {
            if (!allowLocal && raw.copyOfRange(0, 15).all { it.toInt() == 0 }) return true
            val tt = byteArrayOf(0x2a, 0x01, 0x03, 0x58, 0x40, 0x14, 0x0a, 0x00)
            if (raw.copyOfRange(0, 8).contentEquals(tt)) return true
        }
        return false
    }

    private fun buildDnsQueryA(host: String): ByteArray? {
        val labels = host.trimEnd('.').split('.').filter { it.isNotEmpty() }
        if (labels.isEmpty()) return null
        val out = ByteArrayOutputStream(64)
        out.write(rng.nextInt(256)); out.write(rng.nextInt(256))
        out.write(0x01); out.write(0x00)
        out.write(0); out.write(1)
        out.write(0); out.write(0); out.write(0); out.write(0); out.write(0); out.write(0)
        for (l in labels) {
            val lb = l.toByteArray(Charsets.US_ASCII)
            if (lb.size > 63) return null
            out.write(lb.size); out.write(lb)
        }
        out.write(0); out.write(0); out.write(1); out.write(0); out.write(1)
        return out.toByteArray()
    }

    private fun parseDohReply(lower: String, body: ByteArray): Pair<List<InetAddress>, Long>? {
        val rawAddrs = IpPackets.dnsAnswerAddresses(body).orEmpty()
        val loopbackOverride = allowLoopbackDns && dohClient != null && rawAddrs.isNotEmpty() && rawAddrs.all { raw ->
            (raw.size == 4 && (raw[0].toInt() and 0xFF) == 127) ||
                (raw.size == 16 && runCatching { InetAddress.getByAddress(raw).isLoopbackAddress }.getOrDefault(false))
        }
        if (!loopbackOverride && IpPackets.containsPoisonedDns(body)) {
            poisonedDnsBlocked.incrementAndGet()
            return null
        }
        val out = ArrayList<InetAddress>(rawAddrs.size)
        for (raw in rawAddrs) {
            if (loopbackOverride || !isPoisonedBytes(lower, raw)) {
                runCatching { out.add(InetAddress.getByAddress(raw)) }
            }
        }
        if (out.isEmpty()) return null
        val ttl = (IpPackets.dnsMinTtl(body) ?: 60L).coerceIn(30L, 600L)
        return out.sortedBy { if (it is Inet4Address) 0 else 1 } to ttl
    }

    private fun resolveTargetIps(host: String): List<InetAddress> {
        val literalV4 = IpPackets.parseIpLiteral(host)
        if (literalV4 != null) return listOf(InetAddress.getByAddress(IpPackets.ipToBytes(literalV4)))
        if (host.contains(':')) return listOf(InetAddress.getByName(host))

        val lower = host.lowercase(Locale.US)
        if (lower == "localhost" || lower.endsWith(".local") || lower.endsWith(".test")) {
            return runCatching { InetAddress.getAllByName(host).toList() }.getOrDefault(emptyList())
        }

        val now = System.currentTimeMillis()
        dnsCache[lower]?.let { (exp, addrs) -> if (now < exp && addrs.isNotEmpty()) return addrs }

        val query = buildDnsQueryA(lower)
        val client = dohClient ?: internalDoh
        if (query != null && client != null && dohEndpoints.isNotEmpty()) {
            val activeEps = dohEndpoints.filter { ep ->
                val until = dohCooldownUntil[ep] ?: 0L
                now >= until
            }
            val winner = if (activeEps.isEmpty()) {
                null
            } else if (activeEps.size == 1) {
                val ep = activeEps[0]
                val r = runCatching { client.post(ep, query, 2400) }.getOrNull()
                val parsed = if (r != null && r.transport == 1 && r.body != null) parseDohReply(lower, r.body) else null
                if (parsed != null) {
                    dohFailStreaks[ep]?.set(0)
                } else if (dohFailStreaks.computeIfAbsent(ep) { AtomicInteger(0) }.incrementAndGet() >= 2) {
                    dohCooldownUntil[ep] = now + 90_000L
                }
                parsed
            } else {
                // Race all non-cooled-down DoH endpoints in parallel via virtual threads; first clean non-poisoned answer wins.
                val resultRef = AtomicReference<Pair<List<InetAddress>, Long>?>(null)
                val finished = AtomicInteger(0)
                val done = CountDownLatch(1)
                val total = activeEps.size
                for (ep in activeEps) {
                    ioPool.execute {
                        try {
                            if (resultRef.get() != null) return@execute
                            val r = runCatching { client.post(ep, query, 2200) }.getOrNull()
                            if (r != null && r.transport == 1 && r.body != null) {
                                val parsed = parseDohReply(lower, r.body)
                                if (parsed != null) {
                                    dohFailStreaks[ep]?.set(0)
                                    if (resultRef.compareAndSet(null, parsed)) done.countDown()
                                    return@execute
                                }
                            }
                            if (dohFailStreaks.computeIfAbsent(ep) { AtomicInteger(0) }.incrementAndGet() >= 2) {
                                dohCooldownUntil[ep] = System.currentTimeMillis() + 90_000L
                            }
                        } finally {
                            if (finished.incrementAndGet() >= total) done.countDown()
                        }
                    }
                }
                runCatching { done.await(2400, TimeUnit.MILLISECONDS) }
                resultRef.get()
            }
            if (winner != null) {
                dnsFallbackActive = false
                dohResolved.incrementAndGet()
                dnsCache[lower] = (now + winner.second * 1000L) to winner.first
                return winner.first
            }
            if (activeRouteMode == WindowsRouteMode.DIRECT_DPI && !allowLocalDnsFallbackOnDohBlock) {
                // Strict DNS shield enabled: never silently fall back to ISP system DNS when DoH fails.
                return emptyList()
            }
        }
        val sys = runCatching {
            InetAddress.getAllByName(host).filter { !isPoisonedBytes(lower, it.address) }
        }.getOrDefault(emptyList()).sortedBy { if (it is Inet4Address) 0 else 1 }
        if (sys.isNotEmpty()) {
            if (activeRouteMode == WindowsRouteMode.DIRECT_DPI && dohEndpoints.isNotEmpty()) {
                dnsFallbackActive = true
            }
            dnsCache[lower] = (now + 30_000L) to sys
        }
        return sys
    }

    private fun isLiteralLoopback(host: String): Boolean {
        val h = host.lowercase(Locale.US).trim('[', ']')
        if (h == "127.0.0.1" || h == "localhost" || h == "::1") return true
        val v4 = IpPackets.parseIpLiteral(h)
        if (v4 != null) return ((v4 ushr 24) and 0xFF) == 127
        return false
    }

    private fun isLoopbackDest(host: String, addrs: List<InetAddress>): Boolean =
        isLiteralLoopback(host) || addrs.any { it.isLoopbackAddress }

    /** Relay-level failure (resolve / TCP connect / TLS / SOCKS5 negotiation) — triggers the fail-closed lock. */
    private class RelayUnreachableException(msg: String, cause: Throwable? = null) : IOException(msg, cause)

    private val relayProbeRunning = AtomicBoolean(false)

    /**
     * Resolves the relay endpoint itself. Literal IPs / loopback / `.local` / `.test` are used as-is;
     * real hostnames go through encrypted DoH first with poisoned answers filtered (never the raw
     * ISP resolver as first choice), so a DNS-poisoned relay hostname can't be hijacked.
     */
    private fun resolveRelayAddress(relay: ExitRelayConfig): InetAddress {
        val h = relay.host.trim().trim('[', ']')
        if (h.isEmpty()) throw IOException("Özel röle adresi boş")
        val ips = resolveTargetIps(h)
        return ips.firstOrNull { it is Inet4Address } ?: ips.firstOrNull()
            ?: throw IOException("Özel röle adresi çözümlenemedi")
    }

    private fun socks5Negotiate(inp: InputStream, out: OutputStream, relay: ExitRelayConfig) {
        val hasAuth = relay.username.isNotEmpty() || relay.password.isNotEmpty()
        out.write(if (hasAuth) byteArrayOf(0x05, 0x02, 0x00, 0x02) else byteArrayOf(0x05, 0x01, 0x00))
        out.flush()
        val choice = readExact(inp, 2)
        if (choice[0].toInt() != 0x05) throw RelayUnreachableException("SOCKS5 bad version")
        if ((choice[1].toInt() and 0xFF) == 0x02) {
            val u = relay.username.toByteArray(Charsets.UTF_8).take(255).toByteArray()
            val p = relay.password.toByteArray(Charsets.UTF_8).take(255).toByteArray()
            val auth = ByteArray(3 + u.size + p.size)
            auth[0] = 0x01; auth[1] = u.size.toByte()
            System.arraycopy(u, 0, auth, 2, u.size)
            auth[2 + u.size] = p.size.toByte()
            System.arraycopy(p, 0, auth, 3 + u.size, p.size)
            out.write(auth); out.flush()
            val ar = readExact(inp, 2)
            if (ar[1].toInt() != 0) throw RelayUnreachableException("SOCKS5 auth failed")
        } else if ((choice[1].toInt() and 0xFF) != 0x00) {
            throw RelayUnreachableException("SOCKS5 unsupported auth")
        }
    }

    private fun openRelayOrFailClosed(relay: ExitRelayConfig, dstHost: String, dstPort: Int): UpstreamChannel {
        try {
            return openExitRelay(relay, dstHost, dstPort)
        } catch (e: RelayUnreachableException) {
            leaksBlocked.incrementAndGet()
            if (activeRouteMode == WindowsRouteMode.CUSTOM_RELAY && activeRelay == relay) {
                engageFailClosedLock("Özel röle erişilemiyor: ${e.message}")
                scheduleRelayRecoveryProbe(relay)
            }
            throw IOException(FAIL_CLOSED_MESSAGE, e)
        }
    }

    /**
     * Throttled background recovery while CUSTOM_RELAY is fail-closed: every [relayRecoveryIntervalMs]
     * a plain TCP reachability probe is made to the relay; once it answers, the lock is cleared and
     * the UI is notified via [onRouteUpdated]. Traffic stays blocked (no direct ISP fallback) meanwhile.
     */
    private fun scheduleRelayRecoveryProbe(relay: ExitRelayConfig) {
        if (!running.get() || !relayProbeRunning.compareAndSet(false, true)) return
        val task = Runnable {
            try {
                while (running.get() && failClosedBlocked &&
                    activeRouteMode == WindowsRouteMode.CUSTOM_RELAY && activeRelay == relay
                ) {
                    try {
                        Thread.sleep(relayRecoveryIntervalMs)
                    } catch (_: InterruptedException) {
                        return@Runnable
                    }
                    if (!running.get() || activeRelay != relay || activeRouteMode != WindowsRouteMode.CUSTOM_RELAY) break
                    val reachable = runCatching {
                        val addr = resolveRelayAddress(relay)
                        Socket().use { s -> s.connect(InetSocketAddress(addr, relay.port), 3000) }
                        true
                    }.getOrDefault(false)
                    if (reachable && failClosedBlocked && activeRelay == relay) {
                        failClosedBlocked = false
                        isIpMasked = true
                        routeLabel = relay.label()
                        WindowsFileLogger.log("FailClosed", "Özel röle yeniden erişilebilir, kilit kaldırıldı: $routeLabel")
                        onRouteUpdated?.invoke(routeLabel, true)
                        break
                    }
                }
            } finally {
                relayProbeRunning.set(false)
            }
        }
        runCatching { ioPool.execute(task) }.onFailure { relayProbeRunning.set(false) }
    }

    private fun openExitRelay(relay: ExitRelayConfig, dstHost: String, dstPort: Int): UpstreamChannel {
        val relayAddr = try {
            resolveRelayAddress(relay)
        } catch (t: Throwable) {
            throw RelayUnreachableException(t.message ?: "Özel röle adresi çözümlenemedi", t)
        }
        val raw = Socket()
        try {
            val s: Socket
            try {
                raw.tcpNoDelay = true
                raw.connect(InetSocketAddress(relayAddr, relay.port), 5500)
                raw.soTimeout = 30_000
                s = when (relay.scheme) {
                    "https" -> {
                        // Strictly verify HTTPS Custom Relay against public CAs only (NEVER Windows-ROOT)
                        // so corporate SSL-MITM CAs (e.g. CN=MEB-CERT-IZM) cannot intercept relay credentials.
                        val ssl = WindowsPlatform.publicCaTrustContext.socketFactory.createSocket(raw, relay.host, relay.port, true) as SSLSocket
                        val p = ssl.sslParameters
                        p.endpointIdentificationAlgorithm = "HTTPS"
                        ssl.sslParameters = p
                        ssl.startHandshake()
                        ssl
                    }
                    "wss-e2e" -> {
                        // Dual-layer MITM-resilient WebSocket E2E:
                        // Outer TLS intentionally trusts Windows-ROOT (traverses corporate SSL-MITM like CN=MEB-CERT-IZM);
                        // outer HTTP Upgrade carries ZERO credentials — all auth, target DNS, and payload stay inside
                        // the inner ChaCha20-Poly1305 AEAD layer carried in binary WebSocket frames!
                        val factory = wssSslFactory ?: WindowsPlatform.trustContext.first.socketFactory
                        val ssl = factory.createSocket(raw, relay.host, relay.port, true) as SSLSocket
                        val p = ssl.sslParameters
                        val isIp = relay.host.all { it.isDigit() || it == '.' || it == ':' }
                        if (!isIp) p.serverNames = listOf(javax.net.ssl.SNIHostName(relay.host))
                        p.endpointIdentificationAlgorithm = "HTTPS"
                        ssl.sslParameters = p
                        ssl.startHandshake()
                        ssl
                    }
                    else -> raw
                }
                if (relay.scheme == "socks5") socks5Negotiate(s.inputStream, s.outputStream, relay)
            } catch (t: Throwable) {
                throw if (t is RelayUnreachableException) t else RelayUnreachableException(t.message ?: "Özel röle erişilemiyor", t)
            }
            if (relay.scheme == "aead" || relay.scheme == "wss-e2e") {
                val (carrierIn, carrierOut) = if (relay.scheme == "wss-e2e") {
                    try {
                        val hostHdr = if (relay.port == 443) relay.host else "${relay.host}:${relay.port}"
                        WebSocketBinaryTransport.clientUpgrade(s.inputStream, s.outputStream, hostHdr, relay.path)
                        val wsIn = WebSocketBinaryTransport.WsBinaryInputStream(s.inputStream, s.outputStream, pongMasked = true)
                        val wsOut = WebSocketBinaryTransport.WsBinaryOutputStream(s.outputStream, maskClient = true)
                        wsIn to wsOut
                    } catch (t: Throwable) {
                        throw RelayUnreachableException("WSS-E2E el sıkışma hatası: ${t.message}", t)
                    }
                } else {
                    s.inputStream to s.outputStream
                }
                val tun = try {
                    AeadTunnelCodec.clientHandshake(
                        rawIn = carrierIn,
                        rawOut = carrierOut,
                        secret = relay.relaySecret(),
                        cmd = AeadTunnelCodec.CMD_TCP_CONNECT,
                        dstHost = dstHost,
                        dstPort = dstPort,
                        onClose = { runCatching { s.close() } },
                    )
                } catch (t: Throwable) {
                    val m = t.message.orEmpty()
                    if ("rejected target" in m) throw IOException(m, t)
                    throw RelayUnreachableException("AEAD röle kimlik doğrulama/bağlantı hatası: $m", t)
                }
                return AeadUpstreamChannel(s, tun)
            }
            val inp = s.inputStream
            val out = s.outputStream
            if (relay.scheme == "socks5") {
                val hostBytes = dstHost.toByteArray(Charsets.US_ASCII).take(255).toByteArray()
                val req = ByteArray(7 + hostBytes.size)
                req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03
                req[4] = hostBytes.size.toByte()
                System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
                IpPackets.putU16(req, 5 + hostBytes.size, dstPort)
                out.write(req); out.flush()
                val rep = readExact(inp, 4)
                if (rep[1].toInt() != 0x00) throw IOException("SOCKS5 connect status=${rep[1].toInt() and 0xFF}")
                when (rep[3].toInt() and 0xFF) {
                    0x01 -> readExact(inp, 6)
                    0x04 -> readExact(inp, 18)
                    0x03 -> { val dlen = readExact(inp, 1)[0].toInt() and 0xFF; readExact(inp, dlen + 2) }
                }
            } else {
                val req = StringBuilder("CONNECT $dstHost:$dstPort HTTP/1.1\r\nHost: $dstHost:$dstPort\r\n")
                if (relay.username.isNotEmpty() || relay.password.isNotEmpty()) {
                    val token = java.util.Base64.getEncoder().encodeToString("${relay.username}:${relay.password}".toByteArray(Charsets.UTF_8))
                    req.append("Proxy-Authorization: Basic $token\r\n")
                }
                req.append("\r\n")
                out.write(req.toString().toByteArray(Charsets.US_ASCII)); out.flush()
                val statusLine = readHttpLine(inp)
                val code = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: 0
                while (readHttpLine(inp).isNotEmpty()) {}
                if (code !in 200..299) throw IOException("Relay CONNECT HTTP $code")
            }
            return TcpSocketChannel(s)
        } catch (t: Throwable) {
            runCatching { raw.close() }
            throw t
        }
    }

    private fun openDirectHappyEyeballs(addrs: List<InetAddress>, dstPort: Int, startIdx: Int = 0): UpstreamChannel {
        if (addrs.isEmpty()) throw IOException("Çözümlenen hedef adresi yok")
        val ordered = List(addrs.size) { i -> addrs[(startIdx + i) % addrs.size] }
        if (ordered.size == 1) {
            val s = Socket()
            try {
                s.tcpNoDelay = true
                s.connect(InetSocketAddress(ordered[0], dstPort), 2500)
                s.soTimeout = 30_000
                return TcpSocketChannel(s)
            } catch (e: IOException) {
                runCatching { s.close() }
                throw e
            }
        }
        // RFC 8305 staggered parallel Happy Eyeballs: candidate 0 starts immediately, others stagger by 150 ms.
        val winner = AtomicReference<Socket?>(null)
        val lastErr = AtomicReference<IOException?>(null)
        val done = CountDownLatch(1)
        val remaining = AtomicInteger(ordered.size)
        val inFlight = java.util.Collections.synchronizedList(ArrayList<Socket>(ordered.size))
        for ((idx, addr) in ordered.withIndex()) {
            ioPool.execute {
                var sock: Socket? = null
                try {
                    if (idx > 0) {
                        if (done.await(idx * 150L, TimeUnit.MILLISECONDS)) return@execute
                    }
                    if (winner.get() != null) return@execute
                    val s = Socket()
                    sock = s
                    inFlight.add(s)
                    s.tcpNoDelay = true
                    s.connect(InetSocketAddress(addr, dstPort), 2500)
                    s.soTimeout = 30_000
                    if (winner.compareAndSet(null, s)) {
                        done.countDown()
                    } else {
                        runCatching { s.close() }
                    }
                } catch (e: IOException) {
                    runCatching { sock?.close() }
                    lastErr.set(e)
                } catch (_: InterruptedException) {
                    runCatching { sock?.close() }
                } finally {
                    if (remaining.decrementAndGet() <= 0) done.countDown()
                }
            }
        }
        runCatching { done.await(3000, TimeUnit.MILLISECONDS) }
        val won = winner.get()
        synchronized(inFlight) {
            for (s in inFlight) {
                if (s !== won) runCatching { s.close() }
            }
        }
        if (won != null) return TcpSocketChannel(won)
        throw lastErr.get() ?: IOException("Hedefe bağlanılamadı")
    }

    private fun openUpstream(dstHost: String, dstPort: Int, candidateShift: Int = 0): Pair<UpstreamChannel, Boolean> {
        val literalLoopback = forceDirectForLoopback && isLiteralLoopback(dstHost)
        if (!literalLoopback) {
            if (failClosedBlocked) {
                leaksBlocked.incrementAndGet()
                throw IOException(FAIL_CLOSED_MESSAGE)
            }
            if (activeRouteMode == WindowsRouteMode.CUSTOM_RELAY) {
                val relay = activeRelay ?: run {
                    engageFailClosedLock("Özel röle URI geçersiz veya yapılandırılmamış")
                    leaksBlocked.incrementAndGet()
                    throw IOException(FAIL_CLOSED_MESSAGE)
                }
                return openRelayOrFailClosed(relay, dstHost, dstPort) to true
            }
        }
        val resolved = resolveTargetIps(dstHost)
        val isLoopback = forceDirectForLoopback && isLoopbackDest(dstHost, resolved)
        if (!isLoopback && activeRouteMode == WindowsRouteMode.CUSTOM_RELAY) {
            val relay = activeRelay ?: run {
                engageFailClosedLock("Özel röle çıkış tüneli kapalı")
                leaksBlocked.incrementAndGet()
                throw IOException(FAIL_CLOSED_MESSAGE)
            }
            return openRelayOrFailClosed(relay, dstHost, dstPort) to true
        }
        return openDirectHappyEyeballs(resolved, dstPort, candidateShift) to false
    }

    /** Offset/length of the HTTP `Host:` header value (ByeDPI split anchor for plain HTTP). */
    private fun findHttpHostSpan(payload: ByteArray): Pair<Int, Int>? {
        val text = String(payload, 0, minOf(payload.size, 2048), Charsets.ISO_8859_1)
        val h = text.indexOf("\r\nHost:", ignoreCase = true)
        if (h < 0) return null
        var start = h + 7
        while (start < text.length && text[start] == ' ') start++
        val end = text.indexOf("\r\n", start).let { if (it < 0) text.length else it }
        return if (end > start) start to (end - start) else null
    }

    private fun buildFineTlsFragments(payload: ByteArray): List<ByteArray> {
        val sni = IpPackets.findClientHelloSni(payload) ?: return IpPackets.planFirstPayload(payload, emptyList())
        val cuts = ArrayList<Int>(5)
        if (sni.first > 13) cuts.add(sni.first - 2)
        cuts.add(sni.first + 1)
        cuts.add(sni.first + maxOf(2, sni.second / 2))
        if (sni.first + sni.second - 1 < payload.size) cuts.add(sni.first + sni.second - 1)
        val tcpChunks = IpPackets.splitAt(payload, cuts)
        return IpPackets.fragmentTlsClientHelloRecords(payload, tcpChunks)
    }

    /**
     * Handshake-only pacing between first-flight fragments. Runs inside the per-connection virtual
     * thread (never on a shared event loop) so Windows/Linux TCP stacks emit each fragment as its own
     * segment instead of coalescing them; bulk traffic after the first flight is never paced.
     */
    private fun paceFirstFlight(ms: Long) {
        if (ms <= 0L) return
        try {
            Thread.sleep(ms)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    private val oobCounter = AtomicLong(0L)

    private fun nextOobByte(): Int {
        val mixed = (oobCounter.incrementAndGet() * 0x9E3779B9L) xor System.nanoTime()
        return 0x21 + (((mixed xor (mixed ushr 16)).toInt() and 0x7FFFFFFF) % 94)
    }

    private fun writePaced(up: UpstreamChannel, chunks: List<ByteArray>, paceMs: Long, oobAfterFirst: Boolean) {
        val out = up.outputStream
        for (i in chunks.indices) {
            out.write(chunks[i]); out.flush()
            if (i == chunks.lastIndex) break
            if (i == 0 && oobAfterFirst) {
                // ByeDPI --oob: 1 randomized printable-ASCII urgent byte right after fragment 0;
                // servers (SO_OOBINLINE off) drop it, stream-reassembling DPI glues it into SNI/Host.
                up.sendUrgentData(nextOobByte())
                fakeSent.incrementAndGet()
            }
            paceFirstFlight(paceMs)
        }
    }

    private fun writeDpiFirstFlight(up: UpstreamChannel, payload: ByteArray, strategyLevel: Int) {
        val isTls = payload.size >= 5 && (payload[0].toInt() and 0xFF) == 0x16 && (payload[1].toInt() and 0xFF) == 0x03
        val active = if (!isTls) mutateHttpFirstFlight(payload, strategyLevel) else payload
        when (strategyLevel) {
            0 -> {
                // Level 0: split 1 (TLS 1-byte header isolation) + paced valid multi-TLSPlaintext record split (or HTTP --mod-http Host split).
                val baseChunks = IpPackets.planFirstPayload(active, emptyList())
                val chunks = if (isTls && baseChunks.isNotEmpty() && baseChunks[0].size > 1) {
                    buildList(baseChunks.size + 1) {
                        add(byteArrayOf(baseChunks[0][0]))
                        add(baseChunks[0].copyOfRange(1, baseChunks[0].size))
                        for (i in 1 until baseChunks.size) add(baseChunks[i])
                    }
                } else {
                    baseChunks
                }
                if (isTls && chunks.size > 1) tlsSplit.incrementAndGet()
                if (!isTls && chunks.size > 1) httpSplit.incrementAndGet()
                writePaced(up, chunks, 1L, oobAfterFirst = false)
            }
            1 -> {
                // Level 1: ByeDPI --tlsrec + --oob (multi-record split + randomized urgent byte after record 0).
                val chunks = IpPackets.planFirstPayload(active, emptyList())
                if (isTls && chunks.size > 1) tlsSplit.incrementAndGet()
                if (!isTls && chunks.size > 1) httpSplit.incrementAndGet()
                writePaced(up, chunks, 1L, oobAfterFirst = chunks.size >= 2)
            }
            2 -> {
                // Level 2: ByeDPI --oob on a single record, cut in the middle of SNI / Host.
                val sni = if (isTls) IpPackets.findClientHelloSni(active) else null
                val host = if (!isTls) findHttpHostSpan(active) else null
                val anchor = sni ?: host
                val splitAt = if (anchor != null) {
                    (anchor.first + maxOf(1, anchor.second / 2)).coerceIn(1, active.size - 1)
                } else {
                    (active.size / 2).coerceIn(1, maxOf(1, active.size - 1))
                }
                if (isTls) tlsSplit.incrementAndGet() else httpSplit.incrementAndGet()
                if (active.size < 2) {
                    writePaced(up, listOf(active), 0L, oobAfterFirst = false)
                } else {
                    writePaced(
                        up,
                        listOf(active.copyOfRange(0, splitAt), active.copyOfRange(splitAt, active.size)),
                        1L,
                        oobAfterFirst = true,
                    )
                }
            }
            else -> {
                // Level 3 (hard DPI): fine multi-cut TLS record split + randomized urgent byte + 2 ms pacing.
                val chunks = if (isTls) buildFineTlsFragments(active) else IpPackets.planFirstPayload(active, emptyList())
                if (isTls && chunks.size > 1) tlsSplit.incrementAndGet()
                if (!isTls && chunks.size > 1) httpSplit.incrementAndGet()
                writePaced(up, chunks, 2L, oobAfterFirst = chunks.size >= 2)
            }
        }
    }

    private fun readCompleteFirstFlight(inp: InputStream): ByteArray {
        val acc = ByteArrayOutputStream()
        val tmp = ByteArray(4096)
        val n0 = inp.read(tmp)
        if (n0 <= 0) return ByteArray(0)
        acc.write(tmp, 0, n0)
        var cur = acc.toByteArray()
        if (cur.size >= 5 && (cur[0].toInt() and 0xFF) == 0x16 && (cur[1].toInt() and 0xFF) == 0x03) {
            val need = 5 + IpPackets.u16(cur, 3)
            while (acc.size() < need && need <= 16389) {
                val n = inp.read(tmp)
                if (n <= 0) break
                acc.write(tmp, 0, n)
            }
            cur = acc.toByteArray()
        }
        return cur
    }

    private fun bridgeBidirectional(
        clientSock: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        upstream: UpstreamChannel,
        stripAltSvc: Boolean = false,
        hostKey: String? = null,
        strategyLevel: Int = 0,
        initialDownBytes: Long = 0L,
    ) {
        clientSock.soTimeout = 90_000
        upstream.setSoTimeout(90_000)
        val startedAtMs = System.currentTimeMillis()
        var sessionDownBytes = initialDownBytes
        val upFuture = ioPool.submit {
            val buf = ByteArray(16384)
            try {
                while (running.get()) {
                    val n = clientIn.read(buf)
                    if (n < 0) break
                    bytesUp.addAndGet(n.toLong())
                    upstream.outputStream.write(buf, 0, n)
                    upstream.outputStream.flush()
                }
            } catch (_: Throwable) {
            } finally {
                upstream.shutdownOutput()
            }
        }
        val buf = ByteArray(16384)
        var firstDownChunk = true
        try {
            while (running.get()) {
                val n = upstream.inputStream.read(buf)
                if (n < 0) break
                if (firstDownChunk) {
                    firstDownChunk = false
                    if (stripAltSvc && blockQuicAndLeaks) {
                        val (cleanResp, changed) = IpPackets.stripPlainHttpAltSvc(buf.copyOf(n))
                        if (changed) {
                            leaksBlocked.incrementAndGet()
                            sessionDownBytes += cleanResp.size.toLong()
                            bytesDown.addAndGet(cleanResp.size.toLong())
                            clientOut.write(cleanResp)
                            clientOut.flush()
                            continue
                        }
                    }
                }
                sessionDownBytes += n.toLong()
                bytesDown.addAndGet(n.toLong())
                clientOut.write(buf, 0, n)
                clientOut.flush()
            }
        } catch (t: Throwable) {
            // --auto-mode=1 post-handshake delayed DPI RST/drop detector:
            // If upstream resets within 3 s after transferring < 20 KiB, pre-escalate hostKey for next flow.
            if (hostKey != null && strategyLevel < 3 && t is IOException && t !is SocketTimeoutException) {
                val elapsedMs = System.currentTimeMillis() - startedAtMs
                if (elapsedMs <= 3_000L && sessionDownBytes < 20_480L) {
                    val nextLevel = (strategyLevel + 1).coerceAtMost(3)
                    recordWorkingHostStrategy(hostKey, nextLevel)
                    rstDropped.incrementAndGet()
                    WindowsFileLogger.log("DpiLadder", "$hostKey el sıkışma sonrası RST (${sessionDownBytes}B, ${elapsedMs}ms) -> seviye $nextLevel")
                }
            }
        } finally {
            runCatching { clientSock.shutdownOutput() }
            runCatching { upstream.close() }
            runCatching { upFuture.get(1500, TimeUnit.MILLISECONDS) }
        }
    }

    private fun tunnelWithDpiRetry(
        clientSock: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        dstHost: String,
        dstPort: Int,
        sendSuccessBanner: () -> Unit,
    ) {
        val hostKey = dstHost.lowercase(Locale.US)
        val cachedLevel = getCachedHostStrategy(hostKey)
        val (firstUp, masked) = openUpstream(dstHost, dstPort, 0)
        if (masked) {
            firstUp.use {
                sendSuccessBanner()
                bridgeBidirectional(clientSock, clientIn, clientOut, firstUp)
            }
            return
        }
        sendSuccessBanner()
        val firstFlight = readCompleteFirstFlight(clientIn)
        if (firstFlight.isEmpty()) {
            firstUp.close()
            return
        }
        var currentUp: UpstreamChannel? = firstUp
        for (strat in cachedLevel..3) {
            val attempt = strat - cachedLevel
            val up = currentUp ?: runCatching { openUpstream(dstHost, dstPort, attempt).first }.getOrNull() ?: return
            currentUp = null
            try {
                writeDpiFirstFlight(up, firstFlight, strat)
                up.setSoTimeout(if (strat < 3) FIRST_RESPONSE_TIMEOUT_MS else LAST_LEVEL_TIMEOUT_MS)
                val firstResp = ByteArray(16384)
                val n = try {
                    up.inputStream.read(firstResp)
                } catch (e: IOException) {
                    if (strat < 3) -2 else throw e
                }
                if (n > 0 && strat < 3 && isDpiBlockedFirstResponse(firstFlight, firstResp, n)) {
                    // Forged TLS Alert / block-page redirect injected by ISP DPI: drop it silently,
                    // never cache this level and escalate transparently.
                    up.close()
                    tlsAdaptiveRetries.incrementAndGet()
                    rstDropped.incrementAndGet()
                    WindowsFileLogger.log("DpiLadder", "$hostKey seviye $strat DPI yanıtı reddedildi -> seviye ${strat + 1}")
                    continue
                }
                if (n > 0) {
                    if (strat > 0) recordWorkingHostStrategy(hostKey, strat)
                    bytesDown.addAndGet(n.toLong())
                    clientOut.write(firstResp, 0, n)
                    clientOut.flush()
                    try {
                        bridgeBidirectional(
                            clientSock,
                            clientIn,
                            clientOut,
                            up,
                            hostKey = hostKey,
                            strategyLevel = strat,
                            initialDownBytes = n.toLong(),
                        )
                    } finally {
                        up.close()
                    }
                    return
                } else if (n == -1 && strat == 3) {
                    up.close()
                    return
                } else {
                    up.close()
                    if (strat < 3) {
                        tlsAdaptiveRetries.incrementAndGet()
                        rstDropped.incrementAndGet()
                        continue
                    }
                    return
                }
            } catch (t: Throwable) {
                up.close()
                if (strat < 3) {
                    tlsAdaptiveRetries.incrementAndGet()
                    if (t is IOException && t !is SocketTimeoutException) rstDropped.incrementAndGet()
                    continue
                }
                throw t
            }
        }
    }

    private fun readHttpLine(input: InputStream): String = IpPackets.readBoundedHttpLine(input, 8192)

    private fun readExact(input: InputStream, n: Int): ByteArray {
        val out = ByteArray(n)
        var got = 0
        while (got < n) {
            val k = input.read(out, got, n - got)
            if (k < 0) throw IOException("EOF")
            got += k
        }
        return out
    }

    private fun isBlockedDestination(host: String, port: Int): String? {
        // WebRTC/STUN leak blocking applies ONLY in CUSTOM_RELAY mode when enabled.
        if (activeRouteMode == WindowsRouteMode.CUSTOM_RELAY && blockQuicAndLeaks && IpPackets.isLeakRiskTcpPort(port)) {
            return "STUN/IP-Discovery"
        }
        if (blockTrackers && AdblockEngine.checkDomain(host).blocked) {
            return "Tracker/Telemetry"
        }
        return null
    }

    private fun handleClient(clientSock: Socket) {
        connections.incrementAndGet()
        clientSock.use { sock ->
            val pb = PushbackInputStream(BufferedInputStream(sock.inputStream, 16384), 16)
            val out = BufferedOutputStream(sock.outputStream)
            val b0 = pb.read()
            if (b0 < 0) return
            pb.unread(b0)
            if (b0 == 0x05) handleSocks5(sock, pb, out) else handleHttp(sock, pb, out)
        }
    }

    private fun handleSocks5(sock: Socket, inp: InputStream, out: OutputStream) {
        val hdr = readExact(inp, 2)
        if (hdr[0].toInt() != 0x05) return
        val nMethods = hdr[1].toInt() and 0xFF
        if (nMethods > 0) readExact(inp, nMethods)
        out.write(byteArrayOf(0x05, 0x00)); out.flush()

        val req = readExact(inp, 4)
        if (req[0].toInt() != 0x05) return
        val cmd = req[1].toInt() and 0xFF
        val atyp = req[3].toInt() and 0xFF
        val dstHost = when (atyp) {
            0x01 -> {
                val b = readExact(inp, 4)
                "${b[0].toInt() and 0xFF}.${b[1].toInt() and 0xFF}.${b[2].toInt() and 0xFF}.${b[3].toInt() and 0xFF}"
            }
            0x03 -> {
                val len = readExact(inp, 1)[0].toInt() and 0xFF
                String(readExact(inp, len), Charsets.US_ASCII)
            }
            0x04 -> InetAddress.getByAddress(readExact(inp, 16)).hostAddress
            else -> return
        }
        val portBytes = readExact(inp, 2)
        val dstPort = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)

        if (cmd == 0x03) {
            val relay = activeRelay
            if (activeRouteMode == WindowsRouteMode.CUSTOM_RELAY && relay != null && relay.scheme == "socks5" &&
                !blockQuicAndLeaks && !failClosedBlocked
            ) {
                handleSocks5UdpAssociate(sock, inp, out, relay)
                return
            }
            if (blockQuicAndLeaks || failClosedBlocked || activeRouteMode == WindowsRouteMode.CUSTOM_RELAY) {
                leaksBlocked.incrementAndGet()
            }
            out.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); out.flush()
            return
        }
        if (cmd != 0x01) {
            out.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); out.flush()
            return
        }
        val blocked = isBlockedDestination(dstHost, dstPort)
        if (blocked != null) {
            if (blocked == "Tracker/Telemetry") trackersBlocked.incrementAndGet() else leaksBlocked.incrementAndGet()
            out.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); out.flush()
            return
        }
        tunnelWithDpiRetry(sock, inp, out, dstHost, dstPort) {
            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
        }
    }

    /** Parses `DST.ADDR`/`DST.PORT` from an RFC 1928 §7 UDP request header; returns `(host, port, headerLen)`. */
    private fun parseSocks5UdpHeader(buf: ByteArray, len: Int): Triple<String, Int, Int>? {
        if (len < 10 || buf[0].toInt() != 0 || buf[1].toInt() != 0) return null
        if (buf[2].toInt() != 0) return null // fragmentation unsupported -> drop (RFC 1928 §7)
        return when (buf[3].toInt() and 0xFF) {
            0x01 -> {
                val host = "${buf[4].toInt() and 0xFF}.${buf[5].toInt() and 0xFF}.${buf[6].toInt() and 0xFF}.${buf[7].toInt() and 0xFF}"
                Triple(host, IpPackets.u16(buf, 8), 10)
            }
            0x03 -> {
                val dl = buf[4].toInt() and 0xFF
                if (len < 7 + dl) return null
                Triple(String(buf, 5, dl, Charsets.US_ASCII), IpPackets.u16(buf, 5 + dl), 7 + dl)
            }
            0x04 -> {
                if (len < 22) return null
                Triple(InetAddress.getByAddress(buf.copyOfRange(4, 20)).hostAddress, IpPackets.u16(buf, 20), 22)
            }
            else -> null
        }
    }

    private fun handleSocks5UdpAssociate(clientSock: Socket, inp: InputStream, out: OutputStream, relay: ExitRelayConfig) {
        val failReply = byteArrayOf(0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0)
        val ctrl = Socket()
        val relayUdp: InetSocketAddress
        try {
            val relayAddr = try {
                resolveRelayAddress(relay)
            } catch (t: Throwable) {
                throw RelayUnreachableException("Özel röle adresi çözümlenemedi", t)
            }
            try {
                ctrl.tcpNoDelay = true
                ctrl.connect(InetSocketAddress(relayAddr, relay.port), 5500)
                ctrl.soTimeout = 8000
                socks5Negotiate(ctrl.inputStream, ctrl.outputStream, relay)
            } catch (t: Throwable) {
                throw if (t is RelayUnreachableException) t else RelayUnreachableException("Özel röle erişilemiyor", t)
            }
            val cin = ctrl.inputStream
            ctrl.outputStream.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            ctrl.outputStream.flush()
            val rep = readExact(cin, 4)
            if (rep[1].toInt() != 0x00) throw IOException("SOCKS5 UDP ASSOCIATE status=${rep[1].toInt() and 0xFF}")
            val bndAddr: InetAddress = when (rep[3].toInt() and 0xFF) {
                0x01 -> InetAddress.getByAddress(readExact(cin, 4))
                0x04 -> InetAddress.getByAddress(readExact(cin, 16))
                0x03 -> {
                    val dl = readExact(cin, 1)[0].toInt() and 0xFF
                    val name = String(readExact(cin, dl), Charsets.US_ASCII)
                    IpPackets.parseIpLiteral(name)?.let { InetAddress.getByAddress(IpPackets.ipToBytes(it)) } ?: relayAddr
                }
                else -> throw IOException("SOCKS5 UDP ASSOCIATE bad ATYP")
            }
            val bndPort = IpPackets.u16(readExact(cin, 2), 0)
            if (bndPort == 0) throw IOException("SOCKS5 UDP ASSOCIATE BND.PORT=0")
            // RFC 1928: an unspecified BND.ADDR means "same host as the TCP control connection".
            relayUdp = InetSocketAddress(if (bndAddr.isAnyLocalAddress) relayAddr else bndAddr, bndPort)
            ctrl.soTimeout = 0
        } catch (t: Throwable) {
            runCatching { ctrl.close() }
            if (t is RelayUnreachableException) {
                engageFailClosedLock("Özel röle erişilemiyor (UDP)")
                scheduleRelayRecoveryProbe(relay)
            }
            leaksBlocked.incrementAndGet()
            runCatching { out.write(failReply); out.flush() }
            return
        }

        val local = DatagramSocket(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
        val upstream = DatagramSocket()
        val closed = AtomicBoolean(false)
        val clientUdp = AtomicReference<java.net.SocketAddress?>(null)
        fun shutdownAll() {
            if (!closed.compareAndSet(false, true)) return
            runCatching { local.close() }
            runCatching { upstream.close() }
            runCatching { ctrl.close() }
            runCatching { clientSock.close() }
        }
        try {
            val lp = local.localPort
            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, (lp ushr 8).toByte(), (lp and 0xFF).toByte()))
            out.flush()
            clientSock.soTimeout = 0
            WindowsFileLogger.log("Socks5Udp", "UDP ASSOCIATE -> ${relay.label()} (yerel 127.0.0.1:$lp)")

            // client -> relay (datagrams are already SOCKS5 UDP-encapsulated; forwarded unchanged)
            ioPool.execute {
                val buf = ByteArray(65535)
                val pkt = DatagramPacket(buf, buf.size)
                try {
                    while (!closed.get()) {
                        pkt.setData(buf, 0, buf.size)
                        local.receive(pkt)
                        val src = pkt.socketAddress as? InetSocketAddress ?: continue
                        if (!src.address.isLoopbackAddress) continue
                        val hdr = parseSocks5UdpHeader(buf, pkt.length) ?: continue
                        if (isBlockedDestination(hdr.first, hdr.second) != null) {
                            trackersBlocked.incrementAndGet()
                            continue
                        }
                        clientUdp.set(src)
                        bytesUp.addAndGet((pkt.length - hdr.third).toLong().coerceAtLeast(0L))
                        upstream.send(DatagramPacket(buf, 0, pkt.length, relayUdp))
                    }
                } catch (_: Throwable) {
                } finally {
                    shutdownAll()
                }
            }
            // relay -> client
            ioPool.execute {
                val buf = ByteArray(65535)
                val pkt = DatagramPacket(buf, buf.size)
                try {
                    while (!closed.get()) {
                        pkt.setData(buf, 0, buf.size)
                        upstream.receive(pkt)
                        val src = pkt.socketAddress as? InetSocketAddress ?: continue
                        if (src.address != relayUdp.address || src.port != relayUdp.port) continue
                        val dst = clientUdp.get() ?: continue
                        bytesDown.addAndGet(pkt.length.toLong())
                        local.send(DatagramPacket(buf, 0, pkt.length, dst))
                    }
                } catch (_: Throwable) {
                } finally {
                    shutdownAll()
                }
            }
            // Upstream control connection lifetime watcher.
            ioPool.execute {
                try {
                    val sink = ByteArray(256)
                    while (!closed.get() && ctrl.inputStream.read(sink) >= 0) {}
                } catch (_: Throwable) {
                } finally {
                    shutdownAll()
                }
            }
            // Client control connection: association ends when the client closes it (RFC 1928 §6).
            val sink = ByteArray(256)
            while (!closed.get() && running.get() && inp.read(sink) >= 0) {}
        } catch (_: Throwable) {
        } finally {
            shutdownAll()
        }
    }

    private fun parseHostPort(raw: String, defaultPort: Int): Pair<String, Int>? {
        val t = raw.trim()
        if (t.isEmpty()) return null
        if (t.startsWith("[")) {
            val end = t.indexOf(']')
            if (end <= 1) return null
            val h = t.substring(1, end)
            val p = if (end + 1 < t.length && t[end + 1] == ':') t.substring(end + 2).toIntOrNull() ?: defaultPort else defaultPort
            return h to p
        }
        val colon = t.lastIndexOf(':')
        return if (colon > 0 && colon == t.indexOf(':')) {
            t.substring(0, colon) to (t.substring(colon + 1).toIntOrNull() ?: defaultPort)
        } else t to defaultPort
    }

    private fun handleHttp(sock: Socket, inp: InputStream, out: OutputStream) {
        val reqLine = readHttpLine(inp)
        val parts = reqLine.split(' ')
        if (parts.size < 3) return
        val method = parts[0].uppercase(Locale.US)
        val target = parts[1]
        val version = parts[2]
        val headerLines = ArrayList<String>()
        var hostHeader = ""
        while (true) {
            val line = readHttpLine(inp)
            if (line.isEmpty()) break
            if (line.startsWith("Host:", ignoreCase = true)) hostHeader = line.substring(5).trim()
            if (!line.startsWith("Proxy-Connection:", ignoreCase = true) &&
                !line.startsWith("Proxy-Authorization:", ignoreCase = true)
            ) {
                headerLines.add(line)
            }
        }
        if (method == "CONNECT") {
            val (dstHost, dstPort) = parseHostPort(target, 443) ?: return
            val blocked = isBlockedDestination(dstHost, dstPort)
            if (blocked != null) {
                if (blocked == "Tracker/Telemetry") trackersBlocked.incrementAndGet() else leaksBlocked.incrementAndGet()
                out.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".toByteArray(Charsets.US_ASCII))
                out.flush()
                return
            }
            var bannerSent = false
            try {
                tunnelWithDpiRetry(sock, inp, out, dstHost, dstPort) {
                    bannerSent = true
                    out.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    out.flush()
                }
            } catch (_: IOException) {
                if (!bannerSent) {
                    runCatching {
                        out.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".toByteArray(Charsets.US_ASCII))
                        out.flush()
                    }
                }
            }
            return
        }

        var relPath = target
        var dstHost = ""
        var dstPort = 80
        if (target.startsWith("http://", ignoreCase = true)) {
            val uri = runCatching { URI(target) }.getOrNull() ?: return
            dstHost = uri.host ?: return
            dstPort = if (uri.port > 0) uri.port else 80
            val p = uri.rawPath.orEmpty().ifEmpty { "/" }
            val q = uri.rawQuery?.let { "?$it" }.orEmpty()
            relPath = "$p$q"
        } else {
            val hp = parseHostPort(hostHeader, 80) ?: return
            dstHost = hp.first
            dstPort = hp.second
        }
        val blocked = isBlockedDestination(dstHost, dstPort)
        if (blocked != null) {
            if (blocked == "Tracker/Telemetry") trackersBlocked.incrementAndGet() else leaksBlocked.incrementAndGet()
            out.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".toByteArray(Charsets.US_ASCII))
            out.flush()
            return
        }
        val rawHttp = StringBuilder("$method $relPath $version\r\n")
        for (h in headerLines) rawHttp.append(h).append("\r\n")
        rawHttp.append("\r\n")
        val rawBytes = rawHttp.toString().toByteArray(Charsets.ISO_8859_1)
        val cleanRes = IpPackets.sanitizePlainHttpHeadersDetailed(
            rawBytes,
            stripTrackingParams = stripUrlParams,
        )
        if (cleanRes.leakBlocked) leaksBlocked.incrementAndGet()
        if (cleanRes.paramsStripped) paramsStripped.incrementAndGet()
        val clean = cleanRes.bytes
        val (up, masked) = openUpstream(dstHost, dstPort, 0)
        up.use {
            if (masked) {
                up.outputStream.write(clean)
                up.outputStream.flush()
            } else {
                writeDpiFirstFlight(up, clean, getCachedHostStrategy(dstHost.lowercase(Locale.US)))
            }
            bridgeBidirectional(sock, inp, out, up, stripAltSvc = true)
        }
    }

    override fun close() {
        if (!running.compareAndSet(true, false)) return
        localPort = 0
        runCatching { serverSocket?.close() }
        runCatching { internalDoh?.close() }
        runCatching { acceptThread?.interrupt() }
        ioPool.shutdownNow()
    }

    companion object {
        /** First-response wait on ladder levels 0..2 (ISP RST / blackhole detection). */
        const val FIRST_RESPONSE_TIMEOUT_MS: Int = 1200

        /** Last ladder level waits longer before giving up (slow / far origins). */
        const val LAST_LEVEL_TIMEOUT_MS: Int = 3500

        private val CENSOR_MARKERS = listOf(
            "195.175.254.", "turktelekom", "superonline", "btk.gov.tr", "engelliweb", "tib.gov.tr",
            "meb erişim engeli", "meb erisim engeli", "meb.gov.tr", "yegitek", "yeğitek",
            "encrypted-dns", "kurumsal güvenlik", "kurumsal guvenlik", "fatihca", "meb-cert",
            "fortiguard", "zscaler",
        )

        /**
         * `--auto=torst,tls_err,redirect` classifier (mirrors Rust `is_dpi_blocked_first_response`):
         * - TLS ClientHello first flight: anything but a TLS Handshake record (`0x16 0x03`) — in
         *   particular an injected TLS Alert (`0x15 0x03`) or a plain-text block page — is DPI.
         * - Plain HTTP first flight: 301/302/303/307/308/403/503 pointing at a known ISP / BTK / MEB
         *   NGFW block page, or 451 Unavailable For Legal Reasons, is DPI.
         */
        @JvmStatic
        internal fun isDpiBlockedFirstResponse(firstFlight: ByteArray, resp: ByteArray, len: Int): Boolean {
            if (len <= 0) return false
            val n = minOf(len, resp.size)
            val isTlsHello = firstFlight.size >= 6 &&
                (firstFlight[0].toInt() and 0xFF) == 0x16 &&
                (firstFlight[1].toInt() and 0xFF) == 0x03 &&
                (firstFlight[5].toInt() and 0xFF) == 0x01
            val b0 = resp[0].toInt() and 0xFF
            if (isTlsHello) {
                if (b0 == 0x15) return true
                if (b0 != 0x16) return true
                if (n >= 2 && (resp[1].toInt() and 0xFF) != 0x03) return true
                return false
            }
            val head = String(firstFlight, 0, minOf(firstFlight.size, 8), Charsets.ISO_8859_1)
            val isPlainHttp = listOf("GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ")
                .any { head.startsWith(it) }
            if (!isPlainHttp) return false
            val text = String(resp, 0, minOf(n, 4096), Charsets.UTF_8)
            if (!text.startsWith("HTTP/1.")) return false
            val code = text.substringBefore("\r\n").split(' ').getOrNull(1)?.toIntOrNull() ?: return false
            if (code == 451) return true
            if (code !in setOf(301, 302, 303, 307, 308, 403, 503)) return false
            val lower = text.lowercase(Locale.US)
            return CENSOR_MARKERS.any { it in lower }
        }

        /**
         * HTTP/1.1 `--mod-http` first-flight mutator (RFC 9110 case-insensitive header & host names):
         * - Level 0+: `hostcase` (`Host:` -> `hOsT:`)
         * - Level 1+: `domcase` (alternating case on hostname characters)
         * - Level 2+: `hostnospace` (`hOsT:example` removes optional OWS after colon)
         * - Level 3+: `methodeol` (prepends RFC 9112 §2.2 leading `\r\n`)
         */
        @JvmStatic
        internal fun mutateHttpFirstFlight(payload: ByteArray, level: Int): ByteArray {
            if (payload.size < 16) return payload
            val head = String(payload, 0, minOf(payload.size, 8), Charsets.ISO_8859_1)
            val isHttp = listOf("GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ")
                .any { head.startsWith(it) }
            if (!isHttp) return payload
            val text = String(payload, Charsets.ISO_8859_1)
            val hdrEnd = text.indexOf("\r\n\r\n")
            if (hdrEnd <= 0) return payload
            val headersPart = text.substring(0, hdrEnd)
            val bodyPart = text.substring(hdrEnd)
            val lines = headersPart.split("\r\n").toMutableList()
            for (i in 1 until lines.size) {
                val line = lines[i]
                if (line.length >= 5 && line.substring(0, 5).equals("host:", ignoreCase = true)) {
                    val rawVal = line.substring(5)
                    val trimmedVal = rawVal.trimStart(' ', '\t')
                    val mutatedVal = if (level >= 1) {
                        buildString(trimmedVal.length) {
                            var flip = false
                            for (ch in trimmedVal) {
                                if (ch in 'a'..'z' || ch in 'A'..'Z') {
                                    append(if (flip) ch.uppercaseChar() else ch.lowercaseChar())
                                    flip = !flip
                                } else {
                                    append(ch)
                                }
                            }
                        }
                    } else {
                        trimmedVal
                    }
                    val sep = if (level >= 2) "" else " "
                    lines[i] = "hOsT:$sep$mutatedVal"
                    break
                }
            }
            val prefix = if (level >= 3) "\r\n" else ""
            return (prefix + lines.joinToString("\r\n") + bodyPart).toByteArray(Charsets.ISO_8859_1)
        }
    }
}

/**
 * Dual-mode AEAD exit relay server (JVM, 100% wire-compatible with Rust `aead_tunnel::AeadRelayServer`).
 * Listens on a single port and auto-detects per connection:
 * - Raw signatureless TCP (`aead://secret@host:9929`): first 32 bytes are random salt.
 * - RFC 6455 Binary WebSocket (`wss-e2e://secret@host:443/ws`): `GET <wsPath>` -> `101 Switching Protocols` -> inner E2E AEAD.
 * Resolves target hostnames remotely (`CMD_TCP_CONNECT = 0x01`), supports authenticated high-entropy
 * continuity testing (`CMD_ENTROPY_ECHO = 0x02`), and silently closes on invalid PSK/timestamp.
 */
class AeadRelayServerJvm(
    private val bindHost: String,
    private val bindPort: Int,
    secret: String,
    wsPath: String = "/ws",
    sslServerFactory: javax.net.ssl.SSLServerSocketFactory? = null,
) : Closeable {
    private val psk: ByteArray = AeadTunnelCodec.derivePsk(secret)
    private val cleanWsPath: String = if (wsPath.startsWith("/")) wsPath else "/$wsPath"
    private val running = AtomicBoolean(true)
    private val server: ServerSocket = if (sslServerFactory != null) {
        sslServerFactory.createServerSocket(bindPort, 128, InetAddress.getByName(bindHost))
    } else {
        ServerSocket(bindPort, 128, InetAddress.getByName(bindHost))
    }
    private val pool: ExecutorService = Executors.newVirtualThreadPerTaskExecutor()

    val localPort: Int get() = server.localPort
    val acceptedCount = AtomicLong(0L)
    val rejectedAuthCount = AtomicLong(0L)
    val lastUpgradeHeaders = AtomicReference<String>("")

    init {
        pool.execute { acceptLoop() }
    }

    private fun acceptLoop() {
        while (running.get() && !server.isClosed) {
            val client = try {
                server.accept()
            } catch (_: Throwable) {
                break
            }
            if (!running.get()) {
                runCatching { client.close() }
                break
            }
            acceptedCount.incrementAndGet()
            pool.execute { handleConn(client) }
        }
    }

    private fun handleConn(sock: Socket) {
        sock.use { s ->
            try {
                s.tcpNoDelay = true
                s.soTimeout = 20_000
                val rawIn = BufferedInputStream(s.inputStream, 16384)
                val rawOut = s.outputStream
                val peek4 = AeadTunnelCodec.readExact(rawIn, 4)
                if (peek4[0] == 'G'.code.toByte() && peek4[1] == 'E'.code.toByte() &&
                    peek4[2] == 'T'.code.toByte() && peek4[3] == ' '.code.toByte()
                ) {
                    val hdrBuf = ByteArrayOutputStream(512)
                    hdrBuf.write(peek4)
                    while (hdrBuf.size() < 8192) {
                        val b = rawIn.read()
                        if (b < 0) return
                        hdrBuf.write(b)
                        val arr = hdrBuf.toByteArray()
                        val n = arr.size
                        if (n >= 4 && arr[n - 4] == '\r'.code.toByte() && arr[n - 3] == '\n'.code.toByte() &&
                            arr[n - 2] == '\r'.code.toByte() && arr[n - 1] == '\n'.code.toByte()
                        ) {
                            break
                        }
                    }
                    val hdrText = hdrBuf.toString(Charsets.ISO_8859_1)
                    lastUpgradeHeaders.set(hdrText)
                    val lines = hdrText.split("\r\n")
                    val reqPath = lines.firstOrNull()?.split(' ')?.getOrNull(1).orEmpty()
                    val wsKey = lines.firstOrNull { it.startsWith("Sec-WebSocket-Key:", ignoreCase = true) }
                        ?.substringAfter(':')?.trim().orEmpty()
                    if (reqPath != cleanWsPath) {
                        rawOut.write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".toByteArray(Charsets.US_ASCII))
                        rawOut.flush()
                        return
                    }
                    if (wsKey.isEmpty()) {
                        rawOut.write("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".toByteArray(Charsets.US_ASCII))
                        rawOut.flush()
                        return
                    }
                    val accept = WebSocketBinaryTransport.computeAcceptKey(wsKey)
                    val resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n"
                    rawOut.write(resp.toByteArray(Charsets.US_ASCII))
                    rawOut.flush()
                    val wsIn = WebSocketBinaryTransport.WsBinaryInputStream(rawIn, rawOut, pongMasked = false)
                    val wsOut = WebSocketBinaryTransport.WsBinaryOutputStream(rawOut, maskClient = false)
                    serveAeadSession(s, wsIn, wsOut, null)
                } else {
                    serveAeadSession(s, rawIn, rawOut, peek4)
                }
            } catch (_: Throwable) {
            }
        }
    }

    private fun serveAeadSession(sock: Socket, reader: InputStream, writer: OutputStream, initial4: ByteArray?) {
        val salt = ByteArray(32)
        if (initial4 != null) {
            System.arraycopy(initial4, 0, salt, 0, 4)
            val rest = AeadTunnelCodec.readExact(reader, 28)
            System.arraycopy(rest, 0, salt, 4, 28)
        } else {
            val all = AeadTunnelCodec.readExact(reader, 32)
            System.arraycopy(all, 0, salt, 0, 32)
        }
        val (c2s, s2c) = AeadTunnelCodec.deriveSessionKeys(psk, salt)
        val rx = AeadTunnelCodec.Half(c2s)
        val tx = AeadTunnelCodec.Half(s2c)
        java.util.Arrays.fill(c2s, 0.toByte())
        java.util.Arrays.fill(s2c, 0.toByte())
        try {
            val first = try {
                rx.readFrame(reader)
            } catch (_: Throwable) {
                rejectedAuthCount.incrementAndGet()
                return
            } ?: run {
                rejectedAuthCount.incrementAndGet()
                return
            }
            val req = AeadTunnelCodec.decodeConnectRequest(first) ?: run {
                rejectedAuthCount.incrementAndGet()
                return
            }
            val nowSec = System.currentTimeMillis() / 1000L
            if (kotlin.math.abs(nowSec - req.timestampSec) > AeadTunnelCodec.MAX_TIME_SKEW_SECS) {
                rejectedAuthCount.incrementAndGet()
                return
            }
            if (req.cmd == AeadTunnelCodec.CMD_ENTROPY_ECHO) {
                tx.writeFrame(writer, AeadTunnelCodec.encodeConnectReply(AeadTunnelCodec.STATUS_OK))
                sock.soTimeout = 60_000
                while (running.get()) {
                    val chunk = rx.readFrame(reader) ?: break
                    tx.writeFrame(writer, chunk)
                }
                return
            }
            if (req.cmd != AeadTunnelCodec.CMD_TCP_CONNECT) {
                rejectedAuthCount.incrementAndGet()
                return
            }
            val up = Socket()
            try {
                up.tcpNoDelay = true
                up.connect(InetSocketAddress(req.host, req.port), 8_000)
                up.soTimeout = 90_000
            } catch (_: Throwable) {
                runCatching { up.close() }
                tx.writeFrame(writer, AeadTunnelCodec.encodeConnectReply(AeadTunnelCodec.STATUS_CONNECT_FAILED))
                return
            }
            up.use { upstream ->
                tx.writeFrame(writer, AeadTunnelCodec.encodeConnectReply(AeadTunnelCodec.STATUS_OK))
                sock.soTimeout = 90_000
                val done = CountDownLatch(1)
                val upFuture = pool.submit {
                    try {
                        while (running.get()) {
                            val chunk = rx.readFrame(reader) ?: break
                            upstream.outputStream.write(chunk)
                            upstream.outputStream.flush()
                        }
                    } catch (_: Throwable) {
                    } finally {
                        runCatching { upstream.shutdownOutput() }
                        done.countDown()
                    }
                }
                val buf = ByteArray(AeadTunnelCodec.MAX_FRAME_PAYLOAD)
                try {
                    while (running.get()) {
                        val n = upstream.inputStream.read(buf)
                        if (n <= 0) break
                        tx.writeFrame(writer, buf, 0, n)
                    }
                } catch (_: Throwable) {
                } finally {
                    done.await(2, TimeUnit.SECONDS)
                    upFuture.cancel(true)
                }
            }
        } finally {
            rx.zeroize()
            tx.zeroize()
        }
    }

    override fun close() {
        if (running.compareAndSet(true, false)) {
            runCatching { server.close() }
            java.util.Arrays.fill(psk, 0.toByte())
            pool.shutdownNow()
        }
    }
}

private fun runCliSelfTest(): Int {
    check(Native.available) { "Native motor yüklenemedi: ${Native.loadError}" }
    check(Native.apiVersion() == Native.EXPECTED_API) { "API sürüm uyuşmazlığı: ${Native.apiVersion()}" }
    check(Native.engineVersion() == "1.0.0") { "Beklenen sürüm 1.0.0, gelen ${Native.engineVersion()}" }
    val rec = Record().int(1, 2026L).text(2, "freedom-self-test")
    val round = Wire.decode(Wire.encode(rec))
    check(round == rec) { "Wire codec roundtrip uyuşmadı" }
    check(TunnelMode.entries.map { it.id } == listOf("direct_dpi", "custom_relay", "freedom_cloud")) {
        "direct_dpi, custom_relay ve freedom_cloud aktif olmalı"
    }
    check(FAIL_CLOSED_MESSAGE == "Özel röle kurulamadı, bağlantı koruması etkin") {
        "FAIL_CLOSED_MESSAGE doğrulaması başarısız"
    }
    FreedomIconId.entries.forEach { id ->
        val cmds = FreedomIconPaths.commands(id)
        check(cmds.isNotEmpty()) { "Eksik SVG yolu: $id" }
        val p2d = SwingVectorIcons.toPath2D(id)
        check(!p2d.bounds2D.isEmpty) { "Boş Path2D: $id" }
    }
    val adCheck = AdblockEngine.checkDomain("ads.doubleclick.net")
    check(adCheck.blocked) { "Rust Adblock doubleclick.net engellemedi" }
    val (sanEnable, sanServer) = WindowsSystemProxy.sanitizeCapturedProxy(1, "127.0.0.1:54321")
    check(sanEnable == 0 && sanServer == null) { "Çökmüş sistem vekili temizlenmedi" }
    val aeadParsed = ExitRelayConfig.parse("aead://testkey@127.0.0.1:9929")
    val wssParsed = ExitRelayConfig.parse("wss-e2e://testkey@example.com:443/ws")
    check(aeadParsed?.scheme == "aead" && wssParsed?.scheme == "wss-e2e" && wssParsed.path == "/ws") {
        "AEAD / WSS-E2E URI ayrıştırma başarısız"
    }
    DiagnosticSession().use { s ->
        val ps = s.startProxy(DesyncConfig(mode = DesyncMode.REALITY_VISION, port = 0))
        check(ps.active && ps.port > 0) { "Native REALITY_VISION proxy başlatılamadı" }
        s.stopProxy()
    }
    WindowsNextGenProxy(port = 0, routeMode = WindowsRouteMode.DIRECT_DPI).use { p ->
        val bPort = p.start()
        check(bPort > 0 && p.statusSnapshot().mode == DesyncMode.REALITY_VISION) { "WindowsNextGenProxy self-test port=$bPort" }
    }
    println("SELF-TEST PASSED · Native ${Native.engineVersion()} · Icons=${FreedomIconId.entries.size} · AEAD/WSS-E2E & DirectDPI/CustomRelay OK")
    return 0
}

/** Headless mode: `FreedomNetwork --cli example.com [--audit] [--probe-port host:port] [--probe-ws wss://...] [--relay aead://... | wss-e2e://...] [--relay-server 0.0.0.0:9929 --relay-key SECRET]`. */
fun runCli(args: List<String>): Int {
    val targets = ArrayList<String>()
    val dns = ArrayList<String>()
    val alt = ArrayList<String>()
    val doh = ArrayList<String>()
    var system = false
    var serve = false
    var selfTest = false
    var audit = false
    var probePort = ""
    var probeWsUrl = ""
    var relayServerBind = ""
    var relayServerKey = ""
    var relayServerWsPath = "/ws"
    var launchBrowser = false
    var routeMode = WindowsRouteMode.DIRECT_DPI
    var relayUri = ""
    var desyncMode = DesyncMode.OFF
    var proxyPort = -1
    var blockTrackers = true
    var stripUrlParams = true
    var i = 0
    while (i < args.size) {
        when (args[i]) {
            "--help", "-h" -> {
                println("Freedom Network CLI v1.0.0")
                println("Kullanım: FreedomNetwork --cli [hedef ...] [--dns IP] [--alt IP] [--doh URL]")
                println("          [--mode direct|relay] [--relay aead://KEY@HOST:9929 | wss-e2e://KEY@HOST:443/ws | socks5://...]")
                println("          [--proxy PORT] [--serve] [--launch-browser] [--audit] [--probe-port HOST:PORT] [--probe-ws wss://HOST:443/ws]")
                println("          [--relay-server 0.0.0.0:9929 --relay-key SECRET [--ws-path /ws]] [--self-test]")
                println("          [--desync reality|split|disorder|badsum|ttl|quic|adaptive] [--no-trackers] [--no-strip] [--system]")
                return 0
            }
            "--cli" -> {}
            "--self-test" -> selfTest = true
            "--audit" -> audit = true
            "--probe-port" -> {
                probePort = args.getOrNull(++i) ?: ""
                audit = true
            }
            "--probe-ws" -> {
                probeWsUrl = args.getOrNull(++i) ?: ""
                audit = true
            }
            "--relay-server" -> relayServerBind = args.getOrNull(++i) ?: "0.0.0.0:9929"
            "--relay-key" -> relayServerKey = args.getOrNull(++i) ?: ""
            "--ws-path" -> relayServerWsPath = args.getOrNull(++i) ?: "/ws"
            "--launch-browser" -> launchBrowser = true
            "--dns" -> dns += args.getOrNull(++i) ?: ""
            "--alt" -> alt += args.getOrNull(++i) ?: ""
            "--doh" -> doh += args.getOrNull(++i) ?: ""
            "--system" -> system = true
            "--serve" -> serve = true
            "--mode" -> {
                val m = (args.getOrNull(++i) ?: "direct").lowercase(Locale.US)
                routeMode = if (m == "relay" || m == "custom_relay") WindowsRouteMode.CUSTOM_RELAY else WindowsRouteMode.DIRECT_DPI
            }
            "--relay" -> {
                relayUri = args.getOrNull(++i) ?: ""
                if (relayUri.isNotBlank()) routeMode = WindowsRouteMode.CUSTOM_RELAY
            }
            "--no-trackers" -> blockTrackers = false
            "--no-strip" -> stripUrlParams = false
            "--desync" -> {
                val m = (args.getOrNull(++i) ?: "reality").lowercase(Locale.US)
                desyncMode = when (m) {
                    "split", "1" -> DesyncMode.SPLIT
                    "disorder", "2" -> DesyncMode.DISORDER
                    "badsum", "3" -> DesyncMode.FAKE_BAD_SUM
                    "ttl", "autottl", "4" -> DesyncMode.FAKE_AUTO_TTL
                    "quic", "5" -> DesyncMode.QUIC_SCRAMBLE
                    "adaptive", "6" -> DesyncMode.ADAPTIVE_FULL
                    else -> DesyncMode.REALITY_VISION
                }
            }
            "--proxy" -> proxyPort = (args.getOrNull(++i) ?: "8880").toIntOrNull() ?: 8880
            else -> targets += args[i]
        }
        i++
    }
    if (selfTest) {
        return try {
            runCliSelfTest()
        } catch (t: Throwable) {
            System.err.println("SELF-TEST FAILED: ${t.message}")
            1
        }
    }
    if (relayServerBind.isNotBlank()) {
        if (relayServerKey.isBlank()) {
            System.err.println("HATA: --relay-server için --relay-key <GIZLI_ANAHTAR> zorunludur.")
            return 2
        }
        val colon = relayServerBind.lastIndexOf(':')
        val bindHost = if (colon > 0) relayServerBind.substring(0, colon).trim('[', ']') else "0.0.0.0"
        val bindPort = if (colon > 0) relayServerBind.substring(colon + 1).toIntOrNull() ?: 9929 else 9929
        return try {
            AeadRelayServerJvm(bindHost, bindPort, relayServerKey, relayServerWsPath).use { srv ->
                println("FREEDOM AEAD/WSS-E2E RELAY SUNUCUSU HAZIR · $bindHost:${srv.localPort} · WS Yolu: $relayServerWsPath")
                println("İstemci (Yüksek Port): aead://<KEY>@<SUNUCU_IP>:${srv.localPort}")
                println("İstemci (TCP/443 WSS): wss-e2e://<KEY>@<ALAN_ADI>:443$relayServerWsPath (TLS reverse proxy arkasında)")
                while (!Thread.currentThread().isInterrupted) {
                    try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                }
            }
            0
        } catch (t: Throwable) {
            System.err.println("RELAY SERVER FAILED: ${t.message}")
            2
        }
    }
    return try {
        DiagnosticSession().use { session ->
            val env = WindowsPlatform.environment(dns.filter { it.isNotEmpty() })
            session.setEnvironment(env)
            println("Freedom Network v1.0.0 · TLS güveni: ${WindowsPlatform.trust.second}")
            print(Text.environment(env))
            println()
            if (audit) {
                val fwAudit = WindowsPlatform.auditEnterpriseFirewall(
                    customDohUrl = doh.firstOrNull().orEmpty(),
                    probePort = probePort,
                    probeWsUrl = probeWsUrl,
                )
                print(WindowsPlatform.formatFirewallAuditTr(fwAudit))
                println()
            }
            if (targets.isNotEmpty()) {
                val report = session.run(
                    targets, alt.filter { it.isNotEmpty() }, WindowsPlatform.prober(),
                    WindowsPlatform.dohClient(), doh.filter { it.isNotEmpty() },
                )
                print(Text.report(report))
            }
            if (desyncMode != DesyncMode.OFF || proxyPort >= 0 || serve || launchBrowser) {
                val bindPort = if (proxyPort >= 0) proxyPort else 8880
                val effectiveDesync = if (desyncMode != DesyncMode.OFF) desyncMode else DesyncMode.REALITY_VISION
                WindowsNextGenProxy(
                    port = bindPort,
                    routeMode = routeMode,
                    customRelayUri = relayUri,
                    blockTrackers = blockTrackers,
                    stripUrlParams = stripUrlParams,
                    dohEndpoints = WindowsPlatform.buildEffectiveDohEndpoints(doh.firstOrNull().orEmpty()),
                    preferredDesyncMode = effectiveDesync,
                ).use { proxy ->
                    val bound = proxy.start()
                    println("FREEDOM NETWORK: 127.0.0.1:$bound · Rota: ${proxy.routeLabel}")
                    if (launchBrowser) {
                        val (_, msg) = WindowsBrowserLauncher.launchWithProxy(bound)
                        println(msg)
                    }
                    if (serve || launchBrowser) {
                        while (!Thread.currentThread().isInterrupted) {
                            try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                        }
                    }
                }
            }
            if (system) {
                println()
                print(Text.system(SystemSnapshot.capture()))
            }
            0
        }
    } catch (e: NativeException) {
        System.err.println(e.message)
        2
    }
}

/** Pure Java2D Path2D vector icon renderer (embedded 24x24 Lucide SVG catalogue). */
internal object SwingVectorIcons {
    private val pathCache = ConcurrentHashMap<FreedomIconId, Path2D.Double>()

    fun toPath2D(id: FreedomIconId): Path2D.Double = pathCache.computeIfAbsent(id) { key ->
        Path2D.Double(Path2D.WIND_NON_ZERO).apply {
            for (cmd in FreedomIconPaths.commands(key)) {
                when (cmd) {
                    is SvgCmd.MoveTo -> moveTo(cmd.x.toDouble(), cmd.y.toDouble())
                    is SvgCmd.LineTo -> lineTo(cmd.x.toDouble(), cmd.y.toDouble())
                    is SvgCmd.QuadTo -> quadTo(cmd.cx.toDouble(), cmd.cy.toDouble(), cmd.x.toDouble(), cmd.y.toDouble())
                    is SvgCmd.CubicTo -> curveTo(
                        cmd.c1x.toDouble(), cmd.c1y.toDouble(),
                        cmd.c2x.toDouble(), cmd.c2y.toDouble(),
                        cmd.x.toDouble(), cmd.y.toDouble(),
                    )
                    SvgCmd.Close -> closePath()
                }
            }
        }
    }

    fun drawIcon(g2: Graphics2D, id: FreedomIconId, cx: Int, cy: Int, size: Int, color: Color, strokeWidth: Float = 1.9f) {
        val oldTransform = g2.transform
        val oldStroke = g2.stroke
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        g2.translate(cx.toDouble(), cy.toDouble())
        val s = size.toDouble() / 24.0
        g2.scale(s, s)
        g2.translate(-12.0, -12.0)
        g2.color = color
        g2.stroke = BasicStroke(strokeWidth, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND)
        g2.draw(toPath2D(id))
        g2.transform = oldTransform
        g2.stroke = oldStroke
    }

    fun asSwingIcon(id: FreedomIconId, size: Int = 16, color: Color = Color(0xF3, 0xF5, 0xF8)): Icon = object : Icon {
        override fun getIconWidth(): Int = size
        override fun getIconHeight(): Int = size
        override fun paintIcon(c: java.awt.Component?, g: Graphics, x: Int, y: Int) {
            val g2 = g.create() as Graphics2D
            drawIcon(g2, id, x + size / 2, y + size / 2, size, color)
            g2.dispose()
        }
    }
}

object WindowsSystemProxy {
    private const val REG_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
    private const val GPO_POLICY_KEY = "HKLM\\Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
    private val isWindows = System.getProperty("os.name").lowercase(Locale.US).contains("windows")

    data class HkcuProxyAudit(
        val writable: Boolean,
        val gpoRestricted: Boolean,
        val detail: String,
    )

    @Volatile var appliedByApp = false
        private set
    @Volatile var gpoBlocked = false
        private set
    private var prevCaptured = false
    private var prevEnable = 0
    private var prevServer: String? = null
    private var prevOverride: String? = null
    private val hookRegistered = AtomicBoolean(false)

    private fun crashLockFile(): File = File(WindowsBrowserLauncher.appDataDir(), "proxy_active.lock")

    internal fun sanitizeCapturedProxy(enable: Int, server: String?): Pair<Int, String?> {
        val srv = server?.trim()?.takeIf { it.isNotEmpty() }
        if (enable != 1 || srv == null) return 0 to null
        val lower = srv.lowercase(Locale.US)
        if (lower.startsWith("127.0.0.1:") ||
            lower.startsWith("localhost:") ||
            lower.startsWith("[::1]:") ||
            lower == "127.0.0.1" ||
            lower == "localhost" ||
            lower.contains("=127.0.0.1:") ||
            lower.contains("=localhost:")
        ) {
            return 0 to null
        }
        return 1 to srv
    }

    private fun runCmd(vararg cmd: String): Pair<Int, String> {
        val p = ProcessBuilder(*cmd).redirectErrorStream(true).start()
        val out = p.inputStream.bufferedReader().readText()
        val code = if (p.waitFor(4, TimeUnit.SECONDS)) p.exitValue() else { p.destroyForcibly(); -1 }
        return code to out
    }

    private fun queryRegValue(name: String, key: String = REG_KEY): String? {
        if (!isWindows) return null
        val (rc, out) = runCmd("reg", "query", key, "/v", name)
        if (rc != 0) return null
        val line = out.lines().firstOrNull { it.trim().startsWith(name, ignoreCase = true) } ?: return null
        return line.trim().split(Regex("\\s+"), limit = 3).getOrNull(2)?.trim()
    }

    /**
     * Checks whether Group Policy (`ProxySettingsPerUser = 0`) or registry ACL blocks writing
     * HKCU `Internet Settings` for the current non-admin user (e.g. `ogr01`), without altering
     * the user's active proxy configuration.
     */
    fun probeHkcuProxyWritable(): HkcuProxyAudit {
        if (!isWindows) {
            return HkcuProxyAudit(writable = false, gpoRestricted = false, detail = "Windows dışı ortam")
        }
        val perUserRaw = queryRegValue("ProxySettingsPerUser", GPO_POLICY_KEY)
        if (perUserRaw != null) {
            val v = if (perUserRaw.startsWith("0x", ignoreCase = true)) {
                perUserRaw.substring(2).toIntOrNull(16)
            } else {
                perUserRaw.toIntOrNull()
            }
            if (v == 0) {
                return HkcuProxyAudit(
                    writable = false,
                    gpoRestricted = true,
                    detail = "GPO Kısıtlı (ProxySettingsPerUser=0 — Tarayıcıyı Proxy ile Aç kullanın)",
                )
            }
        }
        val probeVal = "FreedomNetworkWriteProbe"
        val (rcAdd, _) = runCmd("reg", "add", REG_KEY, "/v", probeVal, "/t", "REG_SZ", "/d", "1", "/f")
        if (rcAdd == 0) {
            runCmd("reg", "delete", REG_KEY, "/v", probeVal, "/f")
            return HkcuProxyAudit(writable = true, gpoRestricted = false, detail = "Yazılabilir (HKCU OK)")
        }
        return HkcuProxyAudit(
            writable = false,
            gpoRestricted = true,
            detail = "GPO / ACL Kısıtlı (Yazma reddedildi — Tarayıcıyı Proxy ile Aç kullanın)",
        )
    }

    /**
     * Startup crash-recovery guard: if a prior session crashed hard leaving `proxy_active.lock`
     * and a dead loopback `127.0.0.1:*` proxy in HKCU, resets `ProxyEnable = 0` cleanly.
     */
    @Synchronized
    fun recoverStaleProxyOnStartup(lockFile: File = crashLockFile()): Boolean {
        if (!lockFile.exists()) return false
        runCatching { lockFile.delete() }
        if (!isWindows) return true
        val nativeCur = nativeQueryProxy()
        val (curEn, curSrv) = if (nativeCur != null) {
            nativeCur.first to nativeCur.second
        } else {
            val rawEn = queryRegValue("ProxyEnable")?.let { raw ->
                if (raw.startsWith("0x", ignoreCase = true)) raw.substring(2).toIntOrNull(16) else raw.toIntOrNull()
            } ?: 0
            rawEn to queryRegValue("ProxyServer")
        }
        val (sanEn, _) = sanitizeCapturedProxy(curEn, curSrv)
        if (curEn == 1 && sanEn == 0) {
            if (!nativeSetProxy(0, null, null)) {
                runCmd("reg", "add", REG_KEY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f")
                runCmd("reg", "delete", REG_KEY, "/v", "ProxyServer", "/f")
            }
            WindowsFileLogger.log("SystemProxy", "Önceki oturumdan kalan 127.0.0.1 proxy temizlendi (ProxyEnable=0)")
            return true
        }
        return false
    }

    private fun nativeQueryProxy(): Triple<Int, String?, String?>? {
        if (!Native.available) return null
        val req = Wire.encode(Record().int(1, 0L))
        val raw = runCatching { Native.windowsSystemProxy(req) }.getOrNull() ?: return null
        val rec = runCatching { Wire.decode(raw) }.getOrNull() ?: return null
        if (rec.status != Codes.OK.toLong()) return null
        val en = (rec.getInt(2) ?: 0L).toInt()
        val srv = rec.getText(3)?.takeIf { it.isNotEmpty() }
        val ovr = rec.getText(4)?.takeIf { it.isNotEmpty() }
        return Triple(en, srv, ovr)
    }

    private fun nativeSetProxy(enable: Int, server: String?, override: String?): Boolean {
        if (!Native.available) return false
        val r = Record().int(1, 1L).int(2, if (enable != 0) 1L else 0L)
        if (!server.isNullOrBlank()) r.text(3, server.trim())
        if (!override.isNullOrBlank()) r.text(4, override.trim())
        val raw = runCatching { Native.windowsSystemProxy(Wire.encode(r)) }.getOrNull() ?: return false
        val rec = runCatching { Wire.decode(raw) }.getOrNull() ?: return false
        return rec.status == Codes.OK.toLong()
    }

    @Synchronized
    fun enable(port: Int): Boolean {
        if (!isWindows || port !in 1..65535) return false
        if (hookRegistered.compareAndSet(false, true)) {
            runCatching { Runtime.getRuntime().addShutdownHook(Thread { restore() }) }
        }
        if (!prevCaptured) {
            val nativePrev = nativeQueryProxy()
            if (nativePrev != null) {
                val (sanEn, sanSrv) = sanitizeCapturedProxy(nativePrev.first, nativePrev.second)
                prevEnable = sanEn
                prevServer = sanSrv
                prevOverride = if (sanEn == 0) null else nativePrev.third
            } else {
                val rawEnable = queryRegValue("ProxyEnable")?.let { raw ->
                    if (raw.startsWith("0x", ignoreCase = true)) raw.substring(2).toIntOrNull(16) else raw.toIntOrNull()
                } ?: 0
                val (sanEn, sanSrv) = sanitizeCapturedProxy(rawEnable, queryRegValue("ProxyServer"))
                prevEnable = sanEn
                prevServer = sanSrv
                prevOverride = if (sanEn == 0) null else queryRegValue("ProxyOverride")
            }
            prevCaptured = true
        }
        val targetServer = "127.0.0.1:$port"
        val targetBypass = "localhost;127.*;10.*;172.16.*;192.168.*;<local>"
        if (nativeSetProxy(1, targetServer, targetBypass)) {
            appliedByApp = true
            gpoBlocked = false
            runCatching { crashLockFile().writeText("127.0.0.1:$port\n", Charsets.UTF_8) }
            return true
        }
        val (r1, _) = runCmd("reg", "add", REG_KEY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f")
        val (r2, _) = runCmd("reg", "add", REG_KEY, "/v", "ProxyServer", "/t", "REG_SZ", "/d", targetServer, "/f")
        val (r3, _) = runCmd("reg", "add", REG_KEY, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", targetBypass, "/f")
        if (r1 == 0 && r2 == 0 && r3 == 0) {
            appliedByApp = true
            gpoBlocked = false
            runCatching { crashLockFile().writeText("127.0.0.1:$port\n", Charsets.UTF_8) }
            return true
        }
        gpoBlocked = true
        WindowsFileLogger.log("SystemProxy", "HKCU proxy yazma reddedildi (GPO/ACL); izole tarayıcı modu öneriliyor")
        return false
    }

    @Synchronized
    fun restore() {
        runCatching { crashLockFile().delete() }
        if (!isWindows || !appliedByApp) return
        if (nativeSetProxy(prevEnable, prevServer, prevOverride)) {
            appliedByApp = false
            return
        }
        runCmd("reg", "add", REG_KEY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", prevEnable.toString(), "/f")
        prevServer?.let { runCmd("reg", "add", REG_KEY, "/v", "ProxyServer", "/t", "REG_SZ", "/d", it, "/f") }
            ?: runCmd("reg", "delete", REG_KEY, "/v", "ProxyServer", "/f")
        prevOverride?.let { runCmd("reg", "add", REG_KEY, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", it, "/f") }
            ?: runCmd("reg", "delete", REG_KEY, "/v", "ProxyOverride", "/f")
        appliedByApp = false
    }
}

// ==================================================================================
// WINDOWS 50-LANGUAGE I18N + RTL + PERSISTENT SETTINGS + WINTUN/RUST CONTROLLER
// ==================================================================================

data class WindowsLocaleOption(val tag: String, val nativeName: String)

/**
 * 50-language desktop localization engine backed by UTF-8 `i18n/<tag>.properties` resources
 * generated identically from Android's 50 `strings.xml` catalogues. Auto-detects OS locale and
 * applies RTL orientation for Arabic, Persian, Hebrew, and Urdu.
 */
object WindowsI18n {
    val SUPPORTED_LOCALES: List<WindowsLocaleOption> = listOf(
        WindowsLocaleOption("en", "English"),
        WindowsLocaleOption("tr", "Türkçe"),
        WindowsLocaleOption("es", "Español"),
        WindowsLocaleOption("fr", "Français"),
        WindowsLocaleOption("de", "Deutsch"),
        WindowsLocaleOption("it", "Italiano"),
        WindowsLocaleOption("pt-BR", "Português (Brasil)"),
        WindowsLocaleOption("pt-PT", "Português (Portugal)"),
        WindowsLocaleOption("ru", "Русский"),
        WindowsLocaleOption("uk", "Українська"),
        WindowsLocaleOption("pl", "Polski"),
        WindowsLocaleOption("nl", "Nederlands"),
        WindowsLocaleOption("sv", "Svenska"),
        WindowsLocaleOption("nb", "Norsk bokmål"),
        WindowsLocaleOption("da", "Dansk"),
        WindowsLocaleOption("fi", "Suomi"),
        WindowsLocaleOption("cs", "Čeština"),
        WindowsLocaleOption("sk", "Slovenčina"),
        WindowsLocaleOption("hu", "Magyar"),
        WindowsLocaleOption("ro", "Română"),
        WindowsLocaleOption("bg", "Български"),
        WindowsLocaleOption("el", "Ελληνικά"),
        WindowsLocaleOption("hr", "Hrvatski"),
        WindowsLocaleOption("sr", "Српски"),
        WindowsLocaleOption("sl", "Slovenščina"),
        WindowsLocaleOption("lt", "Lietuvių"),
        WindowsLocaleOption("lv", "Latviešu"),
        WindowsLocaleOption("et", "Eesti"),
        WindowsLocaleOption("ar", "العربية"),
        WindowsLocaleOption("fa", "فارسی"),
        WindowsLocaleOption("he", "עברית"),
        WindowsLocaleOption("ur", "اردو"),
        WindowsLocaleOption("hi", "हिन्दी"),
        WindowsLocaleOption("bn", "বাংলা"),
        WindowsLocaleOption("ta", "தமிழ்"),
        WindowsLocaleOption("te", "తెలుగు"),
        WindowsLocaleOption("mr", "मराठी"),
        WindowsLocaleOption("zh-CN", "简体中文"),
        WindowsLocaleOption("zh-TW", "繁體中文"),
        WindowsLocaleOption("ja", "日本語"),
        WindowsLocaleOption("ko", "한국어"),
        WindowsLocaleOption("vi", "Tiếng Việt"),
        WindowsLocaleOption("th", "ไทย"),
        WindowsLocaleOption("id", "Bahasa Indonesia"),
        WindowsLocaleOption("ms", "Bahasa Melayu"),
        WindowsLocaleOption("fil", "Filipino"),
        WindowsLocaleOption("az", "Azərbaycan dili"),
        WindowsLocaleOption("kk", "Қазақ тілі"),
        WindowsLocaleOption("uz", "Oʻzbekcha"),
        WindowsLocaleOption("sw", "Kiswahili"),
    )

    private val RTL_TAGS = setOf("ar", "fa", "he", "ur")
    private val cache = ConcurrentHashMap<String, Map<String, String>>()
    @Volatile private var activeTagOverride: String = ""

    fun normalizeTag(raw: String): String {
        val clean = raw.trim()
        if (clean.isEmpty()) return ""
        val lower = clean.lowercase(Locale.US)
        return when {
            lower == "iw" || lower.startsWith("iw-") -> "he"
            lower == "in" || lower.startsWith("in-") -> "id"
            lower == "tl" || lower.startsWith("tl-") -> "fil"
            lower.startsWith("zh-hans") || lower == "zh-cn" || lower == "zh-sg" -> "zh-CN"
            lower.startsWith("zh-hant") || lower == "zh-tw" || lower == "zh-hk" || lower == "zh-mo" -> "zh-TW"
            lower == "pt-br" -> "pt-BR"
            lower == "pt-pt" -> "pt-PT"
            else -> SUPPORTED_LOCALES.firstOrNull { it.tag.equals(clean, ignoreCase = true) }?.tag
                ?: SUPPORTED_LOCALES.firstOrNull { it.tag.equals(lower.substringBefore('-'), ignoreCase = true) }?.tag
                ?: "en"
        }
    }

    fun setLanguageTag(tag: String) {
        activeTagOverride = if (tag.isBlank()) "" else normalizeTag(tag)
    }

    fun effectiveTag(): String {
        val ov = activeTagOverride
        if (ov.isNotEmpty()) return ov
        return normalizeTag(Locale.getDefault().toLanguageTag()).ifEmpty { "en" }
    }

    fun isRtl(): Boolean = effectiveTag() in RTL_TAGS

    fun displayName(tag: String): String {
        val clean = tag.trim()
        if (clean.isEmpty()) {
            val eff = effectiveTag()
            val native = SUPPORTED_LOCALES.firstOrNull { it.tag == eff }?.nativeName ?: "English"
            return native
        }
        val norm = normalizeTag(clean)
        return SUPPORTED_LOCALES.firstOrNull { it.tag == norm }?.nativeName ?: norm
    }

    private fun loadMap(tag: String): Map<String, String> = cache.computeIfAbsent(tag) { t ->
        val stream = WindowsI18n::class.java.classLoader?.getResourceAsStream("i18n/$t.properties")
            ?: return@computeIfAbsent emptyMap()
        val props = Properties()
        runCatching {
            InputStreamReader(stream, Charsets.UTF_8).use { props.load(it) }
        }
        val out = HashMap<String, String>(props.size)
        for (name in props.stringPropertyNames()) {
            out[name] = props.getProperty(name).orEmpty()
        }
        out
    }

    fun tr(key: String, vararg args: Any): String {
        val tag = effectiveTag()
        val raw = loadMap(tag)[key] ?: loadMap("en")[key] ?: key
        if (args.isEmpty()) return raw
        return runCatching { String.format(Locale.forLanguageTag(tag), raw, *args) }.getOrDefault(raw)
    }
}

data class WindowsDesktopSettings(
    val tunnelMode: TunnelMode = TunnelMode.DIRECT_DPI,
    val customRelayUri: String = "",
    val strictDnsShield: Boolean = true,
    val adBlockerEnabled: Boolean = true,
    val lowLatencyPriority: Boolean = true,
    val quicPassthrough: Boolean = false,
    val webrtcStunShield: Boolean = false,
    val allowlist: List<String> = emptyList(),
    val testTargets: List<String> = listOf("cloudflare.com", "github.com", "wikipedia.org"),
    val customDns: String = "https://1.1.1.1/dns-query",
    val languageTag: String = "",
)

object WindowsSettingsStore {
    private fun file(): File = File(WindowsBrowserLauncher.appDataDir(), "settings.properties")

    fun load(): WindowsDesktopSettings {
        val f = file()
        if (!f.exists()) return WindowsDesktopSettings()
        val p = Properties()
        runCatching { InputStreamReader(f.inputStream(), Charsets.UTF_8).use { p.load(it) } }
        val allow = p.getProperty("allowlist", "").split(',').map { it.trim().lowercase(Locale.US) }.filter { it.isNotEmpty() }.distinct()
        val targets = p.getProperty("testTargets", "cloudflare.com,github.com,wikipedia.org")
            .split(',').map { it.trim() }.filter { it.isNotEmpty() }.distinct()
            .ifEmpty { listOf("cloudflare.com", "github.com", "wikipedia.org") }
        return WindowsDesktopSettings(
            tunnelMode = TunnelMode.fromId(p.getProperty("tunnelMode", TunnelMode.DIRECT_DPI.id)),
            customRelayUri = p.getProperty("customRelayUri", ""),
            strictDnsShield = p.getProperty("strictDnsShield", "true").toBoolean(),
            adBlockerEnabled = p.getProperty("adBlockerEnabled", "true").toBoolean(),
            lowLatencyPriority = p.getProperty("lowLatencyPriority", "true").toBoolean(),
            quicPassthrough = p.getProperty("quicPassthrough", "false").toBoolean(),
            webrtcStunShield = p.getProperty("webrtcStunShield", "false").toBoolean(),
            allowlist = allow,
            testTargets = targets,
            customDns = p.getProperty("customDns", "https://1.1.1.1/dns-query").ifBlank { "https://1.1.1.1/dns-query" },
            languageTag = p.getProperty("languageTag", ""),
        )
    }

    fun save(s: WindowsDesktopSettings) {
        val p = Properties().apply {
            setProperty("tunnelMode", s.tunnelMode.id)
            setProperty("customRelayUri", s.customRelayUri)
            setProperty("strictDnsShield", s.strictDnsShield.toString())
            setProperty("adBlockerEnabled", s.adBlockerEnabled.toString())
            setProperty("lowLatencyPriority", s.lowLatencyPriority.toString())
            setProperty("quicPassthrough", s.quicPassthrough.toString())
            setProperty("webrtcStunShield", s.webrtcStunShield.toString())
            setProperty("allowlist", s.allowlist.joinToString(","))
            setProperty("testTargets", s.testTargets.joinToString(","))
            setProperty("customDns", s.customDns)
            setProperty("languageTag", s.languageTag)
        }
        runCatching {
            file().outputStream().bufferedWriter(Charsets.UTF_8).use { w -> p.store(w, "Freedom Network v1.0.0") }
        }
    }
}

data class WindowsTelemetry(
    val connected: Boolean = false,
    val usingWintun: Boolean = false,
    val transportBadge: String = "Wintun · 64-bit",
    val dnsProto: String = "DoH3",
    val pingMs: Long = 0L,
    val jitterTenthsMs: Long = 0L,
    val blockedAds: Long = 0L,
    val echReady: Boolean = true,
    val failClosed: Boolean = false,
    val routeLabel: String = "",
    val localProxyPort: Int = 0,
    val zeroAdminMode: Boolean = false,
    val systemProxyApplied: Boolean = false,
    val gpoBlockedProxy: Boolean = false,
) {
    fun formattedJitter(): String =
        if (jitterTenthsMs > 0L) String.format(Locale.US, "%.1f ms", jitterTenthsMs / 10.0) else "-- ms"
}

/**
 * Unified Windows x64 transport controller:
 * 1. Primary path (Administrator): Pure-Rust zero-copy `TunEngine` over Wintun 8 MiB ring
 *    (`RustTunBridge.startWintun`) with `HttpsRelayTlsBridge` / `AeadRelayLocalBridge`.
 * 2. Zero-Admin (`ogr01`) path (Standard user): Skips Wintun cleanly (zero UAC loop) and starts
 *    `WindowsNextGenProxy` (`aead://`, `wss-e2e://`, `socks5://`, `https://`, `DIRECT_DPI`) +
 *    crash-safe HKCU `WindowsSystemProxy` (with GPO detection & 1-click isolated proxy browser).
 */
class WindowsTunnelController {
    @Volatile private var rustWintunHandle: Long = 0L
    @Volatile private var httpsRelayBridge: HttpsRelayTlsBridge? = null
    @Volatile private var aeadRelayBridge: AeadRelayLocalBridge? = null
    @Volatile private var proxy: WindowsNextGenProxy? = null
    @Volatile private var connectedSinceMs: Long = 0L
    @Volatile private var lastMeasuredPingMs: Long = 0L
    @Volatile private var lastJitterTenthsMs: Long = 0L
    @Volatile private var usingWintun: Boolean = false
    @Volatile private var zeroAdminMode: Boolean = !WindowsPlatform.isProcessElevated()
    @Volatile private var systemProxyApplied: Boolean = false
    @Volatile private var gpoBlockedProxy: Boolean = false
    @Volatile private var activeStrictDnsShield: Boolean = true
    @Volatile private var cachedPhysicalDns: String = ""
    // Use public-CA-only SSLContext so enterprise SSL-MITM CAs (e.g. CN=MEB-CERT-IZM) cannot
    // silently intercept encrypted DoH or steal standard HTTPS Custom Relay credentials.
    private val dohClient: JdkDohClient by lazy { JdkDohClient(WindowsPlatform.publicCaTrustContext) }

    init {
        runCatching { WindowsSystemProxy.recoverStaleProxyOnStartup() }
    }

    val isConnected: Boolean get() = rustWintunHandle > 0L || proxy != null
    val uptimeSeconds: Long
        get() = if (isConnected && connectedSinceMs > 0L) ((System.currentTimeMillis() - connectedSinceMs) / 1000L).coerceAtLeast(0L) else 0L

    private fun resolveEffectiveRelayUri(s: WindowsDesktopSettings): String {
        if (s.tunnelMode != TunnelMode.CUSTOM_RELAY) {
            runCatching { httpsRelayBridge?.close() }
            httpsRelayBridge = null
            runCatching { aeadRelayBridge?.close() }
            aeadRelayBridge = null
            return ""
        }
        val parsed = ExitRelayConfig.parse(s.customRelayUri)
        if (parsed != null && parsed.scheme == "https") {
            runCatching { aeadRelayBridge?.close() }
            aeadRelayBridge = null
            val existing = httpsRelayBridge
            if (existing != null && existing.isRunning && existing.target == parsed) {
                return existing.localHttpUri()
            }
            runCatching { existing?.close() }
            val bridge = runCatching {
                HttpsRelayTlsBridge(
                    target = parsed,
                    sslFactory = WindowsPlatform.publicCaTrustContext.socketFactory,
                    dohClient = dohClient,
                )
            }.getOrNull()
            httpsRelayBridge = bridge
            return bridge?.localHttpUri() ?: s.customRelayUri
        }
        if (parsed != null && (parsed.scheme == "aead" || parsed.scheme == "wss-e2e")) {
            runCatching { httpsRelayBridge?.close() }
            httpsRelayBridge = null
            val existing = aeadRelayBridge
            if (existing != null && existing.isRunning && existing.target == parsed) {
                return existing.localHttpUri()
            }
            runCatching { existing?.close() }
            val bridge = runCatching {
                AeadRelayLocalBridge(
                    target = parsed,
                    // For wss-e2e:// outer TLS uses Windows-ROOT (traverses corporate SSL-MITM while inner AEAD protects E2E).
                    sslFactory = WindowsPlatform.trustContext.first.socketFactory,
                    dohClient = dohClient,
                )
            }.getOrNull()
            aeadRelayBridge = bridge
            return bridge?.localHttpUri() ?: s.customRelayUri
        }
        runCatching { httpsRelayBridge?.close() }
        httpsRelayBridge = null
        runCatching { aeadRelayBridge?.close() }
        aeadRelayBridge = null
        return s.customRelayUri
    }

    private fun toRustConfig(s: WindowsDesktopSettings): RustTunConfig = RustTunConfig(
        mode = s.tunnelMode,
        relayUri = resolveEffectiveRelayUri(s),
        strictDnsShield = s.strictDnsShield,
        adblockEnabled = s.adBlockerEnabled,
        quicPassthrough = s.quicPassthrough,
        webrtcStunShield = s.webrtcStunShield,
        lowLatencyPriority = s.lowLatencyPriority,
        customDns = s.customDns,
        mtu = 1420,
        suppressIpv6Dns = true,
        wintunRingBytes = 8 * 1024 * 1024,
        rawDesyncMode = true,
    )

    @Synchronized
    fun start(settings: WindowsDesktopSettings): WindowsTelemetry {
        stop()
        activeStrictDnsShield = settings.strictDnsShield
        val elevated = WindowsPlatform.isProcessElevated()
        zeroAdminMode = !elevated
        cachedPhysicalDns = runCatching {
            WindowsPlatform.environment().dnsServers
                .firstOrNull { IpPackets.parseIpLiteral(it.substringBefore(':')) != null }
                .orEmpty()
        }.getOrDefault("")
        AdblockEngine.setAllowlist(settings.allowlist)
        AdblockEngine.setCategories(ads = true, trackers = true, oem = true, malware = true)

        Native.dnsProvider = { url, query, timeoutMs ->
            val resp = runCatching { dohClient.post(url, query, timeoutMs) }.getOrNull()
            if (resp != null && resp.transport == 1 && resp.body != null && resp.body.size >= 12) {
                val rttMs = (resp.rttUs / 1000L).coerceAtLeast(1L)
                updatePingSample(rttMs)
                val proto = if (resp.protocol == EncProtocol.DOH3) "DoH3" else "DoH"
                resp.body to proto
            } else if (!activeStrictDnsShield && cachedPhysicalDns.isNotEmpty() && settings.tunnelMode == TunnelMode.DIRECT_DPI) {
                // Enterprise NGFW survival path (e.g. MEB FATİH HTTP 503 encrypted-dns block):
                // Only when user disabled Strict DNS Shield in DIRECT_DPI mode, fall back to
                // poison-filtered local DHCP DNS (bypass-routed out Ethernet).
                val t0 = System.nanoTime()
                val localWire = WindowsPlatform.queryConfiguredLocalDnsUdp(cachedPhysicalDns, query, minOf(timeoutMs, 1200))
                if (localWire != null) {
                    val rttMs = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                    updatePingSample(rttMs)
                    localWire to "Yerel DNS"
                } else {
                    null
                }
            } else {
                null
            }
        }
        if (Native.available) {
            runCatching { Native.registerDnsCallback() }
        }

        // 1. Try pure-Rust Wintun L3 TUN ONLY when running elevated (skip cleanly on ogr01 standard user!)
        if (elevated) {
            val wintunHandle = RustTunBridge.startWintun(toRustConfig(settings))
            if (wintunHandle > 0L) {
                rustWintunHandle = wintunHandle
                usingWintun = true
                systemProxyApplied = false
                gpoBlockedProxy = false
                connectedSinceMs = System.currentTimeMillis()
                WindowsFileLogger.log("WindowsTunnel", "Started Rust Wintun L3 TUN (handle=$wintunHandle, mode=${settings.tunnelMode.id})")
                return telemetry(settings)
            }
        }

        // 2. Zero-Admin (`ogr01`) / Non-Wintun Local Proxy + Crash-Safe HKCU System Proxy
        val winMode = if (settings.tunnelMode == TunnelMode.CUSTOM_RELAY) {
            WindowsRouteMode.CUSTOM_RELAY
        } else {
            WindowsRouteMode.DIRECT_DPI
        }
        val p = WindowsNextGenProxy(
            port = 0,
            routeMode = winMode,
            customRelayUri = settings.customRelayUri,
            blockTrackers = settings.adBlockerEnabled,
            blockQuicAndLeaks = !settings.quicPassthrough,
            dohEndpoints = WindowsPlatform.buildEffectiveDohEndpoints(settings.customDns),
            dohClient = dohClient,
            allowLocalDnsFallbackOnDohBlock = !settings.strictDnsShield,
        )
        val boundPort = p.start()
        proxy = p
        usingWintun = false
        connectedSinceMs = System.currentTimeMillis()
        systemProxyApplied = WindowsSystemProxy.enable(boundPort)
        gpoBlockedProxy = WindowsSystemProxy.gpoBlocked
        WindowsFileLogger.log(
            "WindowsTunnel",
            "Zero-Admin local proxy started on 127.0.0.1:$boundPort (mode=${settings.tunnelMode.id}, hkcuOk=$systemProxyApplied, gpoBlocked=$gpoBlockedProxy)",
        )
        // Warm initial latency/jitter sample in background so UI shows real ping immediately
        Thread({
            val q = Doh.query("cloudflare.com", 1)
            if (q != null) {
                val r = runCatching { dohClient.post(settings.customDns.ifBlank { "https://1.1.1.1/dns-query" }, q, 2200) }.getOrNull()
                if (r != null && r.transport == 1) updatePingSample((r.rttUs / 1000L).coerceAtLeast(1L))
            }
        }, "freedom-win-ping-warm").apply { isDaemon = true; start() }
        return telemetry(settings)
    }

    private fun updatePingSample(rttMs: Long) {
        val prev = lastMeasuredPingMs
        lastMeasuredPingMs = if (prev <= 0L) rttMs else ((prev * 7L + rttMs) / 8L).coerceAtLeast(1L)
        if (prev > 0L) {
            val diffTenths = kotlin.math.abs(rttMs - prev) * 10L
            val curJ = lastJitterTenthsMs
            lastJitterTenthsMs = if (curJ <= 0L) diffTenths.coerceAtLeast(5L) else ((curJ * 15L + diffTenths) / 16L).coerceAtLeast(1L)
        } else {
            lastJitterTenthsMs = 8L
        }
    }

    @Synchronized
    fun applySettings(settings: WindowsDesktopSettings) {
        activeStrictDnsShield = settings.strictDnsShield
        AdblockEngine.setAllowlist(settings.allowlist)
        val handle = rustWintunHandle
        if (handle > 0L) {
            RustTunBridge.updateConfig(handle, toRustConfig(settings))
        }
        proxy?.updateSettings(
            customRelayUri = settings.customRelayUri,
            blockTrackers = settings.adBlockerEnabled,
            blockQuicAndLeaks = !settings.quicPassthrough,
            routeMode = if (settings.tunnelMode == TunnelMode.CUSTOM_RELAY) {
                WindowsRouteMode.CUSTOM_RELAY
            } else {
                WindowsRouteMode.DIRECT_DPI
            },
            allowLocalDnsFallbackOnDohBlock = !settings.strictDnsShield,
        )
    }

    fun telemetry(settings: WindowsDesktopSettings): WindowsTelemetry {
        val handle = rustWintunHandle
        val adStats = AdblockEngine.stats().totalBlocked
        if (handle > 0L) {
            val st = RustTunBridge.readStats(handle)
            return WindowsTelemetry(
                connected = true,
                usingWintun = true,
                transportBadge = "Wintun · 64-bit",
                dnsProto = st.dnsProto.ifBlank { "DoH3" },
                pingMs = if (st.pingMs > 0L) st.pingMs else lastMeasuredPingMs,
                jitterTenthsMs = if (st.jitterTenthsMs > 0L) st.jitterTenthsMs else lastJitterTenthsMs,
                blockedAds = maxOf(adStats, st.blockedAds),
                echReady = st.echReady,
                failClosed = st.failClosed,
                routeLabel = st.routeLabel,
                zeroAdminMode = false,
                systemProxyApplied = false,
                gpoBlockedProxy = false,
            )
        }
        val p = proxy
        if (p != null) {
            val dnsLabel = when {
                settings.tunnelMode == TunnelMode.CUSTOM_RELAY && !p.failClosedBlocked -> "Uzak DNS"
                p.dnsFallbackActive -> "Yerel DNS"
                JdkDohClient.PREFERRED.name == "HTTP_3" -> "DoH3"
                else -> "DoH"
            }
            val badge = when {
                gpoBlockedProxy -> "Proxy (GPO) · :${p.localPort}"
                zeroAdminMode -> "Proxy (Sıfır Yetki) · :${p.localPort}"
                else -> "Proxy · :${p.localPort}"
            }
            return WindowsTelemetry(
                connected = true,
                usingWintun = false,
                transportBadge = badge,
                dnsProto = dnsLabel,
                pingMs = lastMeasuredPingMs,
                jitterTenthsMs = lastJitterTenthsMs,
                blockedAds = maxOf(adStats, p.trackersBlocked.get()),
                echReady = !p.dnsFallbackActive,
                failClosed = p.failClosedBlocked,
                routeLabel = p.routeLabel,
                localProxyPort = p.localPort,
                zeroAdminMode = zeroAdminMode,
                systemProxyApplied = systemProxyApplied,
                gpoBlockedProxy = gpoBlockedProxy,
            )
        }
        return WindowsTelemetry(
            connected = false,
            usingWintun = false,
            transportBadge = if (zeroAdminMode) "Proxy (Sıfır Yetki)" else "Wintun · 64-bit",
            dnsProto = "DoH3",
            pingMs = 0L,
            jitterTenthsMs = 0L,
            blockedAds = adStats,
            echReady = true,
            failClosed = false,
            zeroAdminMode = zeroAdminMode,
        )
    }

    @Synchronized
    fun stop() {
        val handle = rustWintunHandle
        rustWintunHandle = 0L
        RustTunBridge.stop(handle)
        runCatching { httpsRelayBridge?.close() }
        httpsRelayBridge = null
        runCatching { aeadRelayBridge?.close() }
        aeadRelayBridge = null
        runCatching { proxy?.close() }
        proxy = null
        usingWintun = false
        systemProxyApplied = false
        gpoBlockedProxy = false
        connectedSinceMs = 0L
        Native.dnsProvider = null
        WindowsSystemProxy.restore()
    }
}

// ==================================================================================
// MODERN MATTE-CARBON SWING COMPONENTS (FAZ 4 — MATCHING REFERENCE DESIGNS)
// ==================================================================================

private object WinPalette {
    val BG = Color(0x09, 0x0B, 0x0E)
    val SIDEBAR_BG = Color(0x0D, 0x10, 0x15)
    val CARD_BG = Color(0x12, 0x15, 0x1B)
    val PILL_BG = Color(0x1A, 0x1F, 0x28)
    val PILL_HOVER = Color(0x22, 0x28, 0x34)
    val BORDER = Color(0x1F, 0x25, 0x30)
    val BORDER_SUBTLE = Color(0x28, 0x30, 0x3E)
    val TEXT_PRIMARY = Color(0xF3, 0xF5, 0xF8)
    val TEXT_SECONDARY = Color(0x8A, 0x94, 0xA6)
    val TEXT_MUTED = Color(0x5E, 0x67, 0x78)
    val EMERALD = Color(0x10, 0xB9, 0x81)
    val EMERALD_GLOW = Color(0x10, 0xB9, 0x81, 0x58)
    val WARNING = Color(0xF5, 0x9E, 0x0B)
    val SWITCH_OFF = Color(0x26, 0x2D, 0x3B)

    val FONT_SANS = Font("Segoe UI", Font.PLAIN, 13)
    val FONT_MONO = Font("Consolas", Font.PLAIN, 13)

    fun sans(size: Float, style: Int = Font.PLAIN): Font = FONT_SANS.deriveFont(style, size)
    fun mono(size: Float, style: Int = Font.PLAIN): Font = FONT_MONO.deriveFont(style, size)
}

/** Rounded matte-carbon card with crisp 1px border. */
private open class RoundedPanel(
    private val radius: Int = 14,
    private var fill: Color = WinPalette.CARD_BG,
    private var stroke: Color? = WinPalette.BORDER,
    layoutMgr: java.awt.LayoutManager = BorderLayout(),
) : JPanel(layoutMgr) {
    init {
        isOpaque = false
    }

    fun setFill(c: Color) {
        fill = c
        repaint()
    }

    override fun paintComponent(g: Graphics) {
        val g2 = g.create() as Graphics2D
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        val w = width.toDouble() - 1.0
        val h = height.toDouble() - 1.0
        val r = RoundRectangle2D.Double(0.5, 0.5, w, h, radius.toDouble(), radius.toDouble())
        g2.color = fill
        g2.fill(r)
        stroke?.let {
            g2.color = it
            g2.stroke = BasicStroke(1.0f)
            g2.draw(r)
        }
        g2.dispose()
        super.paintComponent(g)
    }
}

/** Crisp geometric wireframe emblem matching the Freedom Network reference header. */
private class FreedomGeoLogo(private val px: Int = 34) : JComponent() {
    init {
        preferredSize = Dimension(px, px)
        minimumSize = Dimension(px, px)
        maximumSize = Dimension(px, px)
    }

    override fun paintComponent(g: Graphics) {
        val g2 = g.create() as Graphics2D
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        val s = px.toDouble() / 36.0
        g2.scale(s, s)
        val pts = arrayOf(
            18.0 to 3.0,   // 0 top
            31.0 to 10.5,  // 1 top-right
            30.0 to 24.5,  // 2 bot-right
            18.0 to 33.0,  // 3 bot
            6.0 to 24.5,   // 4 bot-left
            5.0 to 10.5,   // 5 top-left
            18.0 to 15.0,  // 6 center-top
            24.0 to 20.5,  // 7 center-right
            12.0 to 20.5,  // 8 center-left
        )
        val edges = arrayOf(
            0 to 1, 1 to 2, 2 to 3, 3 to 4, 4 to 5, 5 to 0,
            0 to 6, 1 to 6, 5 to 6,
            6 to 7, 6 to 8, 7 to 8,
            1 to 7, 2 to 7, 3 to 7,
            5 to 8, 4 to 8, 3 to 8,
        )
        g2.color = WinPalette.TEXT_PRIMARY
        g2.stroke = BasicStroke(1.15f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND)
        for ((a, b) in edges) {
            g2.draw(Line2D.Double(pts[a].first, pts[a].second, pts[b].first, pts[b].second))
        }
        g2.dispose()
    }
}

/** Small 7px status dot (emerald when active, muted or warning otherwise). */
private class StatusDot(var dotColor: Color = WinPalette.EMERALD, private val sz: Int = 7) : JComponent() {
    init {
        preferredSize = Dimension(sz, sz)
        minimumSize = Dimension(sz, sz)
        maximumSize = Dimension(sz, sz)
    }

    override fun paintComponent(g: Graphics) {
        val g2 = g.create() as Graphics2D
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        g2.color = dotColor
        g2.fill(Ellipse2D.Double(0.0, 0.0, sz.toDouble(), sz.toDouble()))
        g2.dispose()
    }
}

/** Custom-painted pill Toggle Switch matching the emerald switch in Kalkan reference image. */
private class EmeraldToggleSwitch(
    initial: Boolean,
    private val onChanged: (Boolean) -> Unit,
) : JComponent() {
    var checked: Boolean = initial
        set(value) {
            if (field != value) {
                field = value
                repaint()
            }
        }

    init {
        preferredSize = Dimension(46, 26)
        minimumSize = Dimension(46, 26)
        maximumSize = Dimension(46, 26)
        cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
        addMouseListener(object : MouseAdapter() {
            override fun mouseClicked(e: MouseEvent?) {
                if (!isEnabled) return
                checked = !checked
                onChanged(checked)
            }
        })
    }

    override fun paintComponent(g: Graphics) {
        val g2 = g.create() as Graphics2D
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        val w = width.toDouble()
        val h = height.toDouble()
        val trackColor = when {
            !isEnabled -> Color(0x1B, 0x20, 0x2B)
            checked -> WinPalette.EMERALD
            else -> WinPalette.SWITCH_OFF
        }
        g2.color = trackColor
        g2.fill(RoundRectangle2D.Double(0.0, 0.0, w, h, h, h))
        val thumbD = h - 6.0
        val thumbX = if (checked) w - thumbD - 3.0 else 3.0
        g2.color = if (checked) Color(0x14, 0x1A, 0x22) else WinPalette.TEXT_SECONDARY
        g2.fill(Ellipse2D.Double(thumbX, 3.0, thumbD, thumbD))
        g2.color = Color(0xFF, 0xFF, 0xFF, if (isEnabled) 210 else 90)
        g2.stroke = BasicStroke(1.2f)
        g2.draw(Ellipse2D.Double(thumbX + 0.5, 3.5, thumbD - 1.0, thumbD - 1.0))
        g2.dispose()
    }
}

/** Sliding 2-segment Route Pill (`Doğrudan DPI | Özel Röle`). */
private class SlidingRoutePill(
    private var leftLabel: String,
    private var rightLabel: String,
    initialMode: TunnelMode,
    private val onSelect: (TunnelMode) -> Unit,
) : JComponent() {
    var mode: TunnelMode = initialMode
        set(value) {
            if (field != value) {
                field = value
                repaint()
            }
        }

    init {
        preferredSize = Dimension(256, 38)
        minimumSize = Dimension(232, 38)
        maximumSize = Dimension(264, 38)
        cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
        addMouseListener(object : MouseAdapter() {
            override fun mouseClicked(e: MouseEvent) {
                val rtl = componentOrientation == ComponentOrientation.RIGHT_TO_LEFT
                val rightHalf = e.x >= width / 2
                val picked = if (rtl) {
                    if (rightHalf) TunnelMode.DIRECT_DPI else TunnelMode.CUSTOM_RELAY
                } else {
                    if (rightHalf) TunnelMode.CUSTOM_RELAY else TunnelMode.DIRECT_DPI
                }
                if (picked != mode) {
                    mode = picked
                    onSelect(picked)
                }
            }
        })
    }

    fun updateLabels(left: String, right: String) {
        leftLabel = left
        rightLabel = right
        repaint()
    }

    override fun paintComponent(g: Graphics) {
        val g2 = g.create() as Graphics2D
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON)
        val w = width.toDouble()
        val h = height.toDouble()
        // Outer dark capsule
        g2.color = Color(0x0D, 0x10, 0x16)
        g2.fill(RoundRectangle2D.Double(0.5, 0.5, w - 1.0, h - 1.0, h, h))
        g2.color = WinPalette.BORDER_SUBTLE
        g2.stroke = BasicStroke(1.0f)
        g2.draw(RoundRectangle2D.Double(0.5, 0.5, w - 1.0, h - 1.0, h, h))

        val rtl = componentOrientation == ComponentOrientation.RIGHT_TO_LEFT
        val half = (w - 6.0) / 2.0
        val activeRight = if (rtl) mode == TunnelMode.DIRECT_DPI else mode == TunnelMode.CUSTOM_RELAY
        val pillX = if (activeRight) 3.0 + half else 3.0
        g2.color = Color(0x28, 0x2E, 0x3D)
        g2.fill(RoundRectangle2D.Double(pillX, 3.0, half, h - 6.0, h - 6.0, h - 6.0))

        g2.font = WinPalette.sans(12.5f, Font.BOLD)
        val fm = g2.fontMetrics
        val textY = ((h - fm.height) / 2.0 + fm.ascent).toInt()
        val lText = if (rtl) rightLabel else leftLabel
        val rText = if (rtl) leftLabel else rightLabel
        val lSelected = !activeRight
        g2.color = if (lSelected) WinPalette.TEXT_PRIMARY else WinPalette.TEXT_SECONDARY
        g2.drawString(lText, (3.0 + (half - fm.stringWidth(lText)) / 2.0).toInt(), textY)
        g2.color = if (activeRight) WinPalette.TEXT_PRIMARY else WinPalette.TEXT_SECONDARY
        g2.drawString(rText, (3.0 + half + (half - fm.stringWidth(rText)) / 2.0).toInt(), textY)
        g2.dispose()
    }
}

/** Centered Hero Power Button with emerald ring + radial glow matching Kontrol reference image. */
private class HeroPowerButton(private val onClick: () -> Unit) : JComponent() {
    var connected: Boolean = false
        set(value) {
            field = value
            repaint()
        }
    var failClosed: Boolean = false
        set(value) {
            field = value
            repaint()
        }
    private var hovered: Boolean = false

    init {
        preferredSize = Dimension(164, 164)
        minimumSize = Dimension(164, 164)
        maximumSize = Dimension(164, 164)
        cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
        addMouseListener(object : MouseAdapter() {
            override fun mouseEntered(e: MouseEvent?) { hovered = true; repaint() }
            override fun mouseExited(e: MouseEvent?) { hovered = false; repaint() }
            override fun mouseClicked(e: MouseEvent?) { onClick() }
        })
    }

    override fun paintComponent(g: Graphics) {
        val g2 = g.create() as Graphics2D
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        val cx = width / 2f
        val cy = height / 2f
        val accent = when {
            failClosed -> WinPalette.WARNING
            connected -> WinPalette.EMERALD
            else -> WinPalette.BORDER_SUBTLE
        }
        // Soft emerald radial glow when connected
        if (connected || failClosed) {
            val glowColor = if (failClosed) Color(0xF5, 0x9E, 0x0B, 92) else Color(0x10, 0xB9, 0x81, 96)
            val grad = RadialGradientPaint(
                cx, cy, 78f,
                floatArrayOf(0.45f, 0.72f, 1.0f),
                arrayOf(glowColor, Color(glowColor.red, glowColor.green, glowColor.blue, 24), Color(0, 0, 0, 0)),
            )
            g2.paint = grad
            g2.fill(Ellipse2D.Float(cx - 78f, cy - 78f, 156f, 156f))
        }
        // Inner dark metallic orb
        val orbR = 54f
        val orbGrad = LinearGradientPaint(
            cx, cy - orbR, cx, cy + orbR,
            floatArrayOf(0f, 1f),
            arrayOf(if (hovered) Color(0x22, 0x27, 0x33) else Color(0x1B, 0x1F, 0x28), Color(0x11, 0x14, 0x1B)),
        )
        g2.paint = orbGrad
        g2.fill(Ellipse2D.Float(cx - orbR, cy - orbR, orbR * 2f, orbR * 2f))

        // Crisp outer ring
        g2.color = accent
        g2.stroke = BasicStroke(if (connected || failClosed) 3.0f else 2.0f)
        g2.draw(Ellipse2D.Float(cx - orbR - 2f, cy - orbR - 2f, (orbR + 2f) * 2f, (orbR + 2f) * 2f))

        // Crisp geometric Power icon (open circle arc + top vertical stem)
        val iconColor = when {
            failClosed -> WinPalette.WARNING
            connected -> WinPalette.EMERALD
            else -> WinPalette.TEXT_PRIMARY
        }
        g2.color = iconColor
        g2.stroke = BasicStroke(2.6f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND)
        val pr = 15.5
        g2.draw(Arc2D.Double(cx - pr, cy - pr, pr * 2.0, pr * 2.0, 128.0, 284.0, Arc2D.OPEN))
        g2.draw(Line2D.Double(cx.toDouble(), cy - pr - 2.0, cx.toDouble(), cy - 2.0))
        g2.dispose()
    }
}

/** Pill Action Button (white primary or dark outlined secondary). */
private class PillButton(
    text: String,
    private val primary: Boolean,
    private val onClick: () -> Unit,
) : JButton(text) {
    init {
        isFocusPainted = false
        isBorderPainted = false
        isContentAreaFilled = false
        isOpaque = false
        font = WinPalette.sans(12.5f, Font.BOLD)
        foreground = if (primary) Color(0x0B, 0x0E, 0x13) else WinPalette.TEXT_PRIMARY
        cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
        border = BorderFactory.createEmptyBorder(9, 18, 9, 18)
        addActionListener { onClick() }
    }

    override fun paintComponent(g: Graphics) {
        val g2 = g.create() as Graphics2D
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        val w = width.toDouble() - 1.0
        val h = height.toDouble() - 1.0
        val shape = RoundRectangle2D.Double(0.5, 0.5, w, h, h, h)
        if (primary) {
            g2.color = if (model.isRollover) Color(0xE2, 0xE7, 0xEF) else WinPalette.TEXT_PRIMARY
            g2.fill(shape)
        } else {
            g2.color = if (model.isRollover) WinPalette.PILL_HOVER else WinPalette.CARD_BG
            g2.fill(shape)
            g2.color = WinPalette.BORDER_SUBTLE
            g2.stroke = BasicStroke(1.0f)
            g2.draw(shape)
        }
        g2.dispose()
        super.paintComponent(g)
    }
}

/**
 * Freedom Network v1.0.0 Desktop UI (Windows 10/11 x64):
 * - Matte-carbon left-sidebar shell (`Kontrol`, `Kalkan`, `Teşhis`) matching the 3 visual references.
 * - Pure-Rust Wintun L3 TUN primary data plane with automatic non-admin local proxy fallback.
 * - Live Ping & Jitter, `Düşük Gecikme Önceliği (Oyun & VoIP)`, 50 languages + RTL, Privacy Policy,
 *   Allowlist manager, Security Audit, and collapsible Diagnostic Settings.
 */
class MainWindow {
    private var settings: WindowsDesktopSettings = WindowsSettingsStore.load()
    private val controller = WindowsTunnelController()
    private var activeTab = "Kontrol"
    private var lastDiagReport: String = ""
    private var diagRunning = false

    val frame: JFrame = JFrame("Freedom Network v1.0").apply {
        defaultCloseOperation = WindowConstants.DISPOSE_ON_CLOSE
        minimumSize = Dimension(840, 560)
        size = Dimension(920, 610)
        contentPane.background = WinPalette.BG
        layout = BorderLayout()
    }

    private val cardLayout = CardLayout()
    private val cards = JPanel(cardLayout).apply {
        isOpaque = true
        background = WinPalette.BG
    }

    // Sidebar controls
    private val navPills = LinkedHashMap<String, RoundedPanel>()
    private val navLabels = LinkedHashMap<String, JLabel>()
    private val transportFooterLabel = JLabel("Wintun · 64-bit").apply {
        foreground = WinPalette.TEXT_SECONDARY
        font = WinPalette.sans(12f)
    }

    // Kontrol controls
    private val heroPowerBtn = HeroPowerButton { toggleConnection() }
    private val statusTitleLabel = JLabel("", SwingConstants.CENTER).apply {
        foreground = WinPalette.TEXT_PRIMARY
        font = WinPalette.sans(22f, Font.BOLD)
    }
    private val timerLabel = JLabel("00:00:00", SwingConstants.CENTER).apply {
        foreground = WinPalette.TEXT_SECONDARY
        font = WinPalette.mono(15f)
    }
    private lateinit var kontrolRoutePill: SlidingRoutePill
    private val launchProxyBrowserBtn = PillButton("Tarayıcıyı Proxy ile Aç", false) {
        val port = controller.telemetry(settings).localProxyPort
        if (port > 0) {
            Thread({
                val (ok, msg) = WindowsBrowserLauncher.launchWithProxy(port)
                if (!ok) {
                    SwingUtilities.invokeLater {
                        javax.swing.JOptionPane.showMessageDialog(frame, msg, "Freedom Network", javax.swing.JOptionPane.WARNING_MESSAGE)
                    }
                }
            }, "freedom-browser-launch").apply { isDaemon = true; start() }
        }
    }.apply {
        alignmentX = JComponent.CENTER_ALIGNMENT
        isVisible = false
        toolTipText = "GPO kısıtlaması olsa bile --proxy-server=http://127.0.0.1:PORT ve WebRTC korumasıyla izole tarayıcı açar"
    }
    private val metricRouteHeader = JLabel().apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.sans(11.5f) }
    private val metricRouteValue = JLabel().apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.sans(13.5f, Font.BOLD) }
    private val metricDnsHeader = JLabel().apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.sans(11.5f) }
    private val metricDnsValue = JLabel("DoH3").apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.mono(13.5f, Font.BOLD) }
    private val metricPingHeader = JLabel().apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.sans(11.5f) }
    private val metricPingValue = JLabel("-- ms").apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.mono(13.5f, Font.BOLD) }
    private val metricJitterHeader = JLabel().apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.sans(11.5f) }
    private val metricJitterValue = JLabel("-- ms").apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.mono(13.5f, Font.BOLD) }
    private val shieldDot = StatusDot(WinPalette.TEXT_MUTED, 7)
    private val shieldFooterTitle = JLabel().apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.sans(12.5f) }
    private val shieldFooterCount = JLabel().apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.mono(12.5f) }

    // Kalkan controls
    private val kalkanHeading = JLabel().apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.sans(28f, Font.BOLD) }
    private val exitRouteLabel = JLabel().apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.sans(14.5f, Font.BOLD) }
    private lateinit var kalkanRoutePill: SlidingRoutePill
    private val relayTitleLabel = JLabel().apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.sans(12.5f) }
    private val relayField = JTextField().apply {
        background = WinPalette.CARD_BG
        foreground = WinPalette.TEXT_PRIMARY
        caretColor = WinPalette.EMERALD
        font = WinPalette.mono(13f)
        border = BorderFactory.createEmptyBorder(8, 12, 8, 8)
        toolTipText = "Örnekler: aead://sifre@IP:9929 · wss-e2e://sifre@alanadin.com:443/ws · socks5://user:pass@IP:1080"
    }
    private val swDnsTitle = JLabel().apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.sans(14f, Font.BOLD) }
    private val swAdblockTitle = JLabel().apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.sans(14f, Font.BOLD) }
    private val allowlistSubLink = JLabel().apply {
        foreground = WinPalette.TEXT_SECONDARY
        font = WinPalette.sans(12f)
        cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
    }
    private val swLowLatencyTitle = JLabel().apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.sans(14f, Font.BOLD) }
    private val swHttp3Title = JLabel().apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.sans(14f, Font.BOLD) }
    private lateinit var swDns: EmeraldToggleSwitch
    private lateinit var swAdblock: EmeraldToggleSwitch
    private lateinit var swLowLatency: EmeraldToggleSwitch
    private lateinit var swHttp3: EmeraldToggleSwitch
    private val securityCardTitle = JLabel().apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.sans(14f, Font.BOLD) }
    private val securityCardSub = JLabel("IPv6 Red · VoIP Açık · DoH3").apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.mono(11.5f) }
    private val langRowLabel = JLabel().apply {
        foreground = WinPalette.TEXT_PRIMARY
        font = WinPalette.sans(13f)
        cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
    }
    private val privacyRowLabel = JLabel().apply {
        foreground = WinPalette.TEXT_SECONDARY
        font = WinPalette.sans(13f)
        cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
    }

    // Teşhis controls
    private val diagHeading = JLabel().apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.sans(28f, Font.BOLD) }
    private lateinit var diagRunBtn: PillButton
    private lateinit var diagCopyBtn: PillButton
    private val diagNetTitle = JLabel().apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.sans(12.5f) }
    private val diagNetVal = JLabel("Ethernet (Wintun)").apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.sans(14f, Font.BOLD) }
    private val diagDnsTitle = JLabel().apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.sans(12.5f) }
    private val diagDnsVal = JLabel("DoH3 · ECH Hazır").apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.sans(14f, Font.BOLD) }
    private val diagProtTitle = JLabel().apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.sans(12.5f) }
    private val diagProtVal = JLabel("Aktif (0ms Splice)").apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.sans(14f, Font.BOLD) }
    private val diagPingTitle = JLabel().apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.sans(12.5f) }
    private val diagPingVal = JLabel("-- ms · -- ms").apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.mono(14f, Font.BOLD) }
    private val targetsListPanel = JPanel().apply {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        isOpaque = false
    }
    private val diagSettingsToggle = JLabel().apply {
        foreground = WinPalette.TEXT_SECONDARY
        font = WinPalette.sans(13f)
        cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
    }
    private val diagSettingsDrawer = JPanel().apply {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        isOpaque = false
        isVisible = false
    }
    private val diagTargetsField = JTextField().apply {
        background = WinPalette.BG
        foreground = WinPalette.TEXT_PRIMARY
        caretColor = WinPalette.EMERALD
        font = WinPalette.mono(12.5f)
        border = BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(WinPalette.BORDER, 1),
            BorderFactory.createEmptyBorder(6, 10, 6, 10),
        )
    }
    private val diagDnsField = JTextField().apply {
        background = WinPalette.BG
        foreground = WinPalette.TEXT_PRIMARY
        caretColor = WinPalette.EMERALD
        font = WinPalette.mono(12.5f)
        border = BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(WinPalette.BORDER, 1),
            BorderFactory.createEmptyBorder(6, 10, 6, 10),
        )
    }

    private val metricsTimer = Timer(1000) { refreshTelemetryUi() }

    init {
        val icons = listOf("icon-16.png", "icon-32.png", "icon-48.png", "icon-256.png").mapNotNull { name ->
            runCatching {
                MainWindow::class.java.classLoader?.getResourceAsStream(name)?.use { ImageIO.read(it) }
            }.getOrNull()
        }
        if (icons.isNotEmpty()) frame.iconImages = icons
        WindowsI18n.setLanguageTag(settings.languageTag)
        relayField.text = settings.customRelayUri
        diagTargetsField.text = settings.testTargets.joinToString(", ")
        diagDnsField.text = settings.customDns

        frame.add(buildSidebar(), BorderLayout.WEST)
        cards.add(buildKontrolPanel(), "Kontrol")
        cards.add(buildKalkanPanel(), "Kalkan")
        cards.add(buildTeshisPanel(), "Teşhis")
        frame.add(cards, BorderLayout.CENTER)

        applyLocalizedStrings()
        refreshTelemetryUi()
        renderDiagnosticTargets(emptyList())
        selectTab("Kontrol")
        syncMetricsTimer()

        frame.addWindowListener(object : WindowAdapter() {
            override fun windowClosing(e: WindowEvent?) {
                metricsTimer.stop()
                controller.stop()
            }
            override fun windowIconified(e: WindowEvent?) {
                syncMetricsTimer()
            }
            override fun windowDeiconified(e: WindowEvent?) {
                refreshTelemetryUi()
                syncMetricsTimer()
            }
        })
        frame.addWindowStateListener {
            syncMetricsTimer()
            if ((frame.extendedState and Frame.ICONIFIED) == 0 && frame.isVisible) {
                refreshTelemetryUi()
            }
        }
        frame.addComponentListener(object : ComponentAdapter() {
            override fun componentHidden(e: ComponentEvent?) = syncMetricsTimer()
            override fun componentShown(e: ComponentEvent?) {
                refreshTelemetryUi()
                syncMetricsTimer()
            }
        })
    }

    private fun syncMetricsTimer() {
        val visible = frame.isVisible && (frame.extendedState and Frame.ICONIFIED) == 0
        if (visible && controller.isConnected) {
            if (!metricsTimer.isRunning) metricsTimer.start()
        } else {
            if (metricsTimer.isRunning) metricsTimer.stop()
        }
    }

    private fun buildSidebar(): JPanel {
        val sidebar = JPanel(BorderLayout()).apply {
            background = WinPalette.SIDEBAR_BG
            preferredSize = Dimension(214, 600)
            border = BorderFactory.createMatteBorder(0, 0, 0, 1, WinPalette.BORDER)
        }
        val topBox = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            isOpaque = false
            border = BorderFactory.createEmptyBorder(20, 16, 16, 16)
        }

        // Brand Row: Geo Logo + "Freedom / Network" + "v1.0" badge
        val brandRow = JPanel(BorderLayout(10, 0)).apply {
            isOpaque = false
            maximumSize = Dimension(190, 42)
            alignmentX = JComponent.LEFT_ALIGNMENT
        }
        brandRow.add(FreedomGeoLogo(34), BorderLayout.WEST)
        val titleStack = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            isOpaque = false
            add(JLabel("Freedom").apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.sans(14.5f, Font.BOLD) })
            add(JLabel("Network").apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.sans(13f) })
        }
        brandRow.add(titleStack, BorderLayout.CENTER)
        val verPill = RoundedPanel(8, WinPalette.PILL_BG, WinPalette.BORDER, FlowLayout(FlowLayout.CENTER, 6, 2)).apply {
            add(JLabel("v1.0").apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.mono(10.5f) })
        }
        val verWrap = JPanel(FlowLayout(FlowLayout.RIGHT, 0, 6)).apply {
            isOpaque = false
            add(verPill)
        }
        brandRow.add(verWrap, BorderLayout.EAST)
        topBox.add(brandRow)
        topBox.add(Box.createVerticalStrut(28))

        // 3 Navigation Pills: Kontrol, Kalkan, Teşhis
        val navSpec = listOf(
            Triple("Kontrol", FreedomIconId.RADAR, "tab_control"),
            Triple("Kalkan", FreedomIconId.SHIELD_CHECK, "tab_shield"),
            Triple("Teşhis", FreedomIconId.ACTIVITY, "tab_diagnostics"),
        )
        for ((tabId, iconId, _) in navSpec) {
            val pill = RoundedPanel(14, WinPalette.SIDEBAR_BG, null, FlowLayout(FlowLayout.LEFT, 12, 9)).apply {
                maximumSize = Dimension(186, 40)
                preferredSize = Dimension(186, 40)
                alignmentX = JComponent.LEFT_ALIGNMENT
                cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
            }
            val lbl = JLabel(tabId, SwingVectorIcons.asSwingIcon(iconId, 16, WinPalette.TEXT_SECONDARY), SwingConstants.LEFT).apply {
                foreground = WinPalette.TEXT_SECONDARY
                font = WinPalette.sans(13.5f, Font.PLAIN)
                iconTextGap = 11
            }
            pill.add(lbl)
            pill.addMouseListener(object : MouseAdapter() {
                override fun mouseClicked(e: MouseEvent?) { selectTab(tabId) }
            })
            navPills[tabId] = pill
            navLabels[tabId] = lbl
            topBox.add(pill)
            topBox.add(Box.createVerticalStrut(6))
        }
        sidebar.add(topBox, BorderLayout.NORTH)

        // Bottom footer: Wintun · 64-bit (clickable in Proxy fallback mode to elevate for Wintun L3 TUN)
        val footer = JPanel(FlowLayout(FlowLayout.LEFT, 8, 14)).apply {
            isOpaque = false
            border = BorderFactory.createEmptyBorder(0, 12, 8, 12)
            cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
            toolTipText = "Wintun L3 TUN tam sistem tüneli için Yönetici olarak yeniden başlat"
            add(JLabel(SwingVectorIcons.asSwingIcon(FreedomIconId.TERMINAL, 15, WinPalette.TEXT_MUTED)))
            add(transportFooterLabel)
            addMouseListener(object : MouseAdapter() {
                override fun mouseClicked(e: MouseEvent?) {
                    if (!controller.telemetry(settings).usingWintun && !WindowsPlatform.isProcessElevated()) {
                        if (WindowsPlatform.relaunchElevated()) {
                            controller.stop()
                            frame.dispose()
                            exitProcess(0)
                        }
                    }
                }
            })
        }
        sidebar.add(footer, BorderLayout.SOUTH)
        return sidebar
    }

    private fun selectTab(tabId: String) {
        activeTab = tabId
        cardLayout.show(cards, tabId)
        val iconMap = mapOf(
            "Kontrol" to FreedomIconId.RADAR,
            "Kalkan" to FreedomIconId.SHIELD_CHECK,
            "Teşhis" to FreedomIconId.ACTIVITY,
        )
        for ((id, pill) in navPills) {
            val active = id == tabId
            pill.setFill(if (active) Color(0x25, 0x2B, 0x38) else WinPalette.SIDEBAR_BG)
            navLabels[id]?.apply {
                foreground = if (active) WinPalette.TEXT_PRIMARY else WinPalette.TEXT_SECONDARY
                font = WinPalette.sans(13.5f, if (active) Font.BOLD else Font.PLAIN)
                icon = SwingVectorIcons.asSwingIcon(
                    iconMap[id] ?: FreedomIconId.SHIELD_CHECK,
                    16,
                    if (active) WinPalette.TEXT_PRIMARY else WinPalette.TEXT_SECONDARY,
                )
            }
        }
    }

    private fun buildKontrolPanel(): JPanel {
        val root = JPanel(BorderLayout()).apply {
            background = WinPalette.BG
            border = BorderFactory.createEmptyBorder(30, 42, 28, 42)
        }

        // Center Hero stack
        val center = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            isOpaque = false
        }
        center.add(Box.createVerticalGlue())
        heroPowerBtn.alignmentX = JComponent.CENTER_ALIGNMENT
        center.add(heroPowerBtn)
        center.add(Box.createVerticalStrut(10))
        statusTitleLabel.alignmentX = JComponent.CENTER_ALIGNMENT
        center.add(statusTitleLabel)
        center.add(Box.createVerticalStrut(4))
        timerLabel.alignmentX = JComponent.CENTER_ALIGNMENT
        center.add(timerLabel)
        center.add(Box.createVerticalStrut(22))
        kontrolRoutePill = SlidingRoutePill(
            WindowsI18n.tr("mode_direct_dpi"),
            WindowsI18n.tr("mode_custom_relay"),
            settings.tunnelMode,
        ) { mode -> onRouteSelected(mode) }.apply {
            alignmentX = JComponent.CENTER_ALIGNMENT
        }
        center.add(kontrolRoutePill)
        center.add(Box.createVerticalStrut(12))
        center.add(launchProxyBrowserBtn)
        center.add(Box.createVerticalGlue())
        root.add(center, BorderLayout.CENTER)

        // Bottom 4-column telemetry card + adblock shield row
        val bottomCard = RoundedPanel(14, WinPalette.CARD_BG, WinPalette.BORDER, BorderLayout())
        val metricsRow = JPanel(GridLayout(1, 4, 0, 0)).apply {
            isOpaque = false
            border = BorderFactory.createEmptyBorder(14, 16, 14, 16)
        }
        fun metricCell(header: JLabel, value: JLabel, withRightDivider: Boolean): JPanel = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            isOpaque = false
            border = if (withRightDivider) {
                BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(0, 0, 0, 1, WinPalette.BORDER),
                    BorderFactory.createEmptyBorder(0, 10, 0, 10),
                )
            } else {
                BorderFactory.createEmptyBorder(0, 10, 0, 6)
            }
            add(header)
            add(Box.createVerticalStrut(4))
            add(value)
        }
        metricsRow.add(metricCell(metricRouteHeader, metricRouteValue, true))
        metricsRow.add(metricCell(metricDnsHeader, metricDnsValue, true))
        metricsRow.add(metricCell(metricPingHeader, metricPingValue, true))
        metricsRow.add(metricCell(metricJitterHeader, metricJitterValue, false))
        bottomCard.add(metricsRow, BorderLayout.CENTER)

        val shieldRow = JPanel(BorderLayout()).apply {
            isOpaque = false
            border = BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, WinPalette.BORDER),
                BorderFactory.createEmptyBorder(10, 20, 10, 20),
            )
            val left = JPanel(FlowLayout(FlowLayout.LEFT, 8, 0)).apply {
                isOpaque = false
                add(shieldDot)
                add(shieldFooterTitle)
            }
            add(left, BorderLayout.WEST)
            add(shieldFooterCount, BorderLayout.EAST)
        }
        bottomCard.add(shieldRow, BorderLayout.SOUTH)
        root.add(bottomCard, BorderLayout.SOUTH)
        return root
    }

    private fun buildKalkanPanel(): JPanel {
        val root = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            background = WinPalette.BG
            border = BorderFactory.createEmptyBorder(26, 36, 24, 36)
        }
        kalkanHeading.alignmentX = JComponent.LEFT_ALIGNMENT
        root.add(kalkanHeading)
        root.add(Box.createVerticalStrut(18))

        // Çıkış Rotası + Sliding Route Pill
        val routeRow = JPanel(BorderLayout()).apply {
            isOpaque = false
            maximumSize = Dimension(Int.MAX_VALUE, 40)
            alignmentX = JComponent.LEFT_ALIGNMENT
            add(exitRouteLabel, BorderLayout.WEST)
            kalkanRoutePill = SlidingRoutePill(
                WindowsI18n.tr("mode_direct_dpi"),
                WindowsI18n.tr("mode_custom_relay"),
                settings.tunnelMode,
            ) { mode -> onRouteSelected(mode) }
            add(kalkanRoutePill, BorderLayout.EAST)
        }
        root.add(routeRow)
        root.add(Box.createVerticalStrut(12))

        // Custom Relay URI input box with inline Copy icon
        relayTitleLabel.alignmentX = JComponent.LEFT_ALIGNMENT
        root.add(relayTitleLabel)
        root.add(Box.createVerticalStrut(6))
        val relayBox = RoundedPanel(12, WinPalette.CARD_BG, WinPalette.BORDER, BorderLayout()).apply {
            maximumSize = Dimension(Int.MAX_VALUE, 42)
            alignmentX = JComponent.LEFT_ALIGNMENT
            add(relayField, BorderLayout.CENTER)
            val copyBtn = JButton(SwingVectorIcons.asSwingIcon(FreedomIconId.COPY, 16, WinPalette.TEXT_SECONDARY)).apply {
                isFocusPainted = false
                isBorderPainted = false
                isContentAreaFilled = false
                cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
                border = BorderFactory.createEmptyBorder(0, 10, 0, 12)
                addActionListener {
                    val uri = relayField.text.trim()
                    updateSettings(settings.copy(customRelayUri = uri))
                    if (uri.isNotEmpty()) {
                        runCatching {
                            Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(uri), null)
                        }
                    }
                }
            }
            add(copyBtn, BorderLayout.EAST)
        }
        relayField.addActionListener {
            updateSettings(settings.copy(customRelayUri = relayField.text.trim()))
        }
        root.add(relayBox)
        root.add(Box.createVerticalStrut(16))

        // 4-Row Switch Card matching reference image
        val switchCard = RoundedPanel(14, WinPalette.CARD_BG, WinPalette.BORDER, GridLayout(0, 1)).apply {
            alignmentX = JComponent.LEFT_ALIGNMENT
            maximumSize = Dimension(Int.MAX_VALUE, 236)
        }
        swDns = EmeraldToggleSwitch(settings.strictDnsShield) { on ->
            updateSettings(settings.copy(strictDnsShield = on))
        }
        swAdblock = EmeraldToggleSwitch(settings.adBlockerEnabled) { on ->
            updateSettings(settings.copy(adBlockerEnabled = on))
        }
        swLowLatency = EmeraldToggleSwitch(settings.lowLatencyPriority) { on ->
            updateSettings(settings.copy(lowLatencyPriority = on))
        }
        swHttp3 = EmeraldToggleSwitch(settings.quicPassthrough) { on ->
            updateSettings(settings.copy(quicPassthrough = on))
        }
        allowlistSubLink.addMouseListener(object : MouseAdapter() {
            override fun mouseClicked(e: MouseEvent?) { showAllowlistDialog() }
        })

        fun switchRow(titleLbl: JLabel, subComp: JComponent?, toggle: EmeraldToggleSwitch, topDivider: Boolean): JPanel {
            val row = JPanel(BorderLayout()).apply {
                isOpaque = false
                border = BorderFactory.createCompoundBorder(
                    if (topDivider) BorderFactory.createMatteBorder(1, 0, 0, 0, WinPalette.BORDER) else BorderFactory.createEmptyBorder(),
                    BorderFactory.createEmptyBorder(12, 18, 12, 18),
                )
            }
            val left = JPanel().apply {
                layout = BoxLayout(this, BoxLayout.Y_AXIS)
                isOpaque = false
                add(titleLbl)
                if (subComp != null) {
                    add(Box.createVerticalStrut(3))
                    add(subComp)
                }
            }
            val rightWrap = JPanel(FlowLayout(FlowLayout.RIGHT, 0, 4)).apply {
                isOpaque = false
                add(toggle)
            }
            row.add(left, BorderLayout.CENTER)
            row.add(rightWrap, BorderLayout.EAST)
            return row
        }
        switchCard.add(switchRow(swDnsTitle, null, swDns, false))
        switchCard.add(switchRow(swAdblockTitle, allowlistSubLink, swAdblock, true))
        switchCard.add(switchRow(swLowLatencyTitle, null, swLowLatency, true))
        switchCard.add(switchRow(swHttp3Title, null, swHttp3, true))
        root.add(switchCard)
        root.add(Box.createVerticalStrut(14))

        // Bottom 2 Side-by-Side Cards: Security Check | Language & Privacy Policy
        val bottomGrid = JPanel(GridLayout(1, 2, 14, 0)).apply {
            isOpaque = false
            maximumSize = Dimension(Int.MAX_VALUE, 76)
            alignmentX = JComponent.LEFT_ALIGNMENT
        }
        val secCard = RoundedPanel(14, WinPalette.CARD_BG, WinPalette.BORDER, BorderLayout()).apply {
            border = BorderFactory.createEmptyBorder(14, 18, 14, 18)
            cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
            val stack = JPanel().apply {
                layout = BoxLayout(this, BoxLayout.Y_AXIS)
                isOpaque = false
                add(securityCardTitle)
                add(Box.createVerticalStrut(4))
                add(securityCardSub)
            }
            add(stack, BorderLayout.CENTER)
            addMouseListener(object : MouseAdapter() {
                override fun mouseClicked(e: MouseEvent?) { runSecurityCheckAsync() }
            })
        }
        val prefCard = RoundedPanel(14, WinPalette.CARD_BG, WinPalette.BORDER, BorderLayout()).apply {
            border = BorderFactory.createEmptyBorder(14, 18, 14, 18)
            val stack = JPanel().apply {
                layout = BoxLayout(this, BoxLayout.Y_AXIS)
                isOpaque = false
                add(langRowLabel)
                add(Box.createVerticalStrut(6))
                add(privacyRowLabel)
            }
            add(stack, BorderLayout.CENTER)
        }
        langRowLabel.addMouseListener(object : MouseAdapter() {
            override fun mouseClicked(e: MouseEvent?) { showLanguagePickerDialog() }
        })
        privacyRowLabel.addMouseListener(object : MouseAdapter() {
            override fun mouseClicked(e: MouseEvent?) { showPrivacyPolicyDialog() }
        })
        bottomGrid.add(secCard)
        bottomGrid.add(prefCard)
        root.add(bottomGrid)
        root.add(Box.createVerticalGlue())
        return root
    }

    private fun buildTeshisPanel(): JPanel {
        val root = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            background = WinPalette.BG
            border = BorderFactory.createEmptyBorder(26, 36, 24, 36)
        }

        // Top Header: Teşhis | [Bağlantıyı Test Et] [Raporu Kopyala]
        val header = JPanel(BorderLayout()).apply {
            isOpaque = false
            maximumSize = Dimension(Int.MAX_VALUE, 44)
            alignmentX = JComponent.LEFT_ALIGNMENT
            add(diagHeading, BorderLayout.WEST)
            val btns = JPanel(FlowLayout(FlowLayout.RIGHT, 10, 2)).apply {
                isOpaque = false
                diagRunBtn = PillButton(WindowsI18n.tr("btn_run_test"), true) { runDiagnosticsAsync() }
                diagCopyBtn = PillButton(WindowsI18n.tr("btn_copy_report"), false) { copyDiagnosticReport() }
                add(diagRunBtn)
                add(diagCopyBtn)
            }
            add(btns, BorderLayout.EAST)
        }
        root.add(header)
        root.add(Box.createVerticalStrut(20))

        // 2x2 Status Grid matching Teşhis reference image
        val grid = JPanel(GridLayout(2, 2, 14, 14)).apply {
            isOpaque = false
            maximumSize = Dimension(Int.MAX_VALUE, 152)
            alignmentX = JComponent.LEFT_ALIGNMENT
        }
        fun statusCard(titleLbl: JLabel, valueLbl: JLabel): RoundedPanel =
            RoundedPanel(14, WinPalette.CARD_BG, WinPalette.BORDER, BorderLayout()).apply {
                border = BorderFactory.createEmptyBorder(14, 16, 14, 16)
                val top = JPanel(FlowLayout(FlowLayout.LEFT, 8, 0)).apply {
                    isOpaque = false
                    add(StatusDot(WinPalette.EMERALD, 8))
                    add(titleLbl)
                }
                val valWrap = JPanel(FlowLayout(FlowLayout.LEFT, 16, 4)).apply {
                    isOpaque = false
                    add(valueLbl)
                }
                add(top, BorderLayout.NORTH)
                add(valWrap, BorderLayout.CENTER)
            }
        grid.add(statusCard(diagNetTitle, diagNetVal))
        grid.add(statusCard(diagDnsTitle, diagDnsVal))
        grid.add(statusCard(diagProtTitle, diagProtVal))
        grid.add(statusCard(diagPingTitle, diagPingVal))
        root.add(grid)
        root.add(Box.createVerticalStrut(18))

        // Target Results Card + Collapsible Test Settings row
        val resultsCard = RoundedPanel(14, WinPalette.CARD_BG, WinPalette.BORDER, BorderLayout()).apply {
            alignmentX = JComponent.LEFT_ALIGNMENT
        }
        resultsCard.add(targetsListPanel, BorderLayout.CENTER)

        val settingsBox = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            isOpaque = false
            border = BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, WinPalette.BORDER),
                BorderFactory.createEmptyBorder(10, 18, 12, 18),
            )
        }
        diagSettingsToggle.alignmentX = JComponent.LEFT_ALIGNMENT
        diagSettingsToggle.addMouseListener(object : MouseAdapter() {
            override fun mouseClicked(e: MouseEvent?) {
                diagSettingsDrawer.isVisible = !diagSettingsDrawer.isVisible
                updateDiagSettingsToggleText()
                resultsCard.revalidate()
                resultsCard.repaint()
            }
        })
        settingsBox.add(diagSettingsToggle)

        diagSettingsDrawer.border = BorderFactory.createEmptyBorder(10, 0, 4, 0)
        diagSettingsDrawer.alignmentX = JComponent.LEFT_ALIGNMENT
        diagTargetsField.maximumSize = Dimension(Int.MAX_VALUE, 34)
        diagDnsField.maximumSize = Dimension(Int.MAX_VALUE, 34)
        val saveBtn = PillButton(WindowsI18n.tr("btn_save"), true) {
            val targets = splitList(diagTargetsField.text).take(12).ifEmpty { listOf("cloudflare.com", "github.com", "wikipedia.org") }
            val dns = diagDnsField.text.trim().takeIf { Doh.validEndpoint(it) } ?: "https://1.1.1.1/dns-query"
            updateSettings(settings.copy(testTargets = targets, customDns = dns))
            renderDiagnosticTargets(emptyList())
            diagSettingsDrawer.isVisible = false
            updateDiagSettingsToggleText()
        }.apply { alignmentX = JComponent.LEFT_ALIGNMENT }
        diagSettingsDrawer.add(JLabel(WindowsI18n.tr("diag_targets_label")).apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.sans(11.5f); alignmentX = JComponent.LEFT_ALIGNMENT })
        diagSettingsDrawer.add(Box.createVerticalStrut(4))
        diagSettingsDrawer.add(diagTargetsField)
        diagSettingsDrawer.add(Box.createVerticalStrut(8))
        diagSettingsDrawer.add(JLabel(WindowsI18n.tr("diag_custom_dns_label")).apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.sans(11.5f); alignmentX = JComponent.LEFT_ALIGNMENT })
        diagSettingsDrawer.add(Box.createVerticalStrut(4))
        diagSettingsDrawer.add(diagDnsField)
        diagSettingsDrawer.add(Box.createVerticalStrut(10))
        diagSettingsDrawer.add(saveBtn)
        settingsBox.add(diagSettingsDrawer)
        resultsCard.add(settingsBox, BorderLayout.SOUTH)

        root.add(resultsCard)
        root.add(Box.createVerticalGlue())
        return root
    }

    private fun updateDiagSettingsToggleText() {
        val arrow = if (diagSettingsDrawer.isVisible) "v" else ">"
        diagSettingsToggle.text = "$arrow  ${WindowsI18n.tr("diag_settings_title")} · ${WindowsI18n.tr("diag_targets_count", settings.testTargets.size)}"
    }

    private fun renderDiagnosticTargets(results: List<TargetResult>) {
        targetsListPanel.removeAll()
        val items = if (results.isEmpty()) {
            settings.testTargets.map { host -> Triple(host, WinPalette.TEXT_MUTED, WindowsI18n.tr("diag_state_ready")) }
        } else {
            results.map { tr ->
                val ok = tr.tcpOk || tr.tlsStatus == 1
                val ms = when {
                    tr.tlsUs > 0L -> tr.tlsUs / 1000L
                    tr.tcp4Us > 0L -> tr.tcp4Us / 1000L
                    else -> tr.dnsUs / 1000L
                }
                val parts = ArrayList<String>(4)
                if (ms > 0L) parts.add("$ms ms")
                if (tr.tlsVersion.isNotBlank()) parts.add(tr.tlsVersion)
                if (tr.ech || tr.httpsRecord) parts.add("ECH")
                parts.add(if (ok) "OK" else "FAIL")
                Triple(tr.host, if (ok) WinPalette.EMERALD else WinPalette.WARNING, parts.joinToString(" · "))
            }
        }
        items.forEachIndexed { idx, (host, color, summary) ->
            val row = JPanel(BorderLayout()).apply {
                isOpaque = false
                maximumSize = Dimension(Int.MAX_VALUE, 44)
                border = BorderFactory.createCompoundBorder(
                    if (idx > 0) BorderFactory.createMatteBorder(1, 0, 0, 0, WinPalette.BORDER) else BorderFactory.createEmptyBorder(),
                    BorderFactory.createEmptyBorder(11, 18, 11, 18),
                )
                val left = JPanel(FlowLayout(FlowLayout.LEFT, 10, 0)).apply {
                    isOpaque = false
                    add(StatusDot(color, 8))
                    add(JLabel(host).apply { foreground = WinPalette.TEXT_PRIMARY; font = WinPalette.sans(13.5f) })
                }
                add(left, BorderLayout.WEST)
                add(JLabel(summary).apply { foreground = WinPalette.TEXT_SECONDARY; font = WinPalette.mono(12.5f) }, BorderLayout.EAST)
            }
            targetsListPanel.add(row)
        }
        targetsListPanel.revalidate()
        targetsListPanel.repaint()
    }

    private fun applyLocalizedStrings() {
        val orient = if (WindowsI18n.isRtl()) ComponentOrientation.RIGHT_TO_LEFT else ComponentOrientation.LEFT_TO_RIGHT
        frame.applyComponentOrientation(orient)
        navLabels["Kontrol"]?.text = WindowsI18n.tr("tab_control")
        navLabels["Kalkan"]?.text = WindowsI18n.tr("tab_shield")
        navLabels["Teşhis"]?.text = WindowsI18n.tr("tab_diagnostics")

        val directLbl = WindowsI18n.tr("mode_direct_dpi")
        val relayLbl = WindowsI18n.tr("mode_custom_relay")
        kontrolRoutePill.updateLabels(directLbl, relayLbl)
        kalkanRoutePill.updateLabels(directLbl, relayLbl)

        metricRouteHeader.text = "${WindowsI18n.tr("metric_route")}:"
        metricDnsHeader.text = "${WindowsI18n.tr("metric_dns")}:"
        metricPingHeader.text = "${WindowsI18n.tr("metric_ping")}:"
        metricJitterHeader.text = "${WindowsI18n.tr("metric_jitter")}:"
        shieldFooterTitle.text = WindowsI18n.tr("switch_adblock_title")

        kalkanHeading.text = WindowsI18n.tr("tab_shield")
        exitRouteLabel.text = WindowsI18n.tr("section_exit_route")
        relayTitleLabel.text = WindowsI18n.tr("label_custom_relay_uri")
        swDnsTitle.text = WindowsI18n.tr("switch_dns_title")
        swAdblockTitle.text = WindowsI18n.tr("switch_adblock_title")
        allowlistSubLink.text = "${WindowsI18n.tr("row_allowlist_title")} · ${WindowsI18n.tr("allowlist_count", settings.allowlist.size)} >"
        swLowLatencyTitle.text = WindowsI18n.tr("switch_low_latency_title")
        swHttp3Title.text = WindowsI18n.tr("switch_http3_title")
        securityCardTitle.text = WindowsI18n.tr("row_security_check")
        val stunTxt = WindowsI18n.tr(
            if (settings.tunnelMode == TunnelMode.CUSTOM_RELAY && settings.webrtcStunShield) {
                "security_badge_stun_blocked"
            } else {
                "security_badge_stun_open"
            },
        )
        securityCardSub.text = WindowsI18n.tr("security_badge_summary", stunTxt)
        langRowLabel.text = "${WindowsI18n.tr("row_language_title")}: ${WindowsI18n.displayName(settings.languageTag)}"
        privacyRowLabel.text = WindowsI18n.tr("row_privacy_policy")

        diagHeading.text = WindowsI18n.tr("tab_diagnostics")
        diagRunBtn.text = if (diagRunning) WindowsI18n.tr("btn_testing") else WindowsI18n.tr("btn_run_test")
        diagCopyBtn.text = WindowsI18n.tr("btn_copy_report")
        diagNetTitle.text = WindowsI18n.tr("diag_label_network")
        diagDnsTitle.text = WindowsI18n.tr("diag_label_dns")
        diagProtTitle.text = WindowsI18n.tr("diag_label_protection")
        diagPingTitle.text = WindowsI18n.tr("diag_label_ping_jitter")
        updateDiagSettingsToggleText()
        refreshTelemetryUi()
    }

    private fun onRouteSelected(mode: TunnelMode) {
        kontrolRoutePill.mode = mode
        kalkanRoutePill.mode = mode
        updateSettings(settings.copy(tunnelMode = mode))
    }

    private fun updateSettings(updated: WindowsDesktopSettings) {
        settings = updated
        WindowsSettingsStore.save(updated)
        controller.applySettings(updated)
        applyLocalizedStrings()
    }

    private fun toggleConnection() {
        val currentRelay = relayField.text.trim()
        if (currentRelay != settings.customRelayUri) {
            settings = settings.copy(customRelayUri = currentRelay)
            WindowsSettingsStore.save(settings)
        }
        if (controller.isConnected) {
            controller.stop()
            refreshTelemetryUi()
            syncMetricsTimer()
            return
        }
        statusTitleLabel.text = WindowsI18n.tr("status_connecting")
        Thread({
            controller.start(settings)
            SwingUtilities.invokeLater {
                refreshTelemetryUi()
                syncMetricsTimer()
            }
        }, "freedom-win-connect").apply { isDaemon = true; start() }
    }

    private fun refreshTelemetryUi() {
        val t = controller.telemetry(settings)
        heroPowerBtn.connected = t.connected
        heroPowerBtn.failClosed = t.failClosed
        transportFooterLabel.text = t.transportBadge
        launchProxyBrowserBtn.isVisible = t.connected && !t.usingWintun && t.localProxyPort > 0
        if (t.gpoBlockedProxy) {
            launchProxyBrowserBtn.text = "Tarayıcıyı Proxy ile Aç (GPO Kısıtlı)"
        } else {
            launchProxyBrowserBtn.text = "Tarayıcıyı Proxy ile Aç"
        }

        statusTitleLabel.text = when {
            t.failClosed -> WindowsI18n.tr("status_fail_closed")
            t.connected -> WindowsI18n.tr("status_connected")
            else -> WindowsI18n.tr("status_ready")
        }
        statusTitleLabel.foreground = if (t.failClosed) WinPalette.WARNING else WinPalette.TEXT_PRIMARY

        val up = controller.uptimeSeconds
        timerLabel.text = String.format(Locale.US, "%02d:%02d:%02d", up / 3600L, (up % 3600L) / 60L, up % 60L)

        metricRouteValue.text = if (settings.tunnelMode == TunnelMode.CUSTOM_RELAY) {
            WindowsI18n.tr("mode_custom_relay")
        } else {
            WindowsI18n.tr("mode_direct_dpi")
        }
        metricDnsValue.text = t.dnsProto
        metricPingValue.text = if (t.pingMs > 0L) "${t.pingMs} ms" else "-- ms"
        metricJitterValue.text = t.formattedJitter()

        shieldDot.dotColor = if (t.connected && settings.adBlockerEnabled && !t.failClosed) WinPalette.EMERALD else WinPalette.TEXT_MUTED
        shieldDot.repaint()
        shieldFooterCount.text = if (t.blockedAds > 0L) {
            "${t.blockedAds} ${WindowsI18n.tr("metric_blocked")}"
        } else {
            WindowsI18n.tr("metric_protected")
        }

        // Update Teşhis live status cards
        val transportName = if (t.usingWintun) "Ethernet (Wintun)" else "Ethernet (Proxy)"
        diagNetVal.text = if (t.connected) transportName else WindowsI18n.tr("diag_state_ready")
        diagDnsVal.text = if (t.echReady) "${t.dnsProto} · ${WindowsI18n.tr("diag_ech_ready")}" else t.dnsProto
        diagProtVal.text = if (t.connected) WindowsI18n.tr("diag_splice_active") else WindowsI18n.tr("diag_state_ready")
        diagPingVal.text = if (t.pingMs > 0L) "${t.pingMs} ms · ${t.formattedJitter()}" else "-- ms · -- ms"
    }

    private fun runSecurityCheckAsync() {
        securityCardTitle.text = WindowsI18n.tr("row_security_check_running")
        Thread({
            val audit = runCatching { WindowsPlatform.auditEnterpriseFirewall(settings.customDns) }.getOrNull()
            val q = Doh.query("cloudflare.com", 1)
            val resp = if (q != null) {
                runCatching { WindowsPlatform.dohClient().post(settings.customDns, q, 2200) }.getOrNull()
            } else null
            val ok = resp != null && resp.transport == 1
            val rtt = if (resp != null) (resp.rttUs / 1000L).coerceAtLeast(1L) else 0L
            SwingUtilities.invokeLater {
                securityCardTitle.text = WindowsI18n.tr("row_security_check")
                val stunTxt = WindowsI18n.tr(
                    if (settings.tunnelMode == TunnelMode.CUSTOM_RELAY && settings.webrtcStunShield) {
                        "security_badge_stun_blocked"
                    } else {
                        "security_badge_stun_open"
                    },
                )
                if (audit != null && (audit.sslMitmDetected || audit.dohBlocked503)) {
                    securityCardSub.foreground = WinPalette.WARNING
                    securityCardSub.text = audit.summaryBadge
                } else {
                    securityCardSub.foreground = WinPalette.TEXT_SECONDARY
                    securityCardSub.text = if (ok) {
                        "IPv6 Red · $stunTxt · DoH3 ${rtt}ms"
                    } else {
                        "IPv6 Red · $stunTxt · ${WindowsI18n.tr("audit_dns_fail")}"
                    }
                }
            }
        }, "freedom-win-sec-check").apply { isDaemon = true; start() }
    }

    private fun runDiagnosticsAsync() {
        if (diagRunning) return
        diagRunning = true
        diagRunBtn.text = WindowsI18n.tr("btn_testing")
        Thread({
            val fwAudit = runCatching { WindowsPlatform.auditEnterpriseFirewall(settings.customDns) }.getOrNull()
            val report = runCatching {
                DiagnosticSession().use { s ->
                    val env = WindowsPlatform.environment()
                    s.setEnvironment(env)
                    s.run(
                        settings.testTargets,
                        emptyList(),
                        WindowsPlatform.prober(),
                        WindowsPlatform.dohClient(),
                        listOf(settings.customDns),
                    )
                }
            }.getOrNull()
            SwingUtilities.invokeLater {
                diagRunning = false
                diagRunBtn.text = WindowsI18n.tr("btn_run_test")
                val auditTxt = fwAudit?.let { WindowsPlatform.formatFirewallAuditTr(it) }.orEmpty()
                if (report != null) {
                    lastDiagReport = buildString {
                        if (auditTxt.isNotEmpty()) {
                            appendLine(auditTxt)
                            appendLine()
                        }
                        append(Text.report(report))
                    }
                    renderDiagnosticTargets(report.run.targets)
                } else if (auditTxt.isNotEmpty()) {
                    lastDiagReport = auditTxt
                }
                if (fwAudit != null) {
                    if (fwAudit.sslMitmDetected) {
                        diagProtVal.foreground = WinPalette.WARNING
                        diagProtVal.text = "SSL-MITM (${fwAudit.mitmIssuerCn})"
                    }
                    if (fwAudit.dohBlocked503) {
                        diagDnsVal.foreground = WinPalette.WARNING
                        diagDnsVal.text = "DoH 503 Engelli"
                    }
                }
                refreshTelemetryUi()
            }
        }, "freedom-win-diag").apply { isDaemon = true; start() }
    }

    private fun copyDiagnosticReport() {
        val text = lastDiagReport.ifBlank {
            "Freedom Network v1.0.0 · Mode=${settings.tunnelMode.id} · DNS=${settings.customDns} · Targets=${settings.testTargets.joinToString(",")}"
        }
        runCatching {
            Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(text), null)
        }
    }

    private fun showAllowlistDialog() {
        val dlg = JDialog(frame, WindowsI18n.tr("dialog_allowlist_title"), true).apply {
            size = Dimension(420, 400)
            setLocationRelativeTo(frame)
            contentPane.background = WinPalette.BG
            layout = BorderLayout(10, 10)
        }
        val model = DefaultListModel<String>().apply { settings.allowlist.forEach { addElement(it) } }
        val list = JList(model).apply {
            background = WinPalette.CARD_BG
            foreground = WinPalette.TEXT_PRIMARY
            font = WinPalette.mono(13f)
            selectionBackground = WinPalette.PILL_BG
            selectionForeground = WinPalette.EMERALD
            selectionMode = ListSelectionModel.SINGLE_SELECTION
        }
        val input = JTextField().apply {
            background = WinPalette.CARD_BG
            foreground = WinPalette.TEXT_PRIMARY
            caretColor = WinPalette.EMERALD
            font = WinPalette.mono(13f)
            border = BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(WinPalette.BORDER, 1),
                BorderFactory.createEmptyBorder(8, 10, 8, 10),
            )
        }
        val addBtn = PillButton(WindowsI18n.tr("btn_add"), true) {
            val d = input.text.trim().lowercase(Locale.US).removePrefix("https://").removePrefix("http://").substringBefore('/')
            if (d.isNotEmpty() && d !in settings.allowlist) {
                val updated = settings.allowlist + d
                model.addElement(d)
                input.text = ""
                updateSettings(settings.copy(allowlist = updated))
            }
        }
        val top = JPanel(BorderLayout(8, 0)).apply {
            isOpaque = false
            border = BorderFactory.createEmptyBorder(14, 14, 0, 14)
            add(input, BorderLayout.CENTER)
            add(addBtn, BorderLayout.EAST)
        }
        val bottom = JPanel(FlowLayout(FlowLayout.RIGHT, 10, 10)).apply {
            isOpaque = false
            add(PillButton("−", false) {
                val sel = list.selectedValue ?: return@PillButton
                model.removeElement(sel)
                updateSettings(settings.copy(allowlist = settings.allowlist.filterNot { it == sel }))
            })
            add(PillButton(WindowsI18n.tr("btn_close"), true) { dlg.dispose() })
        }
        dlg.add(top, BorderLayout.NORTH)
        dlg.add(JScrollPane(list).apply { border = BorderFactory.createEmptyBorder(0, 14, 0, 14) }, BorderLayout.CENTER)
        dlg.add(bottom, BorderLayout.SOUTH)
        dlg.isVisible = true
    }

    private fun showLanguagePickerDialog() {
        val dlg = JDialog(frame, WindowsI18n.tr("dialog_language_title"), true).apply {
            size = Dimension(380, 460)
            setLocationRelativeTo(frame)
            contentPane.background = WinPalette.BG
            layout = BorderLayout(10, 10)
        }
        val options = listOf(WindowsLocaleOption("", WindowsI18n.tr("language_system_default"))) + WindowsI18n.SUPPORTED_LOCALES
        val model = DefaultListModel<String>().apply { options.forEach { addElement(it.nativeName) } }
        val list = JList(model).apply {
            background = WinPalette.CARD_BG
            foreground = WinPalette.TEXT_PRIMARY
            font = WinPalette.sans(13.5f)
            selectionBackground = WinPalette.PILL_BG
            selectionForeground = WinPalette.EMERALD
            selectedIndex = options.indexOfFirst { it.tag == settings.languageTag }.coerceAtLeast(0)
        }
        val bottom = JPanel(FlowLayout(FlowLayout.RIGHT, 10, 10)).apply {
            isOpaque = false
            add(PillButton(WindowsI18n.tr("btn_close"), false) { dlg.dispose() })
            add(PillButton(WindowsI18n.tr("btn_save"), true) {
                val picked = options.getOrNull(list.selectedIndex)?.tag ?: ""
                WindowsI18n.setLanguageTag(picked)
                updateSettings(settings.copy(languageTag = picked))
                dlg.dispose()
            })
        }
        dlg.add(JScrollPane(list).apply { border = BorderFactory.createEmptyBorder(14, 14, 0, 14) }, BorderLayout.CENTER)
        dlg.add(bottom, BorderLayout.SOUTH)
        dlg.isVisible = true
    }

    private fun showPrivacyPolicyDialog() {
        val dlg = JDialog(frame, WindowsI18n.tr("dialog_privacy_title"), true).apply {
            size = Dimension(460, 320)
            setLocationRelativeTo(frame)
            contentPane.background = WinPalette.BG
            layout = BorderLayout(10, 10)
        }
        val body = JTextArea(WindowsI18n.tr("dialog_privacy_body")).apply {
            isEditable = false
            lineWrap = true
            wrapStyleWord = true
            background = WinPalette.CARD_BG
            foreground = WinPalette.TEXT_PRIMARY
            font = WinPalette.sans(13f)
            border = BorderFactory.createEmptyBorder(16, 16, 16, 16)
        }
        val bottom = JPanel(FlowLayout(FlowLayout.RIGHT, 12, 10)).apply {
            isOpaque = false
            add(PillButton(WindowsI18n.tr("btn_close"), true) { dlg.dispose() })
        }
        dlg.add(JScrollPane(body).apply { border = BorderFactory.createEmptyBorder(14, 14, 0, 14) }, BorderLayout.CENTER)
        dlg.add(bottom, BorderLayout.SOUTH)
        dlg.isVisible = true
    }

    fun showWindow() {
        frame.setLocationRelativeTo(null)
        frame.isVisible = true
    }
}

fun main(args: Array<String>) {
    if (args.any {
            it == "--cli" || it == "--help" || it == "-h" || it == "--self-test" ||
                it == "--audit" || it == "--relay-server" || it == "--probe-port" || it == "--probe-ws"
        }
    ) {
        exitProcess(runCli(args.toList()))
    }
    val unsupported = unsupportedWindowsReason()
    if (unsupported != null) {
        System.err.println(unsupported)
        runCatching {
            javax.swing.JOptionPane.showMessageDialog(
                null,
                unsupported,
                "Freedom Network",
                javax.swing.JOptionPane.ERROR_MESSAGE,
            )
        }
        exitProcess(2)
    }
    SwingUtilities.invokeLater { MainWindow().showWindow() }
}

/**
 * Freedom Network supports only 64-bit Windows 10 and Windows 11 (both report os.version 10.0).
 * Returns a user-facing reason when this machine is outside that range, or null when it is fine.
 * Non-Windows hosts (CI, tests) are not checked.
 */
internal fun unsupportedWindowsReason(
    osName: String = System.getProperty("os.name").orEmpty(),
    osVersion: String = System.getProperty("os.version").orEmpty(),
    osArch: String = System.getProperty("os.arch").orEmpty(),
): String? {
    if (!osName.startsWith("Windows", ignoreCase = true)) return null
    val major = osVersion.substringBefore('.').toIntOrNull() ?: 0
    if (major < 10) {
        return "Freedom Network yalnızca Windows 10 ve Windows 11 üzerinde çalışır " +
            "(this app needs Windows 10 or 11). Bu sistem: $osName $osVersion"
    }
    val arch = osArch.lowercase(Locale.ROOT)
    if (arch !in setOf("amd64", "x86_64")) { // freedom.dll is built for x86_64 only
        return "Freedom Network yalnızca 64 bit Windows üzerinde çalışır " +
            "(this app needs 64-bit Windows). Bu sistem: $osArch"
    }
    return null
}
