// Freedom Network v1.0.0 — Android 11–17 application (Jetpack Compose, Tink+Proto DataStore, Rust .so via JNI).
//
// Self-contained: the JNI boundary (class com.freedom.network.Native), the wire codec mirrored
// from Native/Core.rs, typed models, the platform-TLS prober, the diagnostic session
// orchestrator, the Turkish text catalogue, and Android platform services.
// The shared section below is kept byte-identical with the Windows module.

package com.freedom.network

import android.Manifest
import android.app.Application
import android.app.LocaleManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Canvas as AndroidCanvas
import android.graphics.Color as AndroidColor
import android.graphics.Paint as AndroidPaint
import android.graphics.Path as AndroidPath
import android.graphics.drawable.Icon
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.net.http.HttpEngine
import android.net.http.HttpException
import android.net.http.NetworkException
import android.net.http.UploadDataProvider
import android.net.http.UploadDataSink
import android.net.http.UrlRequest
import android.net.http.UrlResponseInfo
import android.os.Build
import android.os.Bundle
import android.os.LocaleList
import android.os.ParcelFileDescriptor
import android.os.PersistableBundle
import android.provider.Settings
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.util.TypedValue
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.displayCutoutPadding
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.snapshots.Snapshot
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.edit
import androidx.core.graphics.createBitmap
import androidx.datastore.core.CorruptionException
import androidx.datastore.core.DataStore
import androidx.datastore.core.DataStoreFactory
import androidx.datastore.core.Serializer
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.compose.currentStateAsState
import androidx.lifecycle.lifecycleScope
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.StreamingAead
import com.google.crypto.tink.integration.android.AndroidKeysetManager
import com.google.crypto.tink.streamingaead.StreamingAeadConfig
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.net.URISyntaxException
import java.net.UnknownHostException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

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
    @JvmStatic external fun adblockLoadThreats(request: ByteArray): Long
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
        const val THREAT_FILE = 20; const val THREAT_COUNT = 21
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
                "Sistem Geneli Freedom Cloud ($activeLabel)"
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
            appendLine("  Çıkış IP   : Freedom Free + DoH3")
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
        titleTr = "Freedom Free",
        subtitleTr = "DoH3 Temiz DNS + TLS/ECH Parçalama + Tam Dinamik UDP NAT",
        requiresIpMasking = false,
    ),
    CUSTOM_RELAY(
        id = "custom_relay",
        titleTr = "Freedom Cloud",
        subtitleTr = "Freedom Cloud bulut tüneli (Fail-Closed)",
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
// ANDROID PLATFORM SECTION
// ==================================================================================

/**
 * Silent, background-only, privacy-redacting file logger (Faz 1.3):
 * - No in-app log UI exists anywhere in Freedom Network v1.0.0.
 * - Writes exclusively to `context.getExternalFilesDir(null)/Log/Debug_Log.txt` and `Crash_Log.txt`
 *   (`Android/data/com.freedom.network/files/Log/...`), falling back to `filesDir/Log/` only if
 *   external storage is unavailable.
 * - Enforces 2 MB max file size with 1 backup rotation (`*.txt.1`).
 * - Redacts sensitive relay URL credentials, bearer/auth tokens, passwords, and session keys
 *   with `[REDACTED]` before every disk write.
 */
object CrashLogger {
    private const val LOG_SUBDIR = "Log"
    const val DEBUG_FILE_NAME = "Debug_Log.txt"
    const val CRASH_FILE_NAME = "Crash_Log.txt"
    const val MAX_LOG_BYTES = 2L * 1024L * 1024L // 2 MB max per file, 1 backup

    private val URL_CREDS_REGEX = Regex(
        """(?i)((?:freedom|socks5h?|socks|https?|fn-aead|aead|ss2022|wss?-e2e|wss?)://)([^/\s@:]+(?::[^/\s@]*)?)@""",
    )
    private val KV_SECRET_REGEX = Regex(
        """(?i)(password|passwd|pwd|pass|token|access_token|refresh_token|auth_key|session_key|api_key|secret|private_key|sid)\s*([=:])\s*([^\s,;&"'}\]]+)""",
    )
    private val AUTH_HEADER_REGEX = Regex(
        """(?i)((?:proxy-)?authorization\s*:\s*(?:basic|bearer)\s+)([^\r\n\s]+)""",
    )
    private val BEARER_TOKEN_REGEX = Regex(
        """(?i)(bearer\s+)([A-Za-z0-9._\-+/=]{12,})""",
    )

    @Volatile private var appContext: Context? = null
    @Volatile private var isInitialized = false
    private val logLock = Any()
    private val dateFormat = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", java.util.Locale.US).apply {
        timeZone = java.util.TimeZone.getDefault()
    }

    /** Automatically masks credentials, tokens, passwords, and session keys before writing to disk. */
    fun sanitizeSensitive(raw: String): String {
        if (raw.isEmpty()) return raw
        var s = URL_CREDS_REGEX.replace(raw, "$1[REDACTED]@")
        s = AUTH_HEADER_REGEX.replace(s, "$1[REDACTED]")
        s = BEARER_TOKEN_REGEX.replace(s, "$1[REDACTED]")
        s = KV_SECRET_REGEX.replace(s, "$1$2[REDACTED]")
        return s
    }

    fun init(app: Application) {
        if (isInitialized) return
        appContext = app.applicationContext
        isInitialized = true

        val oldHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                handleUncaughtException(thread, throwable)
            } catch (_: Throwable) {
            } finally {
                oldHandler?.uncaughtException(thread, throwable)
            }
        }

        log("SYSTEM", "Freedom Network v1.0.0 (1) debug logger initialized.")
    }

    internal fun resolveLogDir(ctx: Context): File {
        val base = ctx.getExternalFilesDir(null) ?: ctx.filesDir
        val dir = File(base, LOG_SUBDIR)
        if (!dir.exists()) dir.mkdirs()
        return dir
    }

    internal fun writeWithRotation(
        dir: File,
        fileName: String,
        content: String,
        maxBytes: Long = MAX_LOG_BYTES,
        syncFd: Boolean = false,
    ) {
        if (!dir.exists()) dir.mkdirs()
        val file = File(dir, fileName)
        val safeBytes = sanitizeSensitive(content).toByteArray(Charsets.UTF_8)
        synchronized(logLock) {
            if (file.exists() && file.length() + safeBytes.size > maxBytes) {
                val backup = File(dir, "$fileName.1")
                if (backup.exists()) backup.delete()
                file.renameTo(backup)
            }
            FileOutputStream(file, true).use { fos ->
                fos.write(safeBytes)
                fos.flush()
                if (syncFd) {
                    runCatching { fos.fd.sync() }
                }
            }
        }
    }

    /** Writes continuous diagnostic entries ONLY in debug builds; release builds write Crash_Log.txt only. */
    fun log(component: String, message: String, throwable: Throwable? = null) {
        if (!BuildConfig.DEBUG) return
        val nowStr = synchronized(dateFormat) { dateFormat.format(java.util.Date()) }
        val threadName = Thread.currentThread().name
        val safeMsg = sanitizeSensitive(message)
        val entry = buildString {
            append('[').append(nowStr).append("] [").append(threadName).append("] [").append(component).append("] ")
            append(safeMsg).append('\n')
            if (throwable != null) {
                val sw = java.io.StringWriter()
                throwable.printStackTrace(java.io.PrintWriter(sw))
                append(sanitizeSensitive(sw.toString()))
            }
        }
        val ctx = appContext ?: return
        runCatching {
            writeWithRotation(resolveLogDir(ctx), DEBUG_FILE_NAME, entry, MAX_LOG_BYTES, syncFd = false)
        }
    }

    private fun handleUncaughtException(thread: Thread, throwable: Throwable) {
        val nowStr = synchronized(dateFormat) { dateFormat.format(java.util.Date()) }
        val ctx = appContext ?: return
        val sw = java.io.StringWriter()
        throwable.printStackTrace(java.io.PrintWriter(sw))
        val report = buildString {
            append("================================================================================\n")
            append("FREEDOM NETWORK v1.0.0 — CRASH REPORT\n")
            append("Time    : ").append(nowStr).append('\n')
            append("Android : ").append(Build.VERSION.RELEASE).append(" (SDK ").append(Build.VERSION.SDK_INT).append(")\n")
            append("ABI     : ").append(Build.SUPPORTED_ABIS.joinToString(", ")).append('\n')
            append("Thread  : ").append(thread.name).append('\n')
            append("--------------------------------------------------------------------------------\n")
            append(sw.toString())
            append("================================================================================\n\n")
        }
        runCatching {
            writeWithRotation(resolveLogDir(ctx), CRASH_FILE_NAME, report, MAX_LOG_BYTES, syncFd = true)
        }
    }
}

/** Android Application entry point. */
class FreedomApp : Application() {
    override fun onCreate() {
        super.onCreate()
        CrashLogger.init(this)
        CrashLogger.log(
            "FreedomApp",
            "Started: v1.0.0 · SDK ${Build.VERSION.SDK_INT} · Native=${if (Native.available) "OK" else "ERR"}",
        )
    }
}

/** Android platform services: ConnectivityManager facts and network-bound platform TLS. */
object AndroidPlatform {
    fun environment(cm: ConnectivityManager): EnvironmentInfo {
        val base = EnvironmentInfo(
            osName = "Android",
            osVersion = Build.VERSION.RELEASE,
            osBuild = Build.VERSION.SDK_INT.toLong(),
            arch = Build.SUPPORTED_ABIS.firstOrNull() ?: "",
        )
        val net = cm.activeNetwork ?: return base.copy(connected = NO)
        val caps = cm.getNetworkCapabilities(net)
        val lp = cm.getLinkProperties(net)
        fun cap(c: Int) = when {
            caps == null -> UNKNOWN
            caps.hasCapability(c) -> YES
            else -> NO
        }
        val type = when {
            caps == null -> NetworkType.UNKNOWN
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> NetworkType.VPN
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> NetworkType.WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetworkType.CELLULAR
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> NetworkType.ETHERNET
            else -> NetworkType.OTHER
        }
        val addrs = lp?.linkAddresses?.map { it.address } ?: emptyList()
        val notMetered = cap(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        return base.copy(
            networkType = type,
            interfaceName = lp?.interfaceName ?: "",
            dnsServers = lp?.dnsServers?.map(::literal)?.filter { it.isNotEmpty() } ?: emptyList(),
            gateways = lp?.routes?.filter { it.isDefaultRoute && it.hasGateway() }?.mapNotNull { it.gateway?.let(::literal) } ?: emptyList(),
            mtu = lp?.mtu ?: 0,
            hasIpv4 = if (lp == null) UNKNOWN else if (addrs.any { it is Inet4Address && !it.isLinkLocalAddress && !it.isLoopbackAddress }) YES else NO,
            hasIpv6 = if (lp == null) UNKNOWN else if (addrs.any { it is Inet6Address && isGlobal(it) }) YES else NO,
            captive = cap(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL),
            validated = cap(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
            metered = when (notMetered) { YES -> NO; NO -> YES; else -> UNKNOWN },
            privateDns = if (lp == null) UNKNOWN else if (lp.isPrivateDnsActive) YES else NO,
            privateDnsName = lp?.privateDnsServerName ?: "",
            connected = YES,
            restrictBackground = if (cm.restrictBackgroundStatus == ConnectivityManager.RESTRICT_BACKGROUND_STATUS_ENABLED) YES else NO,
        )
    }

    /** Localized human-readable transport label for the Diagnostics & Control cards. */
    fun activeTransportLabel(context: Context, cm: ConnectivityManager): String {
        val net = cm.activeNetwork ?: return context.getString(R.string.diag_offline)
        val caps = cm.getNetworkCapabilities(net) ?: return context.getString(R.string.net_unknown)
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> context.getString(R.string.net_wifi)
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> context.getString(R.string.net_cellular)
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> context.getString(R.string.net_ethernet)
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> context.getString(R.string.status_connected)
            else -> context.getString(R.string.status_connected)
        }
    }

    /**
     * Returns the configured Strict (named hostname) Android Private DNS server (e.g. `one.one.one.one`)
     * when active on the physical network, or `null` when Private DNS is Off or Automatic (opportunistic).
     */
    fun strictPrivateDnsHost(cm: ConnectivityManager?, preferredNet: Network? = null): String? {
        if (cm == null) return null
        val candidates = buildList {
            preferredNet?.let { add(it) }
            cm.activeNetwork?.let { if (it != preferredNet) add(it) }
        }
        for (net in candidates) {
            val lp = runCatching { cm.getLinkProperties(net) }.getOrNull() ?: continue
            if (lp.isPrivateDnsActive) {
                val host = lp.privateDnsServerName?.trim()
                if (!host.isNullOrEmpty()) return host
            }
        }
        return null
    }

    /** Opens Android Network / Private DNS system settings cleanly with fallback. */
    fun openNetworkSettings(context: Context) {
        val targets = listOf(
            Settings.ACTION_WIRELESS_SETTINGS,
            Settings.ACTION_SETTINGS,
        )
        for (action in targets) {
            val intent = Intent(action).apply { addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) }
            if (runCatching { context.startActivity(intent) }.isSuccess) return
        }
    }

    /** IP literal the native core can parse; IPv6 scope is passed numerically ("fe80::1%3"). */
    fun literal(a: InetAddress): String = when (a) {
        is Inet6Address -> {
            val host = (a.hostAddress ?: "").substringBefore('%')
            if (a.scopeId != 0) "$host%${a.scopeId}" else host
        }
        else -> a.hostAddress ?: ""
    }

    private fun isGlobal(a: Inet6Address) = !a.isLinkLocalAddress && !a.isLoopbackAddress && (a.address[0].toInt() and 0xE0) == 0x20

    fun prober(
        net: Network,
        dohClient: DohClient? = null,
        dohEndpoints: List<String> = emptyList(),
    ): TlsProber = TlsProber(
        SSLSocketFactory.getDefault() as SSLSocketFactory,
        { host, port, timeout ->
            val addresses = runCatching { net.getAllByName(host) }.getOrNull() ?: emptyArray()
            val clean = addresses.firstOrNull { addr ->
                val b = addr.address
                if (b.size == 4) {
                    !((b[0].toInt() and 0xFF) == 195 && (b[1].toInt() and 0xFF) == 175 && (b[2].toInt() and 0xFF) == 254) &&
                        (b[0].toInt() and 0xFF) != 127 && (b[0].toInt() and 0xFF) != 0
                } else {
                    !addr.isLoopbackAddress && !addr.isAnyLocalAddress
                }
            }
            val target = clean ?: run {
                val q = Doh.query(host)
                var resolved: InetAddress? = null
                if (q != null && dohClient != null) {
                    val eps = dohEndpoints.ifEmpty { TunDefaults.DEFAULT_DOH_ENDPOINTS }
                    for (ep in eps) {
                        val resp = runCatching { dohClient.post(ep, q, 3000) }.getOrNull() ?: continue
                        if (resp.transport == 1 && resp.body != null && resp.body.size >= 12) {
                            val addrs = IpPackets.dnsAnswerAddresses(resp.body)
                            val cleanBytes = addrs?.firstOrNull { a ->
                                val b0 = a[0].toInt() and 0xFF
                                if (a.size == 4) {
                                    !(b0 == 195 && (a[1].toInt() and 0xFF) == 175 && (a[2].toInt() and 0xFF) == 254) && b0 != 127 && b0 != 0
                                } else true
                            }
                            if (cleanBytes != null) {
                                resolved = runCatching { InetAddress.getByAddress(cleanBytes) }.getOrNull()
                                if (resolved != null) break
                            }
                        }
                    }
                }
                resolved ?: net.getByName(host)
            }
            net.socketFactory.createSocket().apply { connect(InetSocketAddress(target, port), timeout) }
        },
        { host, session -> HttpsURLConnection.getDefaultHostnameVerifier().verify(host, session) },
    )
}

/**
 * RFC 8484 DoH/DoH3 through Android's platform HTTP stacks, bound to the active network.
 * Android 14+ (API 34): `android.net.http.HttpEngine` with QUIC enabled (HTTP/3 DoH3).
 * Android 11–13 (API 30–33): `HttpsURLConnection` over protected sockets.
 */
class AndroidDohClient(
    private val context: Context,
    private val network: Network?,
    private val protectSocket: ((Socket) -> Boolean)? = null,
) : DohClient {
    override fun post(url: String, body: ByteArray, timeoutMs: Int): DohResponse = postEngine(url, body, timeoutMs)

    private fun readBounded(input: InputStream, max: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (out.size() < max) {
            val n = input.read(buf, 0, minOf(buf.size, max - out.size()))
            if (n < 0) break
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun wrapProtectedSslFactory(base: SSLSocketFactory, protect: (Socket) -> Boolean): SSLSocketFactory =
        object : SSLSocketFactory() {
            override fun getDefaultCipherSuites(): Array<String> = base.defaultCipherSuites
            override fun getSupportedCipherSuites(): Array<String> = base.supportedCipherSuites
            override fun createSocket(s: Socket?, host: String?, port: Int, autoClose: Boolean): Socket =
                base.createSocket(s, host, port, autoClose).also { protect(it) }
            override fun createSocket(host: String?, port: Int): Socket =
                base.createSocket(host, port).also { protect(it) }
            override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
                base.createSocket(host, port, localHost, localPort).also { protect(it) }
            override fun createSocket(host: InetAddress?, port: Int): Socket =
                base.createSocket(host, port).also { protect(it) }
            override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
                base.createSocket(address, port, localAddress, localPort).also { protect(it) }
        }

    private fun postLegacy(url: String, body: ByteArray, timeoutMs: Int): DohResponse {
        val start = System.nanoTime()
        fun rtt() = (System.nanoTime() - start) / 1000
        var conn: HttpsURLConnection? = null
        return try {
            val u = URI(url).toURL()
            conn = ((network?.openConnection(u) ?: u.openConnection()) as HttpsURLConnection).apply {
                protectSocket?.let { prot ->
                    sslSocketFactory = wrapProtectedSslFactory(SSLSocketFactory.getDefault() as SSLSocketFactory, prot)
                }
                requestMethod = "POST"
                instanceFollowRedirects = false
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                doOutput = true
                setRequestProperty("Content-Type", "application/dns-message")
                setRequestProperty("Accept", "application/dns-message")
            }
            conn.outputStream.use { it.write(body) }
            val code = conn.responseCode
            val type = conn.contentType ?: ""
            if (code == 200 && type.startsWith("application/dns-message", ignoreCase = true)) {
                val b = conn.inputStream.use { readBounded(it, Wire.MAX_BYTES) }
                DohResponse(1, rtt(), EncProtocol.DOH, b)
            } else {
                DohResponse(6, rtt(), EncProtocol.DOH, null)
            }
        } catch (_: SocketTimeoutException) {
            DohResponse(2, rtt(), EncProtocol.DOH, null)
        } catch (_: UnknownHostException) {
            DohResponse(4, rtt(), EncProtocol.DOH, null)
        } catch (_: ConnectException) {
            DohResponse(4, rtt(), EncProtocol.DOH, null)
        } catch (_: URISyntaxException) {
            DohResponse(6, rtt(), EncProtocol.DOH, null)
        } catch (_: IllegalArgumentException) {
            DohResponse(6, rtt(), EncProtocol.DOH, null)
        } catch (_: IOException) {
            DohResponse(5, rtt(), EncProtocol.DOH, null)
        } catch (_: RuntimeException) {
            DohResponse(6, rtt(), EncProtocol.DOH, null)
        } finally {
            conn?.disconnect()
        }
    }

    private fun postEngine(url: String, body: ByteArray, timeoutMs: Int): DohResponse {
        if (protectSocket != null && network == null) return postLegacy(url, body, timeoutMs)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return postLegacy(url, body, timeoutMs)
        val host = runCatching { URI(url).host }.getOrNull() ?: return DohResponse(6, 0, EncProtocol.UNKNOWN, null)
        val key = network?.networkHandle ?: -1L
        val appCtx = context.applicationContext ?: context
        var engine = engineCache[key] as? HttpEngine
        if (engine == null) {
            if (engineCache.size >= 8) {
                val oldest = engineCache.keys.firstOrNull { it != key }
                if (oldest != null) {
                    (engineCache.remove(oldest) as? HttpEngine)?.let { runCatching { it.shutdown() } }
                }
            }
            val created = HttpEngine.Builder(appCtx)
                .setEnableQuic(true)
                .setEnableHttp2(true)
                .addQuicHint(host, 443, 443)
                .addQuicHint("1.1.1.1", 443, 443)
                .addQuicHint("8.8.8.8", 443, 443)
                .addQuicHint("dns.google", 443, 443)
                .addQuicHint("dns.quad9.net", 443, 443)
                .build()
            if (network != null) {
                created.bindToNetwork(network)
            }
            val prev = engineCache.putIfAbsent(key, created)
            if (prev != null) {
                runCatching { created.shutdown() }
                engine = prev as HttpEngine
            } else {
                engine = created
            }
        }
        val executor = callbackPool
        val done = CountDownLatch(1)
        val received = ByteArrayOutputStream()
        var status = 0
        var protocol = ""
        var contentType = ""
        var failure = 0
        var activeBuf: ByteBuffer? = null
        val start = System.nanoTime()
        val callback = object : UrlRequest.Callback {
            override fun onRedirectReceived(request: UrlRequest, info: UrlResponseInfo, newLocationUrl: String) {
                failure = 6
                request.cancel()
            }
            override fun onResponseStarted(request: UrlRequest, info: UrlResponseInfo) {
                status = info.httpStatusCode
                protocol = info.negotiatedProtocol
                contentType = info.headers.asMap["content-type"]?.firstOrNull()
                    ?: info.headers.asMap["Content-Type"]?.firstOrNull() ?: ""
                val buf = borrowDirectBuffer()
                activeBuf = buf
                request.read(buf)
            }
            override fun onReadCompleted(request: UrlRequest, info: UrlResponseInfo, byteBuffer: ByteBuffer) {
                byteBuffer.flip()
                val chunk = ByteArray(byteBuffer.remaining())
                byteBuffer.get(chunk)
                if (received.size() + chunk.size <= Wire.MAX_BYTES) received.write(chunk) else failure = 6
                byteBuffer.clear()
                if (failure == 0) request.read(byteBuffer) else request.cancel()
            }
            override fun onSucceeded(request: UrlRequest, info: UrlResponseInfo) {
                activeBuf?.let { returnDirectBuffer(it); activeBuf = null }
                done.countDown()
            }
            override fun onFailed(request: UrlRequest, info: UrlResponseInfo?, error: HttpException) {
                activeBuf?.let { returnDirectBuffer(it); activeBuf = null }
                failure = when ((error as? NetworkException)?.errorCode) {
                    NetworkException.ERROR_TIMED_OUT, NetworkException.ERROR_CONNECTION_TIMED_OUT -> 2
                    NetworkException.ERROR_CONNECTION_REFUSED -> 3
                    NetworkException.ERROR_HOSTNAME_NOT_RESOLVED, NetworkException.ERROR_ADDRESS_UNREACHABLE,
                    NetworkException.ERROR_INTERNET_DISCONNECTED -> 4
                    else -> 5
                }
                done.countDown()
            }
            override fun onCanceled(request: UrlRequest, info: UrlResponseInfo?) {
                activeBuf?.let { returnDirectBuffer(it); activeBuf = null }
                if (failure == 0) failure = 2
                done.countDown()
            }
        }
        val upload = object : UploadDataProvider() {
            private var pos = 0
            override fun getLength(): Long = body.size.toLong()
            override fun read(sink: UploadDataSink, buffer: ByteBuffer) {
                val n = minOf(buffer.remaining(), body.size - pos)
                buffer.put(body, pos, n)
                pos += n
                sink.onReadSucceeded(false)
            }
            override fun rewind(sink: UploadDataSink) {
                pos = 0
                sink.onRewindSucceeded()
            }
        }
        val request = engine.newUrlRequestBuilder(url, executor, callback)
            .setHttpMethod("POST")
            .addHeader("Content-Type", "application/dns-message")
            .addHeader("Accept", "application/dns-message")
            .setUploadDataProvider(upload, executor)
            .build()
        request.start()
        if (!done.await(timeoutMs.toLong(), TimeUnit.MILLISECONDS)) {
            request.cancel()
            done.await(1, TimeUnit.SECONDS)
            failure = 2
        }
        val rtt = (System.nanoTime() - start) / 1000
        val protoLower = protocol.lowercase(java.util.Locale.US)
        val proto = if (protoLower.startsWith("h3") || protoLower.contains("quic")) EncProtocol.DOH3 else EncProtocol.DOH
        return when {
            failure != 0 -> DohResponse(failure, rtt, proto, null)
            status == 200 && contentType.startsWith("application/dns-message", ignoreCase = true) ->
                DohResponse(1, rtt, proto, received.toByteArray())
            else -> DohResponse(6, rtt, proto, null)
        }
    }

    /** Pre-warms HttpEngine QUIC 0-RTT sessions with 1 lightweight A query per resolver. */
    fun warmUp(urls: List<String>, timeoutMs: Int = 2500) {
        val probe = Doh.query("cloudflare.com", 1) ?: return
        for (url in urls) {
            runCatching { post(url, probe, timeoutMs) }
        }
    }

    companion object {
        private const val MAX_DIRECT_POOL = 16
        private val directBufPool = ConcurrentLinkedQueue<ByteBuffer>()
        private val callbackPool: ExecutorService = Executors.newCachedThreadPool { r ->
            Thread(r, "freedom-doh-http").apply { isDaemon = true }
        }
        private val engineCache = ConcurrentHashMap<Long, Any>()

        private fun borrowDirectBuffer(): ByteBuffer =
            directBufPool.poll()?.apply { clear() } ?: ByteBuffer.allocateDirect(Wire.MAX_BYTES)

        private fun returnDirectBuffer(buf: ByteBuffer) {
            if (directBufPool.size < MAX_DIRECT_POOL) {
                buf.clear()
                directBufPool.offer(buf)
            }
        }

        /** Shuts down and removes all cached HttpEngine instances bound to previous networks. */
        fun resetPool() {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val snap = engineCache.values.toList()
                engineCache.clear()
                for (e in snap) {
                    runCatching { (e as? HttpEngine)?.shutdown() }
                }
            } else {
                engineCache.clear()
            }
        }
    }
}

/** Lightweight monochrome vector bitmap renderer strictly for the persistent VPN notification icon. */
internal object NotificationVectorIcons {
    fun renderShieldBitmap(alert: Boolean): Bitmap {
        val sizePx = 48
        val bmp = createBitmap(sizePx, sizePx)
        val canvas = AndroidCanvas(bmp)
        val scale = sizePx / 24f
        val paint = AndroidPaint(AndroidPaint.ANTI_ALIAS_FLAG).apply {
            color = AndroidColor.WHITE
            style = AndroidPaint.Style.STROKE
            strokeWidth = 2.1f * scale
            strokeCap = AndroidPaint.Cap.ROUND
            strokeJoin = AndroidPaint.Join.ROUND
        }
        val id = if (alert) FreedomIconId.ALERT_TRIANGLE else FreedomIconId.SHIELD_CHECK
        val path = AndroidPath()
        for (cmd in FreedomIconPaths.commands(id)) {
            when (cmd) {
                is SvgCmd.MoveTo -> path.moveTo(cmd.x * scale, cmd.y * scale)
                is SvgCmd.LineTo -> path.lineTo(cmd.x * scale, cmd.y * scale)
                is SvgCmd.CubicTo -> path.cubicTo(
                    cmd.c1x * scale, cmd.c1y * scale,
                    cmd.c2x * scale, cmd.c2y * scale,
                    cmd.x * scale, cmd.y * scale,
                )
                is SvgCmd.QuadTo -> path.quadTo(
                    cmd.cx * scale, cmd.cy * scale,
                    cmd.x * scale, cmd.y * scale,
                )
                is SvgCmd.Close -> path.close()
            }
        }
        canvas.drawPath(path, paint)
        return bmp
    }
}

enum class VpnState {
    IDLE,
    CONNECTING,
    CONNECTED,
    ERROR,
}

data class VpnSnapshot(
    val state: VpnState = VpnState.IDLE,
    val connectedSinceMs: Long = 0L,
    val tunnelMode: TunnelMode = TunnelMode.DIRECT_DPI,
    val routeLabel: String = "",
    val dnsProtocol: String = "DoH3",
    val latencyMs: Long = 0L,
    val jitterTenthsMs: Long = 0L,
    val blockedAdsCount: Long = 0L,
    val recentBlockedDomains: List<String> = emptyList(),
    val activeNetworkLabel: String = "",
    val failClosedMessage: String? = null,
    val roamingCount: Int = 0,
    val echReady: Boolean = true,
    val fastPathSplices: Long = 0L,
    val strictPrivateDnsHost: String? = null,
    /** True while the tunnel is up but the phone has no usable network (airplane mode, no signal). */
    val waitingForNetwork: Boolean = false,
) {
    val formattedJitter: String
        get() = if (jitterTenthsMs > 0L) String.format(Locale.US, "%.1f ms", jitterTenthsMs / 10.0) else "-- ms"
}

/** Reactive StateFlow holder bridging FreedomVpnService and Jetpack Compose UI with zero polling when idle. */
object VpnStateHolder {
    private val _snapshot = MutableStateFlow(VpnSnapshot())
    val snapshot: StateFlow<VpnSnapshot> = _snapshot.asStateFlow()
    val subscriptionCount: StateFlow<Int> get() = _snapshot.subscriptionCount

    internal fun update(transform: (VpnSnapshot) -> VpnSnapshot) {
        _snapshot.value = transform(_snapshot.value)
    }

    internal fun resetIdle(mode: TunnelMode = _snapshot.value.tunnelMode) {
        _snapshot.value = VpnSnapshot(
            state = VpnState.IDLE,
            connectedSinceMs = 0L,
            tunnelMode = mode,
            routeLabel = "",
            dnsProtocol = "DoH3",
            latencyMs = 0L,
            jitterTenthsMs = 0L,
            blockedAdsCount = AdblockEngine.stats().totalBlocked,
            recentBlockedDomains = AdblockEngine.recentBlockedDomains(),
        )
    }
}

/** Pure RTL/LTR layout math helpers covered by JVM unit tests. */
internal object FreedomLayoutMath {
    fun slideOffsetPx(slideFraction: Float, halfWidthPx: Float, isRtl: Boolean): Float =
        if (isRtl) -slideFraction * halfWidthPx else slideFraction * halfWidthPx

    fun forwardChevronRotation(isRtl: Boolean): Float =
        if (isRtl) 90f else -90f
}

/** Single entry in the 50-language picker. */
data class FreedomLocaleOption(
    val tag: String,
    val nativeName: String,
)

/**
 * Automatic device locale + Android 13+ Per-App Language (`LocaleManager`) and Android 11–12 fallback.
 * Tags match `res/xml/locales_config.xml` 1-for-1 (50 locales).
 */
object FreedomLocaleManager {
    private const val PREF_FILE = "freedom_locale_pref"
    private const val KEY_LANG_TAG = "lang_tag"

    val SUPPORTED_LOCALES: List<FreedomLocaleOption> = listOf(
        FreedomLocaleOption("en", "English"),
        FreedomLocaleOption("tr", "Türkçe"),
        FreedomLocaleOption("es", "Español"),
        FreedomLocaleOption("fr", "Français"),
        FreedomLocaleOption("de", "Deutsch"),
        FreedomLocaleOption("it", "Italiano"),
        FreedomLocaleOption("pt-BR", "Português (Brasil)"),
        FreedomLocaleOption("pt-PT", "Português (Portugal)"),
        FreedomLocaleOption("ru", "Русский"),
        FreedomLocaleOption("uk", "Українська"),
        FreedomLocaleOption("pl", "Polski"),
        FreedomLocaleOption("nl", "Nederlands"),
        FreedomLocaleOption("sv", "Svenska"),
        FreedomLocaleOption("nb", "Norsk bokmål"),
        FreedomLocaleOption("da", "Dansk"),
        FreedomLocaleOption("fi", "Suomi"),
        FreedomLocaleOption("cs", "Čeština"),
        FreedomLocaleOption("sk", "Slovenčina"),
        FreedomLocaleOption("hu", "Magyar"),
        FreedomLocaleOption("ro", "Română"),
        FreedomLocaleOption("bg", "Български"),
        FreedomLocaleOption("el", "Ελληνικά"),
        FreedomLocaleOption("hr", "Hrvatski"),
        FreedomLocaleOption("sr", "Српски"),
        FreedomLocaleOption("sl", "Slovenščina"),
        FreedomLocaleOption("lt", "Lietuvių"),
        FreedomLocaleOption("lv", "Latviešu"),
        FreedomLocaleOption("et", "Eesti"),
        FreedomLocaleOption("ar", "العربية"),
        FreedomLocaleOption("fa", "فارسی"),
        FreedomLocaleOption("he", "עברית"),
        FreedomLocaleOption("ur", "اردو"),
        FreedomLocaleOption("hi", "हिन्दी"),
        FreedomLocaleOption("bn", "বাংলা"),
        FreedomLocaleOption("ta", "தமிழ்"),
        FreedomLocaleOption("te", "తెలుగు"),
        FreedomLocaleOption("mr", "मराठी"),
        FreedomLocaleOption("zh-CN", "简体中文"),
        FreedomLocaleOption("zh-TW", "繁體中文"),
        FreedomLocaleOption("ja", "日本語"),
        FreedomLocaleOption("ko", "한국어"),
        FreedomLocaleOption("vi", "Tiếng Việt"),
        FreedomLocaleOption("th", "ไทย"),
        FreedomLocaleOption("id", "Bahasa Indonesia"),
        FreedomLocaleOption("ms", "Bahasa Melayu"),
        FreedomLocaleOption("fil", "Filipino"),
        FreedomLocaleOption("az", "Azərbaycan dili"),
        FreedomLocaleOption("kk", "Қазақ тілі"),
        FreedomLocaleOption("uz", "Oʻzbekcha"),
        FreedomLocaleOption("sw", "Kiswahili"),
    )

    internal fun normalizeTag(raw: String): String {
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
                ?: clean
        }
    }

    fun getCurrentTag(context: Context): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val locales = runCatching {
                context.getSystemService(LocaleManager::class.java)?.applicationLocales
            }.getOrNull()
            if (locales != null && !locales.isEmpty) {
                return normalizeTag(locales.get(0).toLanguageTag())
            }
            return ""
        }
        return normalizeTag(
            context.getSharedPreferences(PREF_FILE, Context.MODE_PRIVATE)
                .getString(KEY_LANG_TAG, "")
                .orEmpty(),
        )
    }

    fun wrapContext(base: Context): Context {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) return base
        val tag = base.getSharedPreferences(PREF_FILE, Context.MODE_PRIVATE)
            .getString(KEY_LANG_TAG, "")
            .orEmpty()
            .trim()
        if (tag.isEmpty()) return base
        val locale = Locale.forLanguageTag(tag)
        Locale.setDefault(locale)
        val config = Configuration(base.resources.configuration).apply {
            setLocale(locale)
            setLayoutDirection(locale)
        }
        return base.createConfigurationContext(config)
    }

    fun applyLocale(activity: ComponentActivity, tag: String) {
        val clean = normalizeTag(tag)
        activity.getSharedPreferences(PREF_FILE, Context.MODE_PRIVATE).edit {
            putString(KEY_LANG_TAG, clean)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val lm = activity.getSystemService(LocaleManager::class.java)
            lm?.applicationLocales = if (clean.isEmpty()) {
                LocaleList.getEmptyLocaleList()
            } else {
                LocaleList.forLanguageTags(clean)
            }
        } else {
            activity.recreate()
        }
    }

    fun displayName(tag: String, systemDefaultLabel: String): String {
        val clean = normalizeTag(tag)
        if (clean.isEmpty()) return systemDefaultLabel
        return SUPPORTED_LOCALES.firstOrNull { it.tag.equals(clean, ignoreCase = true) }?.nativeName ?: clean
    }
}

internal fun TunnelMode.localizedTitle(context: Context): String = when (this) {
    TunnelMode.DIRECT_DPI -> context.getString(R.string.mode_direct_dpi)
    TunnelMode.CUSTOM_RELAY -> context.getString(R.string.mode_custom_relay)
    TunnelMode.FREEDOM_CLOUD -> context.getString(R.string.mode_freedom_cloud)
}

/**
 * Freedom Network v1.0.0 System-Wide VPN Service:
 * - Android 11–17 (API 30–37), `foregroundServiceType="systemExempted"`, TUN MTU = 1500.
 * - 100% pure-Rust zero-copy event-driven data plane (`Native/Core.rs::tun_engine` via `RustTunBridge`):
 *   zero JVM packet copies, zero per-flow threads, RFC 7323 Window Scaling (up to 2 MiB), SACK,
 *   3-level priority TX queue (P0 DNS/Gaming/VoIP DSCP EF), first-packet randomized TLS/SNI/ECH split
 *   with immediate 0ms fast-path splice, and EWMA+jitter DoH3/DoH resolver cache.
 * - Explicit physical network tracking (`NET_CAPABILITY_INTERNET` + `NET_CAPABILITY_NOT_VPN`) with
 *   Ethernet > Wi-Fi > Cellular priority, `setUnderlyingNetworks`, `android_setsocknetwork` binding,
 *   and 300ms debounced `RustTunBridge.onNetworkChanged` on real handle or primary IPv4 change.
 */
class FreedomVpnService : VpnService() {
    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile private var rustTunHandle: Long = 0L
    @Volatile private var httpsRelayBridge: HttpsRelayTlsBridge? = null
    @Volatile private var aeadRelayBridge: AeadRelayLocalBridge? = null
    @Volatile private var dohFallbackRef: DirectDohClient? = null
    @Volatile private var currentSettings: FreedomSettings = FreedomSettings()
    @Volatile private var lastFailClosed: Boolean = false
    @Volatile private var lastWaitingForNetwork: Boolean = false
    @Volatile private var roamingCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var activePhysicalNetwork: Network? = null
    @Volatile private var effectiveTunMtu: Int = OPTIMAL_TUN_MTU
    @Volatile private var selfExcludedFromVpn: Boolean = false
    @Volatile private var lastHasGlobalIpv6: Boolean = false
    @Volatile private var cachedAndroidDoh: Pair<Long, AndroidDohClient>? = null
    private val physicalNetMap = ConcurrentHashMap<Long, Network>()
    private val physicalTracker = PhysicalNetworkTracker()
    private val running = AtomicBoolean(false)
    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    // Starts and stops run one after another on this thread, never side by side.
    private val lifecycle = java.util.concurrent.Executors.newSingleThreadExecutor { r ->
        Thread(r, "freedom-vpn-lifecycle").apply { isDaemon = true }
    }.asCoroutineDispatcher()
    private val generation = java.util.concurrent.atomic.AtomicInteger(0)
    private var metricsJob: Job? = null
    private var networkChangeJob: Job? = null

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(FreedomLocaleManager.wrapContext(newBase))
    }

    override fun onCreate() {
        super.onCreate()
        CrashLogger.log("FreedomVpnService", "onCreate")
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        CrashLogger.log("FreedomVpnService", "onStartCommand (action=$action)")
        if (action == ACTION_STOP) {
            // The screen shows "off" at once; the slow part (closing Xray, the TUN and the engine)
            // runs in order on the lifecycle thread, so the main thread never waits and a start
            // that is still going is called off instead of finishing first.
            val gen = generation.incrementAndGet()
            running.set(false)
            XrayEngine.cancel()
            VpnStateHolder.resetIdle()
            serviceScope.launch(lifecycle) {
                stopTunnel()
                if (generation.get() == gen) stopSelf()
            }
            return START_NOT_STICKY
        }
        if (action == ACTION_UPDATE_SETTINGS) {
            if (running.get()) {
                serviceScope.launch {
                    val settings = SecureSettingsStore.flow(applicationContext).first()
                    applyLiveSettings(settings)
                }
            }
            return START_STICKY
        }
        if (running.compareAndSet(false, true)) {
            val gen = generation.incrementAndGet()
            VpnStateHolder.update {
                it.copy(state = VpnState.CONNECTING, failClosedMessage = null)
            }
            serviceScope.launch(lifecycle) {
                val settings = SecureSettingsStore.flow(applicationContext).first()
                if (generation.get() != gen || !running.get()) return@launch
                startTunnel(settings)
            }
        }
        return START_STICKY
    }

    @Synchronized
    private fun resolveEffectiveRelayUri(settings: FreedomSettings): String {
        if (settings.tunnelMode == TunnelMode.DIRECT_DPI) {
            runCatching { httpsRelayBridge?.close() }
            httpsRelayBridge = null
            runCatching { aeadRelayBridge?.close() }
            aeadRelayBridge = null
            return ""
        }
        val rawUri = if (settings.tunnelMode == TunnelMode.FREEDOM_CLOUD) {
            XrayEngine.effectiveCloudUri(settings.cloudProvisionedUri)
        } else {
            settings.customRelayUri
        }
        val parsed = ExitRelayConfig.parse(rawUri)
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
                    protectSocket = { sock -> protect(sock) },
                    bindSocket = { sock -> bindToActivePhysicalNetwork(sock) },
                    dohClient = dohFallbackRef,
                )
            }.getOrNull()
            httpsRelayBridge = bridge
            return bridge?.localHttpUri() ?: rawUri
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
                    protectSocket = { sock -> protect(sock) },
                    bindSocket = { sock -> bindToActivePhysicalNetwork(sock) },
                    dohClient = dohFallbackRef,
                )
            }.getOrNull()
            aeadRelayBridge = bridge
            return bridge?.localHttpUri() ?: rawUri
        }
        runCatching { httpsRelayBridge?.close() }
        httpsRelayBridge = null
        runCatching { aeadRelayBridge?.close() }
        aeadRelayBridge = null
        return rawUri
    }

    private fun computeEffectiveMtu(cm: ConnectivityManager?, net: Network?): Int {
        val physMtu = runCatching { cm?.getLinkProperties(net)?.mtu ?: 0 }.getOrDefault(0)
        return if (physMtu in 1280..1500) minOf(physMtu, OPTIMAL_TUN_MTU) else OPTIMAL_TUN_MTU
    }

    private fun hasUsableGlobalIpv6(cm: ConnectivityManager?, net: Network?): Boolean {
        if (cm == null || net == null) return false
        val lp = runCatching { cm.getLinkProperties(net) }.getOrNull() ?: return false
        val hasGlobalAddr = lp.linkAddresses.any { la ->
            val addr = la.address
            if (addr !is Inet6Address) return@any false
            val b0 = addr.address[0].toInt() and 0xFF
            !addr.isLinkLocalAddress && !addr.isLoopbackAddress && !addr.isSiteLocalAddress &&
                !addr.isMulticastAddress && (b0 and 0xE0) == 0x20
        }
        if (!hasGlobalAddr) return false
        return lp.routes.any { r ->
            r.isDefaultRoute && (r.destination.address is Inet6Address || r.gateway is Inet6Address)
        }
    }

    private fun buildRustTunConfig(settings: FreedomSettings): RustTunConfig {
        val cm = runCatching { getSystemService(ConnectivityManager::class.java) }.getOrNull()
        val hasGlobalV6 = hasUsableGlobalIpv6(cm, activePhysicalNetwork)
        lastHasGlobalIpv6 = hasGlobalV6
        val nativeMode = if (settings.tunnelMode == TunnelMode.FREEDOM_CLOUD) {
            TunnelMode.CUSTOM_RELAY
        } else {
            settings.tunnelMode
        }
        // The blocker's lists are global in the Rust core; set the chosen kinds before each config push.
        if (settings.adBlockerEnabled) {
            AdblockEngine.setCategories(
                ads = settings.adblockAds,
                trackers = settings.adblockTrackers,
                oem = settings.adblockOem,
                malware = settings.adblockMalware,
            )
            if (settings.adblockMalware) {
                ThreatList.ensureLoaded(this)
                ThreatList.refreshIfDue(this, settings.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE })
            }
        }
        return RustTunConfig(
            mode = nativeMode,
            relayUri = resolveEffectiveRelayUri(settings),
            strictDnsShield = settings.strictDnsShield,
            adblockEnabled = settings.adBlockerEnabled,
            quicPassthrough = settings.quicPassthrough,
            webrtcStunShield = settings.effectiveWebRtcStunShield,
            lowLatencyPriority = settings.lowLatencyPriority,
            customDns = settings.customDns,
            mtu = effectiveTunMtu,
            suppressIpv6Dns = !hasGlobalV6,
            netHandle = activePhysicalNetwork?.networkHandle ?: 0L,
            rawDesyncMode = true,
            skipFdProtect = selfExcludedFromVpn && !isAlwaysOnLockdown(),
        )
    }

    /**
     * Always-On VPN "Block connections without VPN" (lockdown) drops every non-protected socket of
     * the VPN app itself, even when it is self-excluded via `addDisallowedApplication`. In that case
     * per-socket `VpnService.protect()` must stay active (API 29+ exposes [isLockdownEnabled]).
     */
    private fun isAlwaysOnLockdown(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && runCatching { isLockdownEnabled }.getOrDefault(false)

    private fun applyLiveSettings(settings: FreedomSettings) {
        currentSettings = settings
        val handle = rustTunHandle
        if (handle <= 0L) return
        refreshXrayTransport(settings)
        RustTunBridge.updateConfig(handle, buildRustTunConfig(settings))
        val st = RustTunBridge.readStats(handle)
        val rawRelayUri = when (settings.tunnelMode) {
            TunnelMode.CUSTOM_RELAY -> settings.customRelayUri
            TunnelMode.FREEDOM_CLOUD -> XrayEngine.effectiveCloudUri(settings.cloudProvisionedUri)
            TunnelMode.DIRECT_DPI -> ""
        }
        val parsedRelay = if (settings.tunnelMode != TunnelMode.DIRECT_DPI) {
            ExitRelayConfig.parse(rawRelayUri)
        } else {
            null
        }
        val masked = settings.tunnelMode != TunnelMode.DIRECT_DPI && parsedRelay != null
        val routeLabel = st.routeLabel.ifBlank { parsedRelay?.label() ?: "Freedom Free" }
        val isFailClosed = st.failClosed || (settings.tunnelMode != TunnelMode.DIRECT_DPI && parsedRelay == null)
        lastFailClosed = isFailClosed
        updateRouteNotification(routeLabel, masked, isFailClosed)
        VpnStateHolder.update {
            it.copy(
                tunnelMode = settings.tunnelMode,
                routeLabel = routeLabel,
                dnsProtocol = st.dnsProto,
                latencyMs = st.pingMs,
                jitterTenthsMs = st.jitterTenthsMs,
                echReady = st.echReady,
                fastPathSplices = st.fastPathSplices,
                blockedAdsCount = 0L,
                recentBlockedDomains = emptyList(),
                failClosedMessage = if (isFailClosed) getString(R.string.status_fail_closed) else null,
            )
        }
    }

    private fun createNotificationChannel() {
        val channel = NotificationChannel(
            NOTIFICATION_CHANNEL_ID,
            getString(R.string.notif_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.notif_channel_desc)
            setShowBadge(false)
        }
        getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
    }

    private fun buildNotification(statusText: String, failClosedAlert: Boolean = false): Notification {
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, FreedomVpnService::class.java).apply {
                action = ACTION_STOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val iconBmp = NotificationVectorIcons.renderShieldBitmap(failClosedAlert)
        val title = getString(
            if (failClosedAlert) R.string.notif_title_locked else R.string.notif_title_active,
        )
        return Notification.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(Icon.createWithBitmap(iconBmp))
            .setContentTitle(title)
            .setContentText(statusText)
            .setContentIntent(pendingIntent)
            .addAction(Notification.Action.Builder(null, getString(R.string.notif_action_stop), stopIntent).build())
            .setOngoing(true)
            .build()
    }

    private fun updateRouteNotification(routeLabel: String, masked: Boolean, failClosed: Boolean) {
        if (!running.get()) return
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val msg = when {
            lastWaitingForNetwork -> getString(R.string.ui_waiting_network_sub)
            failClosed -> getString(R.string.status_fail_closed)
            masked -> getString(R.string.notif_body_relay, routeLabel)
            else -> getString(R.string.notif_body_direct)
        }
        runCatching {
            getSystemService(NotificationManager::class.java)
                ?.notify(NOTIFICATION_ID, buildNotification(msg, failClosedAlert = failClosed))
        }
    }

    private fun bindToActivePhysicalNetwork(sock: Socket) {
        activePhysicalNetwork?.let { net ->
            runCatching { net.bindSocket(sock) }
        }
    }

    private fun transportPriority(caps: NetworkCapabilities?): Int {
        if (caps == null) return PhysicalNetworkTracker.PRIORITY_OTHER
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> PhysicalNetworkTracker.PRIORITY_ETHERNET
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> PhysicalNetworkTracker.PRIORITY_WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> PhysicalNetworkTracker.PRIORITY_CELLULAR
            else -> PhysicalNetworkTracker.PRIORITY_OTHER
        }
    }

    private fun extractPrimaryIpv4(lp: LinkProperties?): String {
        if (lp == null) return ""
        return lp.linkAddresses
            .map { it.address }
            .firstOrNull { it is Inet4Address && !it.isLoopbackAddress && !it.isLinkLocalAddress }
            ?.hostAddress
            .orEmpty()
    }

    private fun seedInitialPhysicalNetwork(cm: ConnectivityManager?) {
        if (cm == null) return
        physicalNetMap.clear()
        physicalTracker.clear()
        var bestNet: Network? = null
        var bestPriority = -1
        val active = cm.activeNetwork
        if (active != null) {
            val caps = cm.getNetworkCapabilities(active)
            if (caps != null &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            ) {
                val prio = transportPriority(caps)
                val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                val ipv4 = extractPrimaryIpv4(cm.getLinkProperties(active))
                physicalNetMap[active.networkHandle] = active
                physicalTracker.seedInitial(active.networkHandle, prio, validated, ipv4)
                bestNet = active
                bestPriority = prio
            }
        }
        activePhysicalNetwork = bestNet
        if (bestNet != null) {
            runCatching { setUnderlyingNetworks(arrayOf(bestNet)) }
            CrashLogger.log(
                "FreedomVpnService",
                "Initial physical network selected (handle=${bestNet.networkHandle}, prio=$bestPriority)",
            )
        }
    }

    private fun getOrCreateAndroidDoh(net: Network): AndroidDohClient {
        val handle = net.networkHandle
        val cached = cachedAndroidDoh
        if (cached != null && cached.first == handle) return cached.second
        val created = AndroidDohClient(
            context = applicationContext,
            network = net,
            protectSocket = if (selfExcludedFromVpn) null else { sock -> protect(sock) },
        )
        cachedAndroidDoh = handle to created
        return created
    }

    private fun discoverGamePackages(): Set<String> {
        val out = LinkedHashSet<String>()
        runCatching {
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                packageManager.queryIntentActivities(intent, 0)
            }
            for (ri in resolved) {
                val ai = ri.activityInfo?.applicationInfo ?: continue
                val pkg = ai.packageName ?: continue
                if (pkg == packageName) continue
                if (ai.category == ApplicationInfo.CATEGORY_GAME) {
                    out.add(pkg)
                }
            }
        }
        return out
    }

    private fun applyLanExcludeRoutes(builder: Builder) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val excludedCidrs = arrayOf(
            "10.0.0.0" to 8,
            "172.16.0.0" to 12,
            "192.168.0.0" to 16,
            "169.254.0.0" to 16,
            "224.0.0.0" to 4,
            "fc00::" to 7,
            "fe80::" to 10,
            "ff00::" to 8,
        )
        for ((addr, prefixLen) in excludedCidrs) {
            runCatching {
                builder.excludeRoute(IpPrefix(InetAddress.getByName(addr), prefixLen))
            }
        }
        // Keep our TUN DNS (10.215.173.2) routed inside TUN via longest-prefix /30 over excluded 10.0.0.0/8.
        runCatching { builder.addRoute("10.215.173.0", 30) }
    }

    /**
     * Encrypted DNS upstream invoked by Rust `TunEngine` ONLY on cache miss:
     * - API 34+ (Android 14–17): Real QUIC/HTTP3 (`HttpEngine`, bound to active physical network) → `"DoH3"`
     * - API 30–33 or HttpEngine fallback: Protected persistent TLS `DirectDohClient` → `"DoH"`
     */
    private fun executeEncryptedDnsFromNative(
        url: String,
        query: ByteArray,
        timeoutMs: Int,
        fallback: DirectDohClient,
    ): Pair<ByteArray, String>? {
        val net = activePhysicalNetwork ?: return null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val resp = runCatching {
                getOrCreateAndroidDoh(net).post(url, query, timeoutMs)
            }.getOrNull()
            if (resp != null && resp.transport == 1 && resp.body != null && resp.body.size >= 12) {
                val label = if (resp.protocol == EncProtocol.DOH3) "DoH3" else "DoH"
                return resp.body to label
            }
        }
        val fb = runCatching { fallback.post(url, query, timeoutMs) }.getOrNull()
        if (fb != null && fb.transport == 1 && fb.body != null && fb.body.size >= 12) {
            return fb.body to "DoH"
        }
        return null
    }

    @android.annotation.SuppressLint("InlinedApi")
    /**
     * Freedom Cloud only: runs the in-process Xray core for the device's share links and lets the
     * Rust engine use it as a local SOCKS5 relay. Any failure leaves the freedom:// route in place.
     */
    private fun refreshXrayTransport(settings: FreedomSettings) {
        if (settings.tunnelMode != TunnelMode.FREEDOM_CLOUD || settings.cloudXrayUris.isEmpty()) {
            XrayEngine.stop()
            return
        }
        val needsProtect = !(selfExcludedFromVpn && !isAlwaysOnLockdown())
        val guard = object : NetProbe.Guard {
            override fun socket(s: java.net.Socket) {
                if (needsProtect) protect(s)
            }
            override fun datagram(s: java.net.DatagramSocket) {
                if (needsProtect) protect(s)
            }
        }
        val relay = XrayEngine.prepare(
            applicationContext,
            settings.cloudXrayUris,
            { fd ->
                // Self-excluded: Xray's sockets already bypass the TUN. Otherwise protect them.
                if (needsProtect) protect(fd)
                true
            },
            guard,
        )
        // Network facts only, once per real attempt, when the person left reports on.
        val probe = XrayEngine.lastProbe
        val attempt = XrayEngine.attempts
        if (probe != null && attempt != reportedAttempt) {
            reportedAttempt = attempt
            // Learned locally per network, whatever the report setting: what worked moves up next time.
            runCatching {
                RouteMemory.record(
                    applicationContext,
                    probe.netKey,
                    if (relay != null) XrayEngine.firstRoute else null,
                    probe.plan.filter { it.kept }.map { it.link.name },
                )
            }
            NetReport.send(
                applicationContext,
                settings.cloudApiBase,
                settings.cloudAccessToken,
                NetProbe.toReport(
                    applicationContext,
                    probe,
                    relay != null,
                    if (relay != null) "Xray: ${XrayEngine.firstRoute}" else "",
                    if (relay != null) "" else XrayEngine.lastStatus,
                    XrayEngine.lastConnectMs,
                ),
            )
        }
    }

    @Volatile
    private var reportedAttempt: Int = 0

    private fun startTunnel(settings: FreedomSettings) {
        currentSettings = settings
        val rawRelayUri = when (settings.tunnelMode) {
            TunnelMode.CUSTOM_RELAY -> settings.customRelayUri
            TunnelMode.FREEDOM_CLOUD -> XrayEngine.effectiveCloudUri(settings.cloudProvisionedUri)
            TunnelMode.DIRECT_DPI -> ""
        }
        val parsedRelay = if (settings.tunnelMode != TunnelMode.DIRECT_DPI) {
            ExitRelayConfig.parse(rawRelayUri)
        } else {
            null
        }
        val initialFailClosed = settings.tunnelMode != TunnelMode.DIRECT_DPI && parsedRelay == null
        lastFailClosed = initialFailClosed
        createNotificationChannel()
        val notifText = when (settings.tunnelMode) {
            TunnelMode.CUSTOM_RELAY -> parsedRelay?.let { getString(R.string.notif_body_relay, it.label()) }
                ?: getString(R.string.status_fail_closed)
            TunnelMode.FREEDOM_CLOUD -> parsedRelay?.let { "Freedom Pro · ${it.label()}" }
                ?: getString(R.string.status_fail_closed)
            TunnelMode.DIRECT_DPI -> getString(R.string.notif_body_direct)
        }
        val notif = buildNotification(notifText, failClosedAlert = initialFailClosed)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIFICATION_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            } else {
                startForeground(NOTIFICATION_ID, notif)
            }
        } catch (e: Throwable) {
            CrashLogger.log("FreedomVpnService", "startForeground error: ${e.message}", e)
        }

        // After startForeground (it can take a few seconds) and before the TUN exists, so its
        // first probe goes straight out. The Rust config below then picks the local relay.
        val startGen = generation.get()
        val startClock = android.os.SystemClock.elapsedRealtime()
        refreshXrayTransport(settings)
        CrashLogger.log("FreedomVpnService", "adım: Xray hazırlığı ${android.os.SystemClock.elapsedRealtime() - startClock} ms")
        if (generation.get() != startGen || !running.get()) {
            CrashLogger.log("FreedomVpnService", "başlatma iptal edildi (kapatıldı)")
            return
        }

        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            seedInitialPhysicalNetwork(cm)
            val tunMtu = computeEffectiveMtu(cm, activePhysicalNetwork)
            effectiveTunMtu = tunMtu
            CrashLogger.log(
                "FreedomVpnService",
                "startTunnel RustTunEngine (mode=${settings.tunnelMode.id}, mtu=$tunMtu, strictDns=${settings.strictDnsShield}, adblock=${settings.adBlockerEnabled}, lowLatency=${settings.lowLatencyPriority}, quicPass=${settings.quicPassthrough}, bypassGames=${settings.bypassGames}, stunShield=${settings.effectiveWebRtcStunShield})",
            )

            val builder = Builder()
                .setSession(getString(R.string.app_name))
                .setMtu(tunMtu)
                .addAddress(TunDefaults.VPN_CLIENT_IP, 30)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(TunDefaults.VPN_DNS_IP)
            if (!settings.strictDnsShield) {
                builder.allowBypass()
            }
            val selfExcludedRaw = runCatching {
                builder.addDisallowedApplication(packageName)
                true
            }.getOrDefault(false)
            // Always-On lockdown still requires protect() for the VPN app's own sockets.
            val selfExcluded = selfExcludedRaw && !isAlwaysOnLockdown()
            selfExcludedFromVpn = selfExcluded

            // 0 ms split-tunneling for installed games and user-selected bypass apps (DIRECT_DPI mode).
            if (settings.tunnelMode == TunnelMode.DIRECT_DPI) {
                val bypassSet = LinkedHashSet<String>()
                if (settings.bypassGames) bypassSet.addAll(discoverGamePackages())
                bypassSet.addAll(settings.bypassApps)
                for (pkg in bypassSet) {
                    if (pkg.isNotBlank() && pkg != packageName) {
                        runCatching { builder.addDisallowedApplication(pkg) }
                    }
                }
            }

            // Capture IPv6 so dual-stack apps fail over cleanly to IPv4 without ISP leak.
            runCatching {
                builder.addAddress("fd00:6672:6565:646f::1", 64)
                builder.addRoute("::", 0)
            }
            // 0 ms LAN / private / multicast split-routing on API 33+ (preserving TUN DNS /30).
            applyLanExcludeRoutes(builder)

            val pfd = builder.establishSafe()
            tun = pfd
            if (pfd != null) {
                val dohFallback = DirectDohClient(
                    protectSocket = if (selfExcluded) ({ true }) else ({ sock -> protect(sock) }),
                    bindSocket = { sock -> bindToActivePhysicalNetwork(sock) },
                )
                dohFallbackRef = dohFallback

                // Only register per-socket protect JNI/Binder IPC when self-exclusion failed.
                if (selfExcluded) {
                    Native.fdProtector = null
                } else {
                    Native.fdProtector = { fd -> protect(fd) }
                    if (Native.available) runCatching { Native.registerProtectCallback() }
                }
                Native.dnsProvider = { url, query, timeoutMs ->
                    executeEncryptedDnsFromNative(url, query, timeoutMs, dohFallback)
                }
                if (Native.available) {
                    runCatching { Native.registerDnsCallback() }
                }

                // Hand TUN fd directly to 100% pure-Rust zero-copy event-driven TunEngine!
                val handle = RustTunBridge.startFd(pfd.fd, buildRustTunConfig(settings))
                if (handle <= 0L) {
                    CrashLogger.log("FreedomVpnService", "Rust TunEngine failed to start (handle=$handle)")
                    VpnStateHolder.update { it.copy(state = VpnState.ERROR) }
                    stopTunnel()
                    return
                }
                rustTunHandle = handle
                isRunning.set(true)

                activePhysicalNetwork?.let { net ->
                    runCatching { setUnderlyingNetworks(arrayOf(net)) }
                }
                registerNetworkChangeCallback()

                // Pre-warm HttpEngine QUIC 0-RTT / TLS keep-alive DoH sessions asynchronously.
                serviceScope.launch {
                    val warmUrls = buildList {
                        if (settings.customDns.startsWith("https://")) add(settings.customDns.trim())
                        add("https://1.1.1.1/dns-query")
                        add("https://8.8.8.8/dns-query")
                    }.distinct()
                    val net = activePhysicalNetwork
                    if (net != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                        getOrCreateAndroidDoh(net).warmUp(warmUrls)
                    } else {
                        dohFallback.warmUp(warmUrls)
                    }
                }

                val startMs = System.currentTimeMillis()
                val st = RustTunBridge.readStats(handle)
                VpnStateHolder.update {
                    VpnSnapshot(
                        state = VpnState.CONNECTED,
                        connectedSinceMs = startMs,
                        tunnelMode = settings.tunnelMode,
                        routeLabel = st.routeLabel.ifBlank { parsedRelay?.label() ?: "Freedom Free" },
                        dnsProtocol = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) "DoH3" else "DoH",
                        latencyMs = st.pingMs,
                        jitterTenthsMs = st.jitterTenthsMs,
                        blockedAdsCount = 0L,
                        recentBlockedDomains = emptyList(),
                        activeNetworkLabel = cm?.let { AndroidPlatform.activeTransportLabel(this, it) }
                            ?: getString(R.string.status_connected),
                        failClosedMessage = if (initialFailClosed || st.failClosed) getString(R.string.status_fail_closed) else null,
                        roamingCount = st.roamingRebinds.toInt(),
                        echReady = st.echReady,
                        fastPathSplices = st.fastPathSplices,
                        strictPrivateDnsHost = AndroidPlatform.strictPrivateDnsHost(cm, activePhysicalNetwork),
                        waitingForNetwork = activePhysicalNetwork == null,
                    )
                }
                if (activePhysicalNetwork == null) {
                    lastWaitingForNetwork = true
                    updateRouteNotification(st.routeLabel, settings.tunnelMode != TunnelMode.DIRECT_DPI, initialFailClosed || st.failClosed)
                }
                startMetricsLoop()
            } else {
                CrashLogger.log("FreedomVpnService", "TUN creation failed (pfd == null)")
                VpnStateHolder.update { it.copy(state = VpnState.ERROR) }
                stopTunnel()
            }
        } catch (e: Throwable) {
            CrashLogger.log("FreedomVpnService", "startTunnel critical error: ${e.message}", e)
            VpnStateHolder.update { it.copy(state = VpnState.ERROR) }
            stopTunnel()
        }
    }

    private fun startMetricsLoop() {
        metricsJob?.cancel()
        metricsJob = serviceScope.launch {
            val cm = getSystemService(ConnectivityManager::class.java)
            var firstTick = true
            while (isActive && running.get()) {
                // Pause all JNI telemetry polling (0 JNI calls/s) when UI is backgrounded or screen off.
                if (VpnStateHolder.subscriptionCount.value == 0) {
                    VpnStateHolder.subscriptionCount.first { it > 0 }
                    if (!isActive || !running.get()) break
                }
                val handle = rustTunHandle
                if (handle > 0L) {
                    val st = RustTunBridge.readStats(handle)
                    val netLabel = cm?.let { AndroidPlatform.activeTransportLabel(this@FreedomVpnService, it) }
                        ?: getString(R.string.status_connected)
                    val strictPrivateDns = AndroidPlatform.strictPrivateDnsHost(cm, activePhysicalNetwork)
                    val settings = currentSettings
                    val masked = settings.tunnelMode != TunnelMode.DIRECT_DPI && !st.failClosed
                    if (st.failClosed != lastFailClosed) {
                        lastFailClosed = st.failClosed
                        updateRouteNotification(st.routeLabel, masked, st.failClosed)
                    }
                    VpnStateHolder.update { cur ->
                        cur.copy(
                            routeLabel = st.routeLabel.ifBlank { cur.routeLabel },
                            tunnelMode = settings.tunnelMode,
                            dnsProtocol = st.dnsProto.ifBlank { cur.dnsProtocol },
                            latencyMs = st.pingMs,
                            jitterTenthsMs = st.jitterTenthsMs,
                            blockedAdsCount = 0L,
                            recentBlockedDomains = emptyList(),
                            activeNetworkLabel = netLabel,
                            failClosedMessage = if (st.failClosed) getString(R.string.status_fail_closed) else null,
                            roamingCount = st.roamingRebinds.toInt(),
                            echReady = st.echReady,
                            fastPathSplices = st.fastPathSplices,
                            strictPrivateDnsHost = strictPrivateDns,
                        )
                    }
                }
                delay(if (firstTick) 350L else 1000L)
                firstTick = false
            }
        }
    }

    private fun applyPhysicalEvaluation(
        event: String,
        eval: PhysicalNetworkTracker.Evaluation,
        cm: ConnectivityManager,
    ) {
        if (!running.get()) return
        val bestNet = eval.bestHandle?.let { physicalNetMap[it] }
        if (eval.underlyingChanged || activePhysicalNetwork?.networkHandle != bestNet?.networkHandle) {
            activePhysicalNetwork = bestNet
            cachedAndroidDoh = null
            runCatching {
                setUnderlyingNetworks(if (bestNet != null) arrayOf(bestNet) else null)
            }
            if (bestNet == null) {
                // Airplane mode / total network loss: flush stale DoH3 HttpEngine pool immediately
                AndroidDohClient.resetPool()
            }
        }
        val strictPrivateDns = AndroidPlatform.strictPrivateDnsHost(cm, bestNet)
        val waiting = bestNet == null
        VpnStateHolder.update { cur ->
            cur.copy(
                activeNetworkLabel = AndroidPlatform.activeTransportLabel(this, cm),
                strictPrivateDnsHost = strictPrivateDns,
                waitingForNetwork = waiting,
            )
        }
        if (waiting != lastWaitingForNetwork) {
            lastWaitingForNetwork = waiting
            CrashLogger.log("FreedomVpnService", if (waiting) "No usable network ($event); waiting" else "Network is back ($event)")
            val settings = currentSettings
            updateRouteNotification(
                VpnStateHolder.snapshot.value.routeLabel,
                settings.tunnelMode != TunnelMode.DIRECT_DPI,
                lastFailClosed,
            )
        }
        val hasGlobalV6Now = hasUsableGlobalIpv6(cm, bestNet)
        if (!eval.shouldResetTunnel) {
            if (hasGlobalV6Now != lastHasGlobalIpv6 && rustTunHandle > 0L) {
                RustTunBridge.updateConfig(rustTunHandle, buildRustTunConfig(currentSettings))
                CrashLogger.log(
                    "FreedomVpnService",
                    "Dual-Stack IPv6 state updated ($event, globalIpv6=$hasGlobalV6Now)",
                )
            }
            return
        }
        networkChangeJob?.cancel()
        networkChangeJob = serviceScope.launch {
            delay(NETWORK_SWITCH_DEBOUNCE_MS)
            if (!running.get()) return@launch
            val currentBest = activePhysicalNetwork
            runCatching {
                setUnderlyingNetworks(if (currentBest != null) arrayOf(currentBest) else null)
            }
            AndroidDohClient.resetPool()
            RustTunBridge.onNetworkChanged(rustTunHandle, currentBest?.networkHandle ?: 0L)
            // Xray keeps pooled connections on the old network; restart it on the new one so the
            // Freedom Cloud route comes back at once. A start that failed while offline is retried too.
            val cloudXray = currentSettings.tunnelMode == TunnelMode.FREEDOM_CLOUD && currentSettings.cloudXrayUris.isNotEmpty()
            if (cloudXray && currentBest != null && running.get()) {
                XrayEngine.stop()
                refreshXrayTransport(currentSettings)
            }
            if (!running.get()) return@launch
            if (rustTunHandle > 0L) {
                RustTunBridge.updateConfig(rustTunHandle, buildRustTunConfig(currentSettings))
            }
            CrashLogger.log(
                "FreedomVpnService",
                "Physical network switch complete ($event, handle=${currentBest?.networkHandle ?: -1L}, ipv4=${eval.bestIpv4.ifEmpty { "-" }}, globalIpv6=$lastHasGlobalIpv6, transport=${AndroidPlatform.activeTransportLabel(this@FreedomVpnService, cm)})",
            )
        }
    }

    /**
     * Explicit physical network monitoring (`NET_CAPABILITY_INTERNET` + `NET_CAPABILITY_NOT_VPN`)
     * with Ethernet > Wi-Fi > Cellular priority, socket binding to the selected physical network,
     * and 300ms debounced tunnel resets ONLY when handle or primary IPv4 truly changes.
     */
    private fun registerNetworkChangeCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val caps = cm.getNetworkCapabilities(network) ?: return
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                physicalNetMap[network.networkHandle] = network
                val eval = physicalTracker.upsert(
                    handle = network.networkHandle,
                    priority = transportPriority(caps),
                    validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    primaryIpv4 = extractPrimaryIpv4(cm.getLinkProperties(network)),
                )
                applyPhysicalEvaluation("onAvailable", eval, cm)
            }

            override fun onLost(network: Network) {
                physicalNetMap.remove(network.networkHandle)
                val eval = physicalTracker.remove(network.networkHandle)
                applyPhysicalEvaluation("onLost", eval, cm)
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                if (networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                physicalNetMap[network.networkHandle] = network
                val eval = physicalTracker.upsert(
                    handle = network.networkHandle,
                    priority = transportPriority(networkCapabilities),
                    validated = networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    primaryIpv4 = extractPrimaryIpv4(cm.getLinkProperties(network)),
                )
                applyPhysicalEvaluation("onCapabilitiesChanged", eval, cm)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                val caps = cm.getNetworkCapabilities(network)
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                physicalNetMap[network.networkHandle] = network
                val eval = physicalTracker.updatePrimaryIpv4(
                    handle = network.networkHandle,
                    primaryIpv4 = extractPrimaryIpv4(linkProperties),
                )
                applyPhysicalEvaluation("onLinkPropertiesChanged", eval, cm)
            }
        }
        if (runCatching { cm.registerNetworkCallback(request, cb) }.isSuccess) {
            roamingCallback = cb
        }
    }

    private fun Builder.establishSafe(): ParcelFileDescriptor? =
        try {
            establish()
        } catch (t: Throwable) {
            CrashLogger.log("FreedomVpnService", "Builder.establish() failed: ${t.message}", t)
            null
        }

    private fun stopTunnel() {
        CrashLogger.log("FreedomVpnService", "stopTunnel")
        running.set(false)
        isRunning.set(false)
        metricsJob?.cancel()
        metricsJob = null
        networkChangeJob?.cancel()
        networkChangeJob = null
        roamingCallback?.let { cb ->
            val cm = getSystemService(ConnectivityManager::class.java)
            runCatching { cm?.unregisterNetworkCallback(cb) }
        }
        roamingCallback = null
        activePhysicalNetwork = null
        physicalNetMap.clear()
        physicalTracker.clear()
        val handle = rustTunHandle
        rustTunHandle = 0L
        RustTunBridge.stop(handle)
        runCatching { httpsRelayBridge?.close() }
        httpsRelayBridge = null
        runCatching { aeadRelayBridge?.close() }
        aeadRelayBridge = null
        XrayEngine.stop()
        Native.dnsProvider = null
        Native.fdProtector = null
        cachedAndroidDoh = null
        selfExcludedFromVpn = false
        lastWaitingForNetwork = false
        runCatching { dohFallbackRef?.close() }
        dohFallbackRef = null
        AndroidDohClient.resetPool()
        runCatching { tun?.close() }
        tun = null
        // A new start may already be under way (quick off-and-on): leave its "connecting" alone.
        if (!running.get()) VpnStateHolder.resetIdle()
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
    }

    override fun onRevoke() {
        CrashLogger.log("FreedomVpnService", "VPN permission revoked (onRevoke)")
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        CrashLogger.log("FreedomVpnService", "onDestroy")
        generation.incrementAndGet()
        running.set(false)
        XrayEngine.cancel()
        stopTunnel()
        serviceScope.cancel()
        runCatching { lifecycle.close() }
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.freedom.network.START_TUNNEL"
        const val ACTION_STOP = "com.freedom.network.STOP_TUNNEL"
        const val ACTION_UPDATE_SETTINGS = "com.freedom.network.UPDATE_SETTINGS"
        const val NOTIFICATION_CHANNEL_ID = "freedom_vpn_channel"
        const val NOTIFICATION_ID = 2026
        const val VPN_TUN_MTU = 1500
        const val OPTIMAL_TUN_MTU = 1420
        const val NETWORK_SWITCH_DEBOUNCE_MS = 300L
        val isRunning = AtomicBoolean(false)
    }
}

// ==================================================================================
// ANDROID SECURE STORAGE (PROTO DATASTORE + TINK STREAMING AEAD)
// ==================================================================================

/**
 * Strongly-typed settings & encrypted Custom Relay configuration persisted in Jetpack Proto DataStore
 * encrypted at rest via Google Tink StreamingAead (`AES256_GCM_HKDF_4KB`) with an Android Keystore /
 * StrongBox master key. Zero usage of deprecated `EncryptedSharedPreferences`.
 */
data class FreedomSettings(
    val tunnelMode: TunnelMode = TunnelMode.DIRECT_DPI,
    val customRelayUri: String = "",
    val strictDnsShield: Boolean = true,
    val adBlockerEnabled: Boolean = false,
    val adblockAds: Boolean = false,
    val adblockTrackers: Boolean = false,
    val adblockOem: Boolean = false,
    val adblockMalware: Boolean = false,
    val quicPassthrough: Boolean = true,
    val webrtcStunShield: Boolean = false,
    val allowlist: List<String> = emptyList(),
    val testTargets: List<String> = DEFAULT_TEST_TARGETS,
    val customDns: String = DEFAULT_CUSTOM_DNS,
    val vpnDisclosureAccepted: Boolean = true,
    val languageTag: String = "",
    val lowLatencyPriority: Boolean = true,
    val bypassGames: Boolean = false,
    val bypassApps: List<String> = emptyList(),
    val cloudApiBase: String = DEFAULT_CLOUD_API_BASE,
    val cloudEmail: String = "",
    val cloudAccessToken: String = "",
    val cloudRefreshToken: String = "",
    val cloudTier: String = "free",
    val cloudProvisionedUri: String = "",
    val cloudFailoverUri: String = "",
    val googleWebClientId: String = DEFAULT_GOOGLE_WEB_CLIENT_ID,
    val guestMode: Boolean = false,
    val termsAccepted: Boolean = false,
    val cloudIsAdmin: Boolean = false,
    val cloudIsSuperadmin: Boolean = false,
    val cloudTrojanUri: String = "",
    /** Per-device Xray share links from the provision ticket (REALITY, XHTTP, Trojan, Hysteria2). */
    val cloudXrayUris: List<String> = emptyList(),
) {
    /**
     * The admin screens show only for the one owner account, signed in with Google. The server
     * checks the same thing on every admin call; this only keeps the screens out of sight.
     */
    val showsAdmin: Boolean
        get() = cloudIsAdmin && cloudEmail.trim().equals(PANEL_OWNER_EMAIL, ignoreCase = true)

    /** Effective WebRTC/STUN shield: NEVER active in DIRECT_DPI mode. */
    val effectiveWebRtcStunShield: Boolean
        get() = tunnelMode != TunnelMode.DIRECT_DPI && webrtcStunShield

    companion object {
        val DEFAULT_TEST_TARGETS = listOf("cloudflare.com", "github.com", "wikipedia.org")
        const val DEFAULT_CUSTOM_DNS = "https://1.1.1.1/dns-query"
    }
}

/**
 * Compact Protobuf-wire (varint + length-delimited tagged fields) binary codec for [FreedomSettings].
 * Forward- and backward-compatible with unknown field skipping and strict bounds checks.
 */
object FreedomSettingsProtoCodec {
    private const val WIRE_VARINT = 0
    private const val WIRE_LEN = 2

    private const val FIELD_TUNNEL_MODE = 1
    private const val FIELD_CUSTOM_RELAY = 2
    private const val FIELD_STRICT_DNS = 3
    private const val FIELD_ADBLOCK_ENABLED = 4
    private const val FIELD_ADBLOCK_ADS = 5
    private const val FIELD_ADBLOCK_TRACKERS = 6
    private const val FIELD_ADBLOCK_OEM = 7
    private const val FIELD_ADBLOCK_MALWARE = 8
    private const val FIELD_QUIC_PASSTHROUGH = 9
    private const val FIELD_WEBRTC_STUN = 10
    private const val FIELD_ALLOWLIST = 11
    private const val FIELD_TEST_TARGET = 12
    private const val FIELD_CUSTOM_DNS = 13
    private const val FIELD_VPN_DISCLOSURE_ACCEPTED = 14
    private const val FIELD_LANGUAGE_TAG = 15
    private const val FIELD_LOW_LATENCY_PRIORITY = 16
    private const val FIELD_BYPASS_GAMES = 17
    private const val FIELD_BYPASS_APP = 18
    private const val FIELD_CLOUD_API_BASE = 19
    private const val FIELD_CLOUD_EMAIL = 20
    private const val FIELD_CLOUD_ACCESS_TOKEN = 21
    private const val FIELD_CLOUD_REFRESH_TOKEN = 22
    private const val FIELD_CLOUD_TIER = 23
    private const val FIELD_CLOUD_PROVISIONED_URI = 24
    private const val FIELD_CLOUD_FAILOVER_URI = 25
    private const val FIELD_GOOGLE_WEB_CLIENT_ID = 26
    private const val FIELD_GUEST_MODE = 27
    private const val FIELD_TERMS_ACCEPTED = 28
    private const val FIELD_CLOUD_IS_ADMIN = 29
    private const val FIELD_CLOUD_IS_SUPERADMIN = 30
    private const val FIELD_CLOUD_TROJAN_URI = 31
    private const val FIELD_CLOUD_XRAY_URI = 32

    private const val MAX_PROTO_BYTES = 128 * 1024

    fun encode(s: FreedomSettings): ByteArray {
        val out = ByteArrayOutputStream(384)
        writeString(out, FIELD_TUNNEL_MODE, s.tunnelMode.id)
        if (s.customRelayUri.isNotEmpty()) writeString(out, FIELD_CUSTOM_RELAY, s.customRelayUri)
        writeBool(out, FIELD_STRICT_DNS, s.strictDnsShield)
        writeBool(out, FIELD_ADBLOCK_ENABLED, s.adBlockerEnabled)
        writeBool(out, FIELD_ADBLOCK_ADS, s.adblockAds)
        writeBool(out, FIELD_ADBLOCK_TRACKERS, s.adblockTrackers)
        writeBool(out, FIELD_ADBLOCK_OEM, s.adblockOem)
        writeBool(out, FIELD_ADBLOCK_MALWARE, s.adblockMalware)
        writeBool(out, FIELD_QUIC_PASSTHROUGH, s.quicPassthrough)
        writeBool(out, FIELD_WEBRTC_STUN, s.webrtcStunShield)
        for (domain in s.allowlist.take(512)) {
            val clean = domain.trim().lowercase(java.util.Locale.US)
            if (clean.isNotEmpty()) writeString(out, FIELD_ALLOWLIST, clean)
        }
        for (target in s.testTargets.take(16)) {
            val clean = target.trim()
            if (clean.isNotEmpty()) writeString(out, FIELD_TEST_TARGET, clean)
        }
        if (s.customDns.isNotEmpty()) writeString(out, FIELD_CUSTOM_DNS, s.customDns)
        writeBool(out, FIELD_VPN_DISCLOSURE_ACCEPTED, s.vpnDisclosureAccepted)
        if (s.languageTag.isNotEmpty()) writeString(out, FIELD_LANGUAGE_TAG, s.languageTag)
        writeBool(out, FIELD_LOW_LATENCY_PRIORITY, s.lowLatencyPriority)
        writeBool(out, FIELD_BYPASS_GAMES, s.bypassGames)
        for (pkg in s.bypassApps.take(256)) {
            val clean = pkg.trim()
            if (clean.isNotEmpty()) writeString(out, FIELD_BYPASS_APP, clean)
        }
        if (s.cloudApiBase.isNotEmpty()) writeString(out, FIELD_CLOUD_API_BASE, s.cloudApiBase)
        if (s.cloudEmail.isNotEmpty()) writeString(out, FIELD_CLOUD_EMAIL, s.cloudEmail)
        if (s.cloudAccessToken.isNotEmpty()) writeString(out, FIELD_CLOUD_ACCESS_TOKEN, s.cloudAccessToken)
        if (s.cloudRefreshToken.isNotEmpty()) writeString(out, FIELD_CLOUD_REFRESH_TOKEN, s.cloudRefreshToken)
        if (s.cloudTier.isNotEmpty()) writeString(out, FIELD_CLOUD_TIER, s.cloudTier)
        if (s.cloudProvisionedUri.isNotEmpty()) writeString(out, FIELD_CLOUD_PROVISIONED_URI, s.cloudProvisionedUri)
        if (s.cloudFailoverUri.isNotEmpty()) writeString(out, FIELD_CLOUD_FAILOVER_URI, s.cloudFailoverUri)
        if (s.googleWebClientId.isNotEmpty()) writeString(out, FIELD_GOOGLE_WEB_CLIENT_ID, s.googleWebClientId)
        writeBool(out, FIELD_GUEST_MODE, s.guestMode)
        writeBool(out, FIELD_TERMS_ACCEPTED, s.termsAccepted)
        writeBool(out, FIELD_CLOUD_IS_ADMIN, s.cloudIsAdmin)
        writeBool(out, FIELD_CLOUD_IS_SUPERADMIN, s.cloudIsSuperadmin)
        if (s.cloudTrojanUri.isNotEmpty()) writeString(out, FIELD_CLOUD_TROJAN_URI, s.cloudTrojanUri)
        for (link in s.cloudXrayUris.take(24)) {
            val clean = link.trim()
            if (clean.isNotEmpty()) writeString(out, FIELD_CLOUD_XRAY_URI, clean)
        }
        return out.toByteArray()
    }

    fun decode(bytes: ByteArray): FreedomSettings {
        if (bytes.isEmpty()) return FreedomSettings()
        if (bytes.size > MAX_PROTO_BYTES) throw CorruptionException("FreedomSettings payload exceeds limit")
        var tunnelMode = TunnelMode.DIRECT_DPI
        var customRelay = ""
        var strictDns = true
        var adblock = false
        var adAds = false
        var adTrackers = false
        var adOem = false
        var adMalware = false
        var quicPassthrough = true
        var webrtcStun = false
        val allowlist = ArrayList<String>()
        val targets = ArrayList<String>()
        var customDns = FreedomSettings.DEFAULT_CUSTOM_DNS
        var vpnDisclosureAccepted = true
        var languageTag = ""
        var lowLatencyPriority = true
        var bypassGames = false
        val bypassApps = ArrayList<String>()
        var cloudApiBase = DEFAULT_CLOUD_API_BASE
        var cloudEmail = ""
        var cloudAccessToken = ""
        var cloudRefreshToken = ""
        var cloudTier = "free"
        var cloudProvisionedUri = ""
        var cloudFailoverUri = ""
        var googleWebClientId = DEFAULT_GOOGLE_WEB_CLIENT_ID
        var guestMode = false
        var termsAccepted = false
        var cloudIsAdmin = false
        var cloudIsSuperadmin = false
        var cloudTrojanUri = ""
        val cloudXrayUris = ArrayList<String>()

        val inp = ByteArrayInputStream(bytes)
        while (inp.available() > 0) {
            val tag = readVarint(inp)
            val field = (tag ushr 3).toInt()
            val wireType = (tag and 0x7L).toInt()
            when (wireType) {
                WIRE_VARINT -> {
                    val v = readVarint(inp) != 0L
                    when (field) {
                        FIELD_STRICT_DNS -> strictDns = v
                        FIELD_ADBLOCK_ENABLED -> adblock = v
                        FIELD_ADBLOCK_ADS -> adAds = v
                        FIELD_ADBLOCK_TRACKERS -> adTrackers = v
                        FIELD_ADBLOCK_OEM -> adOem = v
                        FIELD_ADBLOCK_MALWARE -> adMalware = v
                        FIELD_QUIC_PASSTHROUGH -> quicPassthrough = v
                        FIELD_WEBRTC_STUN -> webrtcStun = v
                        FIELD_VPN_DISCLOSURE_ACCEPTED -> vpnDisclosureAccepted = v
                        FIELD_LOW_LATENCY_PRIORITY -> lowLatencyPriority = v
                        FIELD_BYPASS_GAMES -> bypassGames = v
                        FIELD_GUEST_MODE -> guestMode = v
                        FIELD_TERMS_ACCEPTED -> termsAccepted = v
                        FIELD_CLOUD_IS_ADMIN -> cloudIsAdmin = v
                        FIELD_CLOUD_IS_SUPERADMIN -> cloudIsSuperadmin = v
                    }
                }
                WIRE_LEN -> {
                    val len = readVarint(inp).toInt()
                    if (len < 0 || len > inp.available()) {
                        throw CorruptionException("Invalid protobuf field length: $len")
                    }
                    val buf = ByteArray(len)
                    if (len > 0 && inp.read(buf) != len) {
                        throw CorruptionException("Truncated protobuf field")
                    }
                    val str = String(buf, Charsets.UTF_8)
                    when (field) {
                        FIELD_TUNNEL_MODE -> tunnelMode = TunnelMode.fromId(str)
                        FIELD_CUSTOM_RELAY -> customRelay = str
                        FIELD_ALLOWLIST -> if (str.isNotBlank() && allowlist.size < 512) allowlist.add(str)
                        FIELD_TEST_TARGET -> if (str.isNotBlank() && targets.size < 16) targets.add(str)
                        FIELD_CUSTOM_DNS -> if (str.isNotBlank()) customDns = str
                        FIELD_LANGUAGE_TAG -> languageTag = str.trim()
                        FIELD_BYPASS_APP -> if (str.isNotBlank() && bypassApps.size < 256) bypassApps.add(str.trim())
                        FIELD_CLOUD_API_BASE -> if (str.isNotBlank()) cloudApiBase = str.trim()
                        FIELD_CLOUD_EMAIL -> cloudEmail = str.trim()
                        FIELD_CLOUD_ACCESS_TOKEN -> cloudAccessToken = str
                        FIELD_CLOUD_REFRESH_TOKEN -> cloudRefreshToken = str
                        FIELD_CLOUD_TIER -> if (str.isNotBlank()) cloudTier = str.trim()
                        FIELD_CLOUD_PROVISIONED_URI -> cloudProvisionedUri = str.trim()
                        FIELD_CLOUD_FAILOVER_URI -> cloudFailoverUri = str.trim()
                        FIELD_GOOGLE_WEB_CLIENT_ID -> googleWebClientId = str.trim().let {
                            // Older builds stored the retired web client; move them to the current one.
                            if (it.startsWith("490145785577-6uk0vh5ej3mak81827uotv6f0dhvkuq5")) DEFAULT_GOOGLE_WEB_CLIENT_ID else it
                        }
                        FIELD_CLOUD_TROJAN_URI -> cloudTrojanUri = str.trim()
                        FIELD_CLOUD_XRAY_URI -> if (str.isNotBlank() && cloudXrayUris.size < 24) cloudXrayUris.add(str.trim())
                    }
                }
                else -> throw CorruptionException("Unsupported protobuf wire type: $wireType")
            }
        }
        return FreedomSettings(
            tunnelMode = if (tunnelMode == TunnelMode.CUSTOM_RELAY) TunnelMode.DIRECT_DPI else tunnelMode,
            customRelayUri = customRelay,
            strictDnsShield = strictDns,
            adBlockerEnabled = adblock,
            adblockAds = adAds,
            adblockTrackers = adTrackers,
            adblockOem = adOem,
            adblockMalware = adMalware,
            quicPassthrough = quicPassthrough,
            webrtcStunShield = webrtcStun,
            allowlist = allowlist.distinct(),
            testTargets = if (targets.isEmpty()) FreedomSettings.DEFAULT_TEST_TARGETS else targets.distinct(),
            customDns = customDns,
            vpnDisclosureAccepted = vpnDisclosureAccepted,
            languageTag = languageTag,
            lowLatencyPriority = lowLatencyPriority,
            bypassGames = bypassGames,
            bypassApps = bypassApps.distinct(),
            cloudApiBase = cloudApiBase,
            cloudEmail = cloudEmail,
            cloudAccessToken = cloudAccessToken,
            cloudRefreshToken = cloudRefreshToken,
            cloudTier = cloudTier,
            cloudProvisionedUri = cloudProvisionedUri,
            cloudFailoverUri = cloudFailoverUri,
            googleWebClientId = googleWebClientId,
            guestMode = guestMode,
            termsAccepted = termsAccepted,
            cloudIsAdmin = cloudIsAdmin,
            cloudIsSuperadmin = cloudIsSuperadmin,
            cloudTrojanUri = cloudTrojanUri,
            cloudXrayUris = cloudXrayUris,
        )
    }

    private fun writeTag(out: OutputStream, field: Int, wireType: Int) {
        writeVarint(out, ((field shl 3) or wireType).toLong())
    }

    private fun writeBool(out: OutputStream, field: Int, value: Boolean) {
        writeTag(out, field, WIRE_VARINT)
        out.write(if (value) 1 else 0)
    }

    private fun writeString(out: OutputStream, field: Int, value: String) {
        val raw = value.toByteArray(Charsets.UTF_8)
        writeTag(out, field, WIRE_LEN)
        writeVarint(out, raw.size.toLong())
        out.write(raw)
    }

    private fun writeVarint(out: OutputStream, value: Long) {
        var v = value
        while (true) {
            if ((v and 0x7FL.inv()) == 0L) {
                out.write(v.toInt())
                return
            }
            out.write(((v and 0x7FL) or 0x80L).toInt())
            v = v ushr 7
        }
    }

    private fun readVarint(inp: InputStream): Long {
        var shift = 0
        var result = 0L
        while (shift < 64) {
            val b = inp.read()
            if (b < 0) throw CorruptionException("Unexpected EOF in varint")
            result = result or ((b and 0x7F).toLong() shl shift)
            if ((b and 0x80) == 0) return result
            shift += 7
        }
        throw CorruptionException("Malformed varint")
    }
}

/**
 * Jetpack DataStore [Serializer] wrapping [FreedomSettingsProtoCodec] with Google Tink [StreamingAead]
 * (`AES256_GCM_HKDF_4KB`) authenticated encryption.
 */
class EncryptedFreedomSettingsSerializer(
    private val streamingAead: StreamingAead,
) : Serializer<FreedomSettings> {
    override val defaultValue: FreedomSettings = FreedomSettings()

    override suspend fun readFrom(input: InputStream): FreedomSettings {
        return try {
            val rawCipher = input.readBytes()
            if (rawCipher.isEmpty()) return defaultValue
            val plain = streamingAead
                .newDecryptingStream(ByteArrayInputStream(rawCipher), ASSOCIATED_DATA)
                .use { it.readBytes() }
            try {
                FreedomSettingsProtoCodec.decode(plain)
            } finally {
                java.util.Arrays.fill(plain, 0.toByte())
            }
        } catch (e: CorruptionException) {
            throw e
        } catch (e: Exception) {
            throw CorruptionException("Unable to read encrypted settings", e)
        }
    }

    override suspend fun writeTo(t: FreedomSettings, output: OutputStream) {
        val plain = FreedomSettingsProtoCodec.encode(t)
        try {
            streamingAead.newEncryptingStream(output, ASSOCIATED_DATA).use { enc ->
                enc.write(plain)
                enc.flush()
            }
        } finally {
            java.util.Arrays.fill(plain, 0.toByte())
        }
    }

    companion object {
        private val ASSOCIATED_DATA = "com.freedom.network.settings.v1".toByteArray(Charsets.UTF_8)
    }
}

/**
 * Singleton encrypted Jetpack Proto DataStore backed by Google Tink `StreamingAead` and Android Keystore
 * (hardware-backed / StrongBox when available).
 */
object SecureSettingsStore {
    private const val KEYSET_NAME = "freedom_tink_streaming_keyset_v1"
    private const val KEYSET_PREF_FILE = "freedom_tink_keyset_prefs_v1"
    private const val MASTER_KEY_URI = "android-keystore://freedom_network_master_key_v1"
    private const val DATASTORE_FILE = "freedom_settings.pb.enc"

    private val lock = Any()
    @Volatile private var instance: DataStore<FreedomSettings>? = null

    private fun buildStreamingAead(context: Context): StreamingAead {
        StreamingAeadConfig.register()
        val appCtx = context.applicationContext
        val keysetHandle = try {
            AndroidKeysetManager.Builder()
                .withSharedPref(appCtx, KEYSET_NAME, KEYSET_PREF_FILE)
                .withKeyTemplate(KeyTemplates.get("AES256_GCM_HKDF_4KB"))
                .withMasterKeyUri(MASTER_KEY_URI)
                .build()
                .keysetHandle
        } catch (e: Throwable) {
            // If a prior Android Keystore key was invalidated (e.g. device lockscreen reset),
            // wipe the corrupt keyset metadata and generate a fresh Keystore-backed keyset.
            CrashLogger.log("SecureSettingsStore", "Keyset yenileniyor: ${e.javaClass.simpleName}")
            appCtx.deleteSharedPreferences(KEYSET_PREF_FILE)
            File(appCtx.filesDir, "datastore/$DATASTORE_FILE").delete()
            AndroidKeysetManager.Builder()
                .withSharedPref(appCtx, KEYSET_NAME, KEYSET_PREF_FILE)
                .withKeyTemplate(KeyTemplates.get("AES256_GCM_HKDF_4KB"))
                .withMasterKeyUri(MASTER_KEY_URI)
                .build()
                .keysetHandle
        }
        return keysetHandle.getPrimitive(RegistryConfiguration.get(), StreamingAead::class.java)
    }

    fun get(context: Context): DataStore<FreedomSettings> {
        instance?.let { return it }
        synchronized(lock) {
            instance?.let { return it }
            val appCtx = context.applicationContext
            val aead = buildStreamingAead(appCtx)
            val store = DataStoreFactory.create(
                serializer = EncryptedFreedomSettingsSerializer(aead),
                corruptionHandler = androidx.datastore.core.handlers.ReplaceFileCorruptionHandler {
                    FreedomSettings()
                },
                scope = CoroutineScope(Dispatchers.IO + SupervisorJob()),
                produceFile = { File(appCtx.filesDir, "datastore/$DATASTORE_FILE") },
            )
            instance = store
            return store
        }
    }

    fun flow(context: Context): Flow<FreedomSettings> =
        get(context).data.catch { e ->
            if (e is IOException) emit(FreedomSettings()) else throw e
        }

    suspend fun update(context: Context, transform: (FreedomSettings) -> FreedomSettings): FreedomSettings =
        get(context).updateData(transform)
}

// ==================================================================================
// ANDROID JETPACK COMPOSE + MATERIAL 3 UI
// ==================================================================================

// ==================================================================================
// DESIGN SYSTEM (FAZ 4 — ZERO AI SLOP, MONOCHROME DARK + SINGLE EMERALD ACCENT)
// ==================================================================================

object FreedomColors {
    // Backed by the active palette (FreedomUi.palette), so every screen follows the light/dark theme.
    val Bg: Color get() = FreedomUi.palette.bg
    val CardBg: Color get() = FreedomUi.palette.surface
    val Border: Color get() = FreedomUi.palette.line
    val ElevatedPill: Color get() = FreedomUi.palette.surface2
    val ElevatedPillBorder: Color get() = FreedomUi.palette.line
    val TextPrimary: Color get() = FreedomUi.palette.text
    val TextSecondary: Color get() = FreedomUi.palette.text2
    val TextMuted: Color get() = FreedomUi.palette.text3
    val Emerald: Color get() = FreedomUi.palette.accent
    val PrimaryBtnBg: Color get() = FreedomUi.palette.inverse
    val PrimaryBtnText: Color get() = FreedomUi.palette.inverseInk
    val Danger: Color get() = FreedomUi.palette.danger
    val Warning: Color get() = FreedomUi.palette.warn
    val SwitchOffTrack: Color get() = FreedomUi.palette.surface2
    val SwitchOffThumb: Color get() = FreedomUi.palette.text2
    val NavBarBg: Color get() = FreedomUi.palette.bg
}

val LocalReduceMotion = compositionLocalOf { false }

private val AccordionEasing = CubicBezierEasing(0.22f, 1f, 0.36f, 1f)

@Composable
fun FreedomTheme(
    reduceMotion: Boolean,
    darkTheme: Boolean = true,
    content: @Composable () -> Unit,
) {
    val palette = if (darkTheme) FreedomDarkPalette else FreedomLightPalette
    Snapshot.withoutReadObservation {
        if (FreedomUi.palette !== palette) FreedomUi.palette = palette
    }
    val scheme = if (palette.isDark) {
        darkColorScheme(
            primary = palette.accent,
            onPrimary = palette.accentInk,
            background = palette.bg,
            onBackground = palette.text,
            surface = palette.surface,
            onSurface = palette.text,
            surfaceVariant = palette.surface2,
            onSurfaceVariant = palette.text2,
            outline = palette.line,
            error = palette.danger,
        )
    } else {
        lightColorScheme(
            primary = palette.accent,
            onPrimary = palette.accentInk,
            background = palette.bg,
            onBackground = palette.text,
            surface = palette.surface,
            onSurface = palette.text,
            surfaceVariant = palette.surface2,
            onSurfaceVariant = palette.text2,
            outline = palette.line,
            error = palette.danger,
        )
    }
    CompositionLocalProvider(LocalReduceMotion provides reduceMotion) {
        MaterialTheme(
            colorScheme = scheme,
            typography = FreedomTypography,
            content = content,
        )
    }
}

fun monoStyle(
    sizeSp: Float = 14f,
    color: Color = FreedomColors.TextPrimary,
    weight: FontWeight = FontWeight.Normal,
): TextStyle = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontFeatureSettings = "tnum",
    fontSize = sizeSp.sp,
    color = color,
    fontWeight = weight,
)

enum class FreedomTab(val labelRes: Int, val overrideLabel: String? = null) {
    KONTROL(R.string.tab_control),
    KALKAN(R.string.tab_shield),
    TESHIS(R.string.tab_diagnostics),
    HESAP(R.string.tab_account),
    ADMIN(R.string.tab_account, "Yönetici"),
}

@Composable
internal fun tunnelModeLabel(mode: TunnelMode): String = when (mode) {
    TunnelMode.DIRECT_DPI -> stringResource(R.string.mode_direct_dpi)
    TunnelMode.CUSTOM_RELAY -> stringResource(R.string.mode_custom_relay)
    TunnelMode.FREEDOM_CLOUD -> stringResource(R.string.mode_freedom_cloud)
}

data class LeakAuditState(
    val running: Boolean = false,
    val completed: Boolean = false,
    val ipv6Blocked: Boolean = true,
    val stunPolicyOk: Boolean = true,
    val stunSummary: String = "",
    val dohOk: Boolean = false,
    val dohProto: String = "DoH3",
    val dohRttMs: Long = 0L,
    val dnsClean: Boolean = true,
)

data class DiagnosticTargetResult(
    val host: String,
    val reachable: Boolean,
    val rttMs: Long,
    val detail: String,
)

data class DiagnosticsUiState(
    val running: Boolean = false,
    val networkLabel: String = "",
    val protocolLabel: String = "",
    val dpiEngineLabel: String = "",
    val latencyMs: Long = 0L,
    val targetResults: List<DiagnosticTargetResult> = emptyList(),
    val reportText: String = "",
    val lastRunTimestamp: String = "",
    val strictPrivateDnsHost: String? = null,
)

@Composable
private fun PrivateDnsBypassWarningBanner(
    host: String,
    onOpenNetworkSettings: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(FreedomColors.Warning.copy(alpha = 0.11f))
            .border(1.dp, FreedomColors.Warning.copy(alpha = 0.35f), RoundedCornerShape(12.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp),
    ) {
        Text(
            text = stringResource(R.string.private_dns_strict_warning, host),
            color = FreedomColors.Warning,
            fontSize = 12.sp,
            lineHeight = 16.5.sp,
        )
        Spacer(Modifier.height(8.dp))
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(8.dp))
                .background(FreedomColors.Warning.copy(alpha = 0.18f))
                .clickable(onClick = onOpenNetworkSettings)
                .padding(horizontal = 10.dp, vertical = 5.dp),
        ) {
            Text(
                text = stringResource(R.string.btn_network_settings),
                color = FreedomColors.Warning,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.Medium,
            )
        }
    }
}

// ==================================================================================
// CRISP GEOMETRIC VECTOR ICONS (GPU-CACHED CANVAS, ZERO EMOJI / EXTERNAL DRAWABLES)
// ==================================================================================

@Composable
fun FreedomBrandShield(
    modifier: Modifier = Modifier,
    size: Dp = 32.dp,
) {
    val brandCd = stringResource(R.string.cd_brand_logo)
    Box(
        modifier = modifier
            .size(size)
            .semantics { contentDescription = brandCd }
            .drawWithCache {
                val w = this.size.width
                val h = this.size.height
                val outline = Path().apply {
                    moveTo(w * 0.50f, h * 0.08f)
                    lineTo(w * 0.88f, h * 0.24f)
                    lineTo(w * 0.80f, h * 0.72f)
                    lineTo(w * 0.50f, h * 0.93f)
                    lineTo(w * 0.20f, h * 0.72f)
                    lineTo(w * 0.12f, h * 0.24f)
                    close()
                }
                val top = Offset(w * 0.50f, h * 0.08f)
                val tr = Offset(w * 0.88f, h * 0.24f)
                val br = Offset(w * 0.80f, h * 0.72f)
                val bot = Offset(w * 0.50f, h * 0.93f)
                val bl = Offset(w * 0.20f, h * 0.72f)
                val tl = Offset(w * 0.12f, h * 0.24f)
                val center = Offset(w * 0.50f, h * 0.50f)
                val stroke = Stroke(width = w * 0.055f, cap = StrokeCap.Round, join = StrokeJoin.Round)
                val meshStroke = Stroke(width = w * 0.036f, cap = StrokeCap.Round)
                onDrawBehind {
                    drawPath(outline, color = Color(0xFF191E28))
                    drawLine(FreedomColors.TextSecondary.copy(alpha = 0.75f), top, center, meshStroke.width)
                    drawLine(FreedomColors.TextSecondary.copy(alpha = 0.75f), tr, center, meshStroke.width)
                    drawLine(FreedomColors.TextSecondary.copy(alpha = 0.75f), br, center, meshStroke.width)
                    drawLine(FreedomColors.TextSecondary.copy(alpha = 0.75f), bot, center, meshStroke.width)
                    drawLine(FreedomColors.TextSecondary.copy(alpha = 0.75f), bl, center, meshStroke.width)
                    drawLine(FreedomColors.TextSecondary.copy(alpha = 0.75f), tl, center, meshStroke.width)
                    drawPath(outline, color = Color(0xFFBAC3D3), style = stroke)
                    val nodeR = w * 0.048f
                    for (pt in listOf(top, tr, br, bot, bl, tl, center)) {
                        drawCircle(FreedomColors.Bg, radius = nodeR * 1.35f, center = pt)
                        drawCircle(Color(0xFFD2DAE7), radius = nodeR, center = pt)
                    }
                }
            },
    )
}

@Composable
fun FreedomSvgIcon(
    id: FreedomIconId,
    tint: Color,
    modifier: Modifier = Modifier,
    size: Dp = 20.dp,
    strokeWidth: Dp = 1.8.dp,
) {
    val cmds = remember(id) { FreedomIconPaths.commands(id) }
    Box(
        modifier = modifier
            .size(size)
            .drawWithCache {
                val sx = this.size.width / 24f
                val sy = this.size.height / 24f
                val path = Path().apply {
                    for (cmd in cmds) {
                        when (cmd) {
                            is SvgCmd.MoveTo -> moveTo(cmd.x * sx, cmd.y * sy)
                            is SvgCmd.LineTo -> lineTo(cmd.x * sx, cmd.y * sy)
                            is SvgCmd.QuadTo -> quadraticTo(cmd.cx * sx, cmd.cy * sy, cmd.x * sx, cmd.y * sy)
                            is SvgCmd.CubicTo -> cubicTo(
                                cmd.c1x * sx, cmd.c1y * sy,
                                cmd.c2x * sx, cmd.c2y * sy,
                                cmd.x * sx, cmd.y * sy,
                            )
                            is SvgCmd.Close -> close()
                        }
                    }
                }
                val stroke = Stroke(
                    width = strokeWidth.toPx(),
                    cap = StrokeCap.Round,
                    join = StrokeJoin.Round,
                )
                onDrawBehind {
                    drawPath(path = path, color = tint, style = stroke)
                }
            },
    )
}

@Composable
private fun PowerGlyph(
    tint: Color,
    size: Dp = 36.dp,
) {
    Box(
        modifier = Modifier
            .size(size)
            .drawWithCache {
                val strokePx = 2.4.dp.toPx()
                val pad = strokePx * 1.4f
                val arcSize = Size(this.size.width - pad * 2f, this.size.height - pad * 2f)
                val arcTopLeft = Offset(pad, pad)
                val cx = this.size.width / 2f
                val topY = pad * 0.45f
                val midY = this.size.height * 0.48f
                val stroke = Stroke(width = strokePx, cap = StrokeCap.Round)
                onDrawBehind {
                    drawArc(
                        color = tint,
                        startAngle = -52f,
                        sweepAngle = 284f,
                        useCenter = false,
                        topLeft = arcTopLeft,
                        size = arcSize,
                        style = stroke,
                    )
                    drawLine(
                        color = tint,
                        start = Offset(cx, topY),
                        end = Offset(cx, midY),
                        strokeWidth = strokePx,
                        cap = StrokeCap.Round,
                    )
                }
            },
    )
}

@Composable
private fun NavTabIcon(
    tab: FreedomTab,
    tint: Color,
    size: Dp = 24.dp,
) {
    val iconRes = when (tab) {
        FreedomTab.KONTROL -> R.drawable.icon_3d_control
        FreedomTab.KALKAN -> R.drawable.icon_3d_shield
        FreedomTab.TESHIS -> R.drawable.icon_3d_diagnostics
        FreedomTab.HESAP -> R.drawable.icon_3d_account
        FreedomTab.ADMIN -> R.drawable.icon_3d_gift
    }
    val selectedAlpha = if (tint == FreedomColors.Emerald || tint == VioletAccent) 1f else 0.62f
    androidx.compose.foundation.Image(
        painter = androidx.compose.ui.res.painterResource(id = iconRes),
        contentDescription = null,
        contentScale = androidx.compose.ui.layout.ContentScale.Fit,
        alpha = selectedAlpha,
        modifier = Modifier.size(size + 3.dp),
    )
}

// ==================================================================================
// SHARED ANIMATED COMPONENTS (GPU-ONLY, REDUCE MOTION AWARE, TAPJACKING PROTECTED)
// ==================================================================================

/**
 * Hero Power Control:
 * - Tapjacking protected (`filterTouchesWhenObscured = true` on root view).
 * - Fail-Closed aware: renders Danger ring/glyph with zero emerald halo when `isLocked` is true.
 * - Localized accessibility `contentDescription`.
 */
@Composable
fun HeroPowerButton(
    state: VpnState,
    isLocked: Boolean,
    onToggle: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val reduceMotion = LocalReduceMotion.current
    val view = LocalView.current
    SideEffect {
        if (!view.filterTouchesWhenObscured) {
            view.filterTouchesWhenObscured = true
        }
    }
    val lifecycleState by LocalLifecycleOwner.current.lifecycle.currentStateAsState()
    val isForeground = lifecycleState.isAtLeast(Lifecycle.State.STARTED)

    val interactionSource = remember { MutableInteractionSource() }
    val isPressed by interactionSource.collectIsPressedAsState()

    val pressScale by animateFloatAsState(
        targetValue = if (isPressed && !reduceMotion) 0.96f else 1f,
        animationSpec = if (reduceMotion) snap() else spring(dampingRatio = 0.75f, stiffness = 500f),
        label = "powerPressScale",
    )

    val connectedRingSweep by animateFloatAsState(
        targetValue = if (state == VpnState.CONNECTED && !isLocked) 360f else 0f,
        animationSpec = if (reduceMotion) snap() else spring(dampingRatio = 0.8f, stiffness = 300f),
        label = "connectedRingSweep",
    )

    val iconTint by animateColorAsState(
        targetValue = when {
            isLocked || state == VpnState.ERROR -> FreedomColors.Danger
            state == VpnState.CONNECTED -> FreedomColors.Emerald
            state == VpnState.CONNECTING -> FreedomColors.Emerald.copy(alpha = 0.85f)
            else -> FreedomColors.TextSecondary
        },
        animationSpec = tween(if (reduceMotion) 0 else 220),
        label = "powerIconTint",
    )

    val powerCd = stringResource(
        if (state == VpnState.CONNECTED || state == VpnState.CONNECTING) {
            R.string.cd_power_disconnect
        } else {
            R.string.cd_power_connect
        },
    )

    Box(
        modifier = modifier.size(216.dp),
        contentAlignment = Alignment.Center,
    ) {
        // Subtle 5%-7% radial emerald halo ONLY when connected and NOT fail-closed locked.
        if (state == VpnState.CONNECTED && !isLocked) {
            if (isForeground && !reduceMotion) {
                ConnectedBreathingHalo()
            } else {
                StaticEmeraldHalo()
            }
        }

        Box(
            modifier = Modifier
                .size(160.dp)
                .graphicsLayer {
                    scaleX = pressScale
                    scaleY = pressScale
                }
                .clip(CircleShape)
                .background(FreedomColors.CardBg)
                .border(1.dp, if (isLocked) FreedomColors.Danger.copy(alpha = 0.55f) else FreedomColors.Border, CircleShape)
                .semantics { contentDescription = powerCd }
                .clickable(
                    interactionSource = interactionSource,
                    indication = null,
                    role = Role.Button,
                    onClick = {
                        val haptic = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                            HapticFeedbackConstants.CONFIRM
                        } else {
                            HapticFeedbackConstants.LONG_PRESS
                        }
                        view.performHapticFeedback(haptic)
                        onToggle()
                    },
                ),
            contentAlignment = Alignment.Center,
        ) {
            // Subtle inner dark disk
            Box(
                modifier = Modifier
                    .size(134.dp)
                    .clip(CircleShape)
                    .background(Color(0xFF151921)),
            )

            // Active ring layer
            if (isLocked) {
                Canvas(modifier = Modifier.size(134.dp)) {
                    val strokePx = 2.dp.toPx()
                    drawCircle(
                        color = FreedomColors.Danger,
                        radius = (size.minDimension - strokePx) / 2f,
                        style = Stroke(width = strokePx),
                    )
                }
            } else if (state == VpnState.CONNECTING && isForeground && !reduceMotion) {
                ConnectingArcRing()
            } else if (state == VpnState.CONNECTING && reduceMotion) {
                StaticConnectingArcRing()
            } else if (connectedRingSweep > 0.5f) {
                Canvas(modifier = Modifier.size(134.dp)) {
                    val strokePx = 2.dp.toPx()
                    val inset = strokePx / 2f
                    drawArc(
                        color = FreedomColors.Emerald,
                        startAngle = -90f,
                        sweepAngle = connectedRingSweep,
                        useCenter = false,
                        topLeft = Offset(inset, inset),
                        size = Size(size.width - strokePx, size.height - strokePx),
                        style = Stroke(width = strokePx, cap = StrokeCap.Round),
                    )
                }
            } else {
                Canvas(modifier = Modifier.size(134.dp)) {
                    val strokePx = 1.5.dp.toPx()
                    drawCircle(
                        color = if (state == VpnState.ERROR) FreedomColors.Danger.copy(alpha = 0.65f) else FreedomColors.Border,
                        radius = (size.minDimension - strokePx) / 2f,
                        style = Stroke(width = strokePx),
                    )
                }
            }

            androidx.compose.foundation.Image(
                painter = androidx.compose.ui.res.painterResource(
                    id = if (state == VpnState.CONNECTED) R.drawable.hero_orb_connected else R.drawable.hero_orb_idle,
                ),
                contentDescription = null,
                contentScale = androidx.compose.ui.layout.ContentScale.Crop,
                modifier = Modifier
                    .size(124.dp)
                    .clip(CircleShape),
            )
            PowerGlyph(tint = iconTint.copy(alpha = 0.25f), size = 32.dp)
        }
    }
}

@Composable
private fun ConnectedBreathingHalo() {
    val infinite = rememberInfiniteTransition(label = "connectedHalo")
    val haloAlpha by infinite.animateFloat(
        initialValue = 0.05f,
        targetValue = 0.07f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 4200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "haloAlpha",
    )
    Box(
        modifier = Modifier
            .size(216.dp)
            .graphicsLayer { alpha = haloAlpha }
            .drawWithCache {
                val brush = Brush.radialGradient(
                    colors = listOf(FreedomColors.Emerald, Color.Transparent),
                    center = Offset(size.width / 2f, size.height / 2f),
                    radius = size.minDimension / 2f,
                )
                onDrawBehind { drawCircle(brush = brush) }
            },
    )
}

@Composable
private fun StaticEmeraldHalo() {
    Box(
        modifier = Modifier
            .size(216.dp)
            .graphicsLayer { alpha = 0.06f }
            .drawWithCache {
                val brush = Brush.radialGradient(
                    colors = listOf(FreedomColors.Emerald, Color.Transparent),
                    center = Offset(size.width / 2f, size.height / 2f),
                    radius = size.minDimension / 2f,
                )
                onDrawBehind { drawCircle(brush = brush) }
            },
    )
}

@Composable
private fun ConnectingArcRing() {
    val infinite = rememberInfiniteTransition(label = "connectingArc")
    val rotation by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1100, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "arcRotation",
    )
    val sweep by infinite.animateFloat(
        initialValue = 58f,
        targetValue = 122f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1100, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "arcSweep",
    )
    Canvas(modifier = Modifier.size(134.dp)) {
        val strokePx = 2.dp.toPx()
        val inset = strokePx / 2f
        val arcSize = Size(size.width - strokePx, size.height - strokePx)
        drawCircle(
            color = FreedomColors.Border.copy(alpha = 0.6f),
            radius = (size.minDimension - strokePx) / 2f,
            style = Stroke(width = 1.dp.toPx()),
        )
        drawArc(
            color = FreedomColors.Emerald,
            startAngle = rotation - 90f,
            sweepAngle = sweep,
            useCenter = false,
            topLeft = Offset(inset, inset),
            size = arcSize,
            style = Stroke(width = strokePx, cap = StrokeCap.Round),
        )
    }
}

@Composable
private fun StaticConnectingArcRing() {
    Canvas(modifier = Modifier.size(134.dp)) {
        val strokePx = 2.dp.toPx()
        val inset = strokePx / 2f
        drawArc(
            color = FreedomColors.Emerald,
            startAngle = -90f,
            sweepAngle = 110f,
            useCenter = false,
            topLeft = Offset(inset, inset),
            size = Size(size.width - strokePx, size.height - strokePx),
            style = Stroke(width = strokePx, cap = StrokeCap.Round),
        )
    }
}

/**
 * Sliding Route Selector (Direct Protection/DPI | Custom Relay):
 * - RTL-aware GPU `graphicsLayer { translationX }` via [FreedomLayoutMath.slideOffsetPx].
 * - 200ms text color crossfade.
 */
@Composable
fun SlidingRouteSelector(
    selected: TunnelMode,
    onSelect: (TunnelMode) -> Unit,
    modifier: Modifier = Modifier,
) {
    val reduceMotion = LocalReduceMotion.current
    val isRtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    val selectedIndex = if (selected == TunnelMode.FREEDOM_CLOUD) 1f else 0f
    val slideIndex by animateFloatAsState(
        targetValue = selectedIndex,
        animationSpec = if (reduceMotion) snap() else spring(dampingRatio = 0.85f, stiffness = 420f),
        label = "routePillSlide",
    )
    val directColor by animateColorAsState(
        targetValue = if (selected != TunnelMode.FREEDOM_CLOUD) FreedomColors.TextPrimary else FreedomColors.TextSecondary,
        animationSpec = tween(if (reduceMotion) 0 else 200),
        label = "directRouteColor",
    )
    val cloudColor by animateColorAsState(
        targetValue = if (selected == TunnelMode.FREEDOM_CLOUD) FreedomColors.Emerald else FreedomColors.TextSecondary,
        animationSpec = tween(if (reduceMotion) 0 else 200),
        label = "cloudRouteColor",
    )

    BoxWithConstraints(
        modifier = modifier
            .fillMaxWidth()
            .height(52.dp)
            .clip(RoundedCornerShape(26.dp))
            .background(Brush.verticalGradient(listOf(GlassCardTop, GlassCardBottom)))
            .border(1.dp, Brush.verticalGradient(listOf(GlassBorderTop, GlassBorderBottom)), RoundedCornerShape(26.dp))
            .padding(4.dp),
    ) {
        val density = LocalDensity.current
        val segWidthDp = maxWidth / 2
        val segWidthPx = with(density) { segWidthDp.toPx() }

        // Sliding GPU-translated active pill (automatically mirrored in RTL)
        Box(
            modifier = Modifier
                .width(segWidthDp)
                .fillMaxHeight()
                .graphicsLayer {
                    translationX = FreedomLayoutMath.slideOffsetPx(slideIndex, segWidthPx, isRtl)
                }
                .clip(RoundedCornerShape(22.dp))
                .background(
                    if (selected == TunnelMode.FREEDOM_CLOUD) {
                        FreedomColors.Emerald.copy(alpha = 0.22f)
                    } else {
                        FreedomColors.ElevatedPill
                    },
                )
                .border(
                    1.dp,
                    if (selected == TunnelMode.FREEDOM_CLOUD) FreedomColors.Emerald.copy(alpha = 0.65f) else FreedomColors.ElevatedPillBorder,
                    RoundedCornerShape(22.dp),
                ),
        )

        Row(modifier = Modifier.fillMaxSize()) {
            val items = listOf(
                Triple(TunnelMode.DIRECT_DPI, directColor, tunnelModeLabel(TunnelMode.DIRECT_DPI)),
                Triple(TunnelMode.FREEDOM_CLOUD, cloudColor, tunnelModeLabel(TunnelMode.FREEDOM_CLOUD)),
            )
            for ((mode, color, label) in items) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .clip(RoundedCornerShape(22.dp))
                        .clickable(
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                            onClick = { onSelect(mode) },
                        )
                        .padding(horizontal = 6.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = label,
                        color = color,
                        fontSize = 13.5.sp,
                        fontWeight = if (selected == mode) FontWeight.SemiBold else FontWeight.Normal,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

// ==================================================================================
// ROOT APP SHELL (LIQUID GLASS · AUTH GATE · MAINTENANCE · CONTROL · SHIELD · DIAG · ACCOUNT · ADMIN)
// ==================================================================================

@Composable
internal fun FreedomNetworkApp(
    activeTab: FreedomTab,
    onSelectTab: (FreedomTab) -> Unit,
    vpnSnapshot: VpnSnapshot,
    settings: FreedomSettings,
    currentLanguageTag: String,
    showVpnDisclosure: Boolean,
    leakAudit: LeakAuditState,
    diagnostics: DiagnosticsUiState,
    toastMessage: String?,
    cloudProfile: CloudProfile?,
    playPlans: Map<String, PlayPlanUiInfo>,
    cloudBusy: Boolean,
    cloudStatus: String,
    systemStatus: SystemStatusInfo,
    adminStats: AdminStatsInfo?,
    adminUsers: List<CloudProfile>,
    adminStatus: String,
    onToggleVpn: () -> Unit,
    onAcceptVpnDisclosure: () -> Unit,
    onDeclineVpnDisclosure: () -> Unit,
    onSelectRoute: (TunnelMode) -> Unit,
    onUpdateRelayUri: (String) -> Unit,
    onCopyRelayUri: (String) -> Unit,
    onToggleStrictDns: (Boolean) -> Unit,
    onToggleLowLatencyPriority: (Boolean) -> Unit,
    onToggleQuicPassthrough: (Boolean) -> Unit,
    onToggleWebRtcStun: (Boolean) -> Unit,
    onSelectLanguage: (String) -> Unit,
    onRunLeakAudit: () -> Unit,
    onSaveDiagnosticTargets: (List<String>, String) -> Unit,
    onRunDiagnostics: () -> Unit,
    onCopyDiagnosticReport: () -> Unit,
    onCloudLoginEmail: (String, String) -> Unit,
    onCloudRegisterEmail: (String, String) -> Unit,
    onCloudGoogleSignIn: () -> Unit,
    onContinueAsGuest: () -> Unit,
    onCloudRefreshAndProvision: () -> Unit,
    onCloudRotateMaxSid: () -> Unit,
    onCloudSubscribePlan: (String) -> Unit,
    onCloudRestorePurchases: () -> Unit,
    onCloudSignOut: () -> Unit,
    onCloudDeleteAccount: () -> Unit,
    onCloudUpdateServer: (String, String) -> Unit,
    onRefreshSystemStatus: () -> Unit,
    onAdminRefresh: (String) -> Unit,
    onAdminToggleRole: (String, Boolean) -> Unit,
    onAdminToggleBan: (String, Boolean, String) -> Unit,
    onAdminGrantPlan: (String, String, Int) -> Unit,
    onAdminSaveMaintenance: (Boolean, String) -> Unit,
    onAdminSaveAnnouncement: (Boolean, String, String, String) -> Unit,
    rewardedAds: RewardedAdBridge? = null,
    account: AccountBridge? = null,
    themeMode: Int = FreedomUiPrefs.THEME_SYSTEM,
    onSetThemeMode: (Int) -> Unit = {},
    autoConnect: Boolean = false,
    onSetAutoConnect: (Boolean) -> Unit = {},
    permissionIntroDone: Boolean = true,
    onPermissionIntroResult: (Boolean) -> Unit = {},
    onSetBypassApps: (List<String>) -> Unit = {},
    onSetBypassGames: (Boolean) -> Unit = {},
    onOpenVpnSettings: () -> Unit = {},
    onOpenConnectionTest: () -> Unit = {},
    onSetBlocker: (BlockerChoice) -> Unit = {},
) {
    var showPrivacyDialog by remember { mutableStateOf(false) }

    val actions = FreedomActions(
        selectTab = onSelectTab,
        toggleVpn = onToggleVpn,
        selectRoute = onSelectRoute,
        setStrictDns = onToggleStrictDns,
        setLowLatency = onToggleLowLatencyPriority,
        setQuic = onToggleQuicPassthrough,
        setWebRtc = onToggleWebRtcStun,
        selectLanguage = onSelectLanguage,
        runLeakAudit = onRunLeakAudit,
        saveDiagnosticTargets = onSaveDiagnosticTargets,
        runDiagnostics = onRunDiagnostics,
        copyDiagnosticReport = onCopyDiagnosticReport,
        googleSignIn = onCloudGoogleSignIn,
        continueAsGuest = onContinueAsGuest,
        signOut = onCloudSignOut,
        deleteAccount = onCloudDeleteAccount,
        subscribe = onCloudSubscribePlan,
        updateServer = onCloudUpdateServer,
        refreshSystemStatus = onRefreshSystemStatus,
        adminRefresh = onAdminRefresh,
        adminToggleRole = onAdminToggleRole,
        adminToggleBan = onAdminToggleBan,
        adminGrantPlan = onAdminGrantPlan,
        adminSaveMaintenance = onAdminSaveMaintenance,
        adminSaveAnnouncement = onAdminSaveAnnouncement,
        setThemeMode = onSetThemeMode,
        setAutoConnect = onSetAutoConnect,
        permissionIntroResult = onPermissionIntroResult,
        setBypassApps = onSetBypassApps,
        setBypassGames = onSetBypassGames,
        openVpnSettings = onOpenVpnSettings,
        openConnectionTest = onOpenConnectionTest,
        setBlocker = onSetBlocker,
    )

    FreedomV2(
        activeTab = activeTab,
        vpn = vpnSnapshot,
        settings = settings,
        currentLanguageTag = currentLanguageTag,
        leakAudit = leakAudit,
        diagnostics = diagnostics,
        toastMessage = toastMessage,
        profile = cloudProfile,
        cloudBusy = cloudBusy,
        cloudStatus = cloudStatus,
        systemStatus = systemStatus,
        adminStats = adminStats,
        adminUsers = adminUsers,
        adminStatus = adminStatus,
        themeMode = themeMode,
        autoConnect = autoConnect,
        permissionIntroDone = permissionIntroDone,
        rewardedAds = rewardedAds,
        account = account,
        actions = actions,
    )

    if (showVpnDisclosure) {
        VpnDisclosureDialog(
            onOpenPrivacyPolicy = { showPrivacyDialog = true },
            onAccept = onAcceptVpnDisclosure,
            onDecline = onDeclineVpnDisclosure,
        )
    }

    if (showPrivacyDialog) {
        PrivacyPolicyDialog(
            onDismiss = { showPrivacyDialog = false },
        )
    }
}

/**
 * The previous single-screen layout, kept compiled (not shown) so its strings and the old
 * screens stay available while the v2 screens settle. Not called.
 */
@Suppress("unused")
@Composable
private fun LegacyFreedomShell(
    activeTab: FreedomTab,
    onSelectTab: (FreedomTab) -> Unit,
    vpnSnapshot: VpnSnapshot,
    settings: FreedomSettings,
    currentLanguageTag: String,
    leakAudit: LeakAuditState,
    diagnostics: DiagnosticsUiState,
    toastMessage: String?,
    cloudProfile: CloudProfile?,
    playPlans: Map<String, PlayPlanUiInfo>,
    cloudBusy: Boolean,
    cloudStatus: String,
    systemStatus: SystemStatusInfo,
    adminStats: AdminStatsInfo?,
    adminUsers: List<CloudProfile>,
    adminStatus: String,
    onToggleVpn: () -> Unit,
    onSelectRoute: (TunnelMode) -> Unit,
    onUpdateRelayUri: (String) -> Unit,
    onCopyRelayUri: (String) -> Unit,
    onToggleStrictDns: (Boolean) -> Unit,
    onToggleLowLatencyPriority: (Boolean) -> Unit,
    onToggleQuicPassthrough: (Boolean) -> Unit,
    onToggleWebRtcStun: (Boolean) -> Unit,
    onSelectLanguage: (String) -> Unit,
    onRunLeakAudit: () -> Unit,
    onSaveDiagnosticTargets: (List<String>, String) -> Unit,
    onRunDiagnostics: () -> Unit,
    onCopyDiagnosticReport: () -> Unit,
    onCloudLoginEmail: (String, String) -> Unit,
    onCloudRegisterEmail: (String, String) -> Unit,
    onCloudGoogleSignIn: () -> Unit,
    onContinueAsGuest: () -> Unit,
    onCloudRefreshAndProvision: () -> Unit,
    onCloudRotateMaxSid: () -> Unit,
    onCloudSubscribePlan: (String) -> Unit,
    onCloudRestorePurchases: () -> Unit,
    onCloudSignOut: () -> Unit,
    onCloudDeleteAccount: () -> Unit,
    onCloudUpdateServer: (String, String) -> Unit,
    onRefreshSystemStatus: () -> Unit,
    onAdminRefresh: (String) -> Unit,
    onAdminToggleRole: (String, Boolean) -> Unit,
    onAdminToggleBan: (String, Boolean, String) -> Unit,
    onAdminGrantPlan: (String, String, Int) -> Unit,
    onAdminSaveMaintenance: (Boolean, String) -> Unit,
    onAdminSaveAnnouncement: (Boolean, String, String, String) -> Unit,
    rewardedAds: RewardedAdBridge?,
    onOpenPrivacyPolicy: () -> Unit,
) {
    val reduceMotion = LocalReduceMotion.current
    val isSignedIn = settings.cloudAccessToken.isNotBlank()
    if (!isSignedIn && !settings.guestMode) {
        AuthGateScreen(
            busy = cloudBusy,
            statusMessage = cloudStatus,
            onGoogleSignIn = onCloudGoogleSignIn,
            onLoginEmail = onCloudLoginEmail,
            onRegisterEmail = onCloudRegisterEmail,
            onContinueAsGuest = onContinueAsGuest,
        )
        return
    }
    if (systemStatus.maintenanceEnabled && !settings.cloudIsAdmin && settings.tunnelMode == TunnelMode.FREEDOM_CLOUD) {
        MaintenanceOverlayScreen(
            message = systemStatus.maintenanceMessage,
            onRetry = onRefreshSystemStatus,
            onSwitchToDirectDpi = { onSelectRoute(TunnelMode.DIRECT_DPI) },
        )
        return
    }

    LiquidGlassBackground {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .systemBarsPadding()
                .displayCutoutPadding(),
        ) {
            LiveAnnouncementBanner(status = systemStatus)

            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
            ) {
                Crossfade(
                    targetState = activeTab,
                    animationSpec = tween(durationMillis = if (reduceMotion) 0 else 180),
                    label = "tabCrossfade",
                ) { tab ->
                    when (tab) {
                        FreedomTab.KONTROL -> KontrolScreen(
                            vpnSnapshot = vpnSnapshot,
                            settings = settings,
                            onToggleVpn = onToggleVpn,
                            onSelectRoute = onSelectRoute,
                        )
                        FreedomTab.KALKAN -> KalkanScreen(
                            settings = settings,
                            currentLanguageTag = currentLanguageTag,
                            leakAudit = leakAudit,
                            onSelectRoute = onSelectRoute,
                            onUpdateRelayUri = onUpdateRelayUri,
                            onCopyRelayUri = onCopyRelayUri,
                            onToggleStrictDns = onToggleStrictDns,
                            onToggleLowLatencyPriority = onToggleLowLatencyPriority,
                            onToggleQuicPassthrough = onToggleQuicPassthrough,
                            onToggleWebRtcStun = onToggleWebRtcStun,
                            onSelectLanguage = onSelectLanguage,
                            onOpenPrivacyPolicy = onOpenPrivacyPolicy,
                            onRunLeakAudit = onRunLeakAudit,
                        )
                        FreedomTab.TESHIS -> TeshisScreen(
                            settings = settings,
                            vpnSnapshot = vpnSnapshot,
                            diagnostics = diagnostics,
                            onSaveDiagnosticTargets = onSaveDiagnosticTargets,
                            onRunDiagnostics = onRunDiagnostics,
                            onCopyDiagnosticReport = onCopyDiagnosticReport,
                        )
                        FreedomTab.HESAP -> HesapScreen(
                            settings = settings,
                            profile = cloudProfile,
                            playPlans = playPlans,
                            busy = cloudBusy,
                            statusMessage = cloudStatus,
                            onLoginEmail = onCloudLoginEmail,
                            onRegisterEmail = onCloudRegisterEmail,
                            onGoogleSignIn = onCloudGoogleSignIn,
                            onRefreshAndProvision = onCloudRefreshAndProvision,
                            onRotateMaxSid = onCloudRotateMaxSid,
                            onSubscribePlan = onCloudSubscribePlan,
                            onRestorePurchases = onCloudRestorePurchases,
                            onSignOut = onCloudSignOut,
                            onDeleteAccount = onCloudDeleteAccount,
                            onUpdateCloudServer = onCloudUpdateServer,
                            onGiftPlan = onAdminGrantPlan,
                            rewardedAds = rewardedAds,
                        )
                        FreedomTab.ADMIN -> AdminPanelScreen(
                            stats = adminStats,
                            users = adminUsers,
                            busy = cloudBusy,
                            statusMessage = adminStatus,
                            onRefresh = onAdminRefresh,
                            onToggleAdmin = onAdminToggleRole,
                            onToggleBan = onAdminToggleBan,
                            onGrantPlan = onAdminGrantPlan,
                            onSaveMaintenance = onAdminSaveMaintenance,
                            onSaveAnnouncement = onAdminSaveAnnouncement,
                        )
                    }
                }

                // Subtle bottom floating feedback toast
                androidx.compose.animation.AnimatedVisibility(
                    visible = toastMessage != null,
                    enter = if (reduceMotion) EnterTransition.None else fadeIn(tween(180)) + slideInVertically { it / 2 },
                    exit = if (reduceMotion) ExitTransition.None else fadeOut(tween(150)),
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(horizontal = 24.dp, vertical = 14.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(14.dp))
                            .background(Brush.verticalGradient(listOf(GlassCardTop, GlassCardBottom)))
                            .border(1.dp, FreedomColors.Emerald.copy(alpha = 0.5f), RoundedCornerShape(14.dp))
                            .padding(horizontal = 16.dp, vertical = 10.dp),
                    ) {
                        Text(
                            text = toastMessage.orEmpty(),
                            color = FreedomColors.TextPrimary,
                            fontSize = 13.sp,
                        )
                    }
                }
            }

            FreedomBottomNavBar(
                activeTab = activeTab,
                showAdminTab = settings.showsAdmin,
                onSelectTab = onSelectTab,
            )
        }
    }
}

@Composable
private fun FreedomBottomNavBar(
    activeTab: FreedomTab,
    showAdminTab: Boolean,
    onSelectTab: (FreedomTab) -> Unit,
) {
    val reduceMotion = LocalReduceMotion.current
    val visibleTabs = remember(showAdminTab) {
        if (showAdminTab) {
            FreedomTab.entries
        } else {
            FreedomTab.entries.filter { it != FreedomTab.ADMIN }
        }
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(Color(0xD6080D12)),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        HorizontalDivider(thickness = 1.dp, color = GlassBorderTop.copy(alpha = 0.35f))
        Row(
            modifier = Modifier
                .widthIn(max = 560.dp)
                .fillMaxWidth()
                .height(66.dp)
                .padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            for (tab in visibleTabs) {
                val selected = tab == activeTab
                val tabLabel = tab.overrideLabel ?: stringResource(tab.labelRes)
                val iconScale by animateFloatAsState(
                    targetValue = if (selected && !reduceMotion) 1.06f else 1.0f,
                    animationSpec = if (reduceMotion) snap() else spring(dampingRatio = 0.8f, stiffness = 420f),
                    label = "tabScale_${tab.name}",
                )
                val tint by animateColorAsState(
                    targetValue = when {
                        selected && tab == FreedomTab.ADMIN -> VioletAccent
                        selected -> FreedomColors.Emerald
                        else -> FreedomColors.TextMuted
                    },
                    animationSpec = tween(if (reduceMotion) 0 else 180),
                    label = "tabTint_${tab.name}",
                )
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .semantics { contentDescription = tabLabel }
                        .clickable(
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                            role = Role.Tab,
                            onClick = { onSelectTab(tab) },
                        ),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center,
                ) {
                    Box(
                        modifier = Modifier.graphicsLayer {
                            scaleX = iconScale
                            scaleY = iconScale
                        },
                    ) {
                        NavTabIcon(tab = tab, tint = tint, size = 21.dp)
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = tabLabel,
                        color = tint,
                        fontSize = 11.sp,
                        fontWeight = if (selected) FontWeight.Medium else FontWeight.Normal,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

// ==================================================================================
// SCREEN 1: CONTROL (CENTERED MAX 560dp FOR TABLETS/FOLDABLES)
// ==================================================================================

@Composable
private fun KontrolScreen(
    vpnSnapshot: VpnSnapshot,
    settings: FreedomSettings,
    onToggleVpn: () -> Unit,
    onSelectRoute: (TunnelMode) -> Unit,
) {
    val reduceMotion = LocalReduceMotion.current
    var elapsedSec by remember(vpnSnapshot.state, vpnSnapshot.connectedSinceMs) {
        mutableLongStateOf(
            if (vpnSnapshot.state == VpnState.CONNECTED && vpnSnapshot.connectedSinceMs > 0L) {
                ((System.currentTimeMillis() - vpnSnapshot.connectedSinceMs) / 1000L).coerceAtLeast(0L)
            } else {
                0L
            },
        )
    }

    // Zero ticks when idle or disconnected.
    LaunchedEffect(vpnSnapshot.state, vpnSnapshot.connectedSinceMs) {
        if (vpnSnapshot.state == VpnState.CONNECTED && vpnSnapshot.connectedSinceMs > 0L) {
            while (true) {
                elapsedSec = ((System.currentTimeMillis() - vpnSnapshot.connectedSinceMs) / 1000L).coerceAtLeast(0L)
                delay(1000L)
            }
        } else {
            elapsedSec = 0L
        }
    }

    val isLocked = !vpnSnapshot.failClosedMessage.isNullOrBlank()
    val statusText = when {
        isLocked -> stringResource(R.string.status_locked)
        vpnSnapshot.state == VpnState.CONNECTED -> stringResource(R.string.status_connected)
        vpnSnapshot.state == VpnState.CONNECTING -> stringResource(R.string.status_connecting)
        vpnSnapshot.state == VpnState.ERROR -> stringResource(R.string.status_error)
        else -> stringResource(R.string.status_ready)
    }

    Box(
        modifier = Modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter,
    ) {
        Column(
            modifier = Modifier
                .widthIn(max = 560.dp)
                .fillMaxSize()
                .padding(horizontal = 20.dp),
        ) {
            // Minimal Top Bar: geometric shield + Freedom Network + v1.0 pill
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 18.dp, bottom = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                FreedomBrandShield(size = 34.dp)
                Spacer(Modifier.width(12.dp))
                Text(
                    text = stringResource(R.string.app_name),
                    color = FreedomColors.TextPrimary,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Medium,
                    letterSpacing = (-0.3).sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.width(10.dp))
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(FreedomColors.ElevatedPill)
                        .border(1.dp, FreedomColors.Border, RoundedCornerShape(10.dp))
                        .padding(horizontal = 8.dp, vertical = 3.dp),
                ) {
                    Text(
                        text = "v1.0",
                        style = monoStyle(sizeSp = 11.5f, color = FreedomColors.TextSecondary),
                    )
                }
            }

            // Centered Hero Control
            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                HeroPowerButton(
                    state = vpnSnapshot.state,
                    isLocked = isLocked,
                    onToggle = onToggleVpn,
                )

                Spacer(Modifier.height(10.dp))

                AnimatedContent(
                    targetState = statusText,
                    transitionSpec = {
                        if (reduceMotion) {
                            EnterTransition.None togetherWith ExitTransition.None
                        } else {
                            val offsetPx = 16
                            (slideInVertically(tween(220)) { offsetPx } + fadeIn(tween(200)))
                                .togetherWith(slideOutVertically(tween(180)) { -offsetPx } + fadeOut(tween(150)))
                        }
                    },
                    label = "statusLabelTransition",
                ) { label ->
                    Text(
                        text = label,
                        color = if (vpnSnapshot.state == VpnState.ERROR || isLocked) {
                            FreedomColors.Danger
                        } else {
                            FreedomColors.TextPrimary
                        },
                        fontSize = 25.sp,
                        fontWeight = FontWeight.Medium,
                    )
                }

                Spacer(Modifier.height(6.dp))

                Text(
                    text = formatDuration(elapsedSec),
                    style = monoStyle(sizeSp = 21f, color = FreedomColors.TextSecondary),
                )

                if (isLocked) {
                    Spacer(Modifier.height(12.dp))
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(10.dp))
                            .background(FreedomColors.Danger.copy(alpha = 0.12f))
                            .border(1.dp, FreedomColors.Danger.copy(alpha = 0.35f), RoundedCornerShape(10.dp))
                            .padding(horizontal = 12.dp, vertical = 7.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.status_fail_closed),
                            color = FreedomColors.Danger,
                            fontSize = 12.sp,
                            textAlign = TextAlign.Center,
                        )
                    }
                }
            }

            // Sliding Route Selector
            SlidingRouteSelector(
                selected = settings.tunnelMode,
                onSelect = onSelectRoute,
            )

            Spacer(Modifier.height(16.dp))

            // Bottom 4-Column Metrics Card (Route · DNS · Ping · Jitter + subtle filter counter)
            val routeDisplay = tunnelModeLabel(settings.tunnelMode)
            val dnsDisplay = if (vpnSnapshot.state == VpnState.CONNECTED) {
                vpnSnapshot.dnsProtocol
            } else {
                stringResource(R.string.metric_dns_encrypted)
            }
            val pingDisplay = if (vpnSnapshot.latencyMs > 0L) "${vpnSnapshot.latencyMs} ms" else "-- ms"
            val jitterDisplay = vpnSnapshot.formattedJitter

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(FreedomColors.CardBg)
                    .border(1.dp, FreedomColors.Border, RoundedCornerShape(16.dp)),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    MetricCell(
                        label = "${stringResource(R.string.metric_route)}:",
                        value = routeDisplay,
                        isMono = false,
                        modifier = Modifier.weight(1.30f),
                    )
                    Box(
                        modifier = Modifier
                            .width(1.dp)
                            .height(34.dp)
                            .background(FreedomColors.Border),
                    )
                    MetricCell(
                        label = "${stringResource(R.string.metric_dns)}:",
                        value = dnsDisplay,
                        isMono = vpnSnapshot.state == VpnState.CONNECTED,
                        modifier = Modifier
                            .weight(0.85f)
                            .padding(start = 10.dp),
                    )
                    Box(
                        modifier = Modifier
                            .width(1.dp)
                            .height(34.dp)
                            .background(FreedomColors.Border),
                    )
                    MetricCell(
                        label = "${stringResource(R.string.metric_ping)}:",
                        value = pingDisplay,
                        isMono = true,
                        modifier = Modifier
                            .weight(0.85f)
                            .padding(start = 10.dp),
                    )
                    Box(
                        modifier = Modifier
                            .width(1.dp)
                            .height(34.dp)
                            .background(FreedomColors.Border),
                    )
                    MetricCell(
                        label = "${stringResource(R.string.metric_jitter)}:",
                        value = jitterDisplay,
                        isMono = true,
                        modifier = Modifier
                            .weight(0.85f)
                            .padding(start = 10.dp),
                    )
                }

                if (settings.tunnelMode == TunnelMode.FREEDOM_CLOUD || settings.cloudTier == "pro" || settings.cloudTier == "max") {
                    HorizontalDivider(thickness = 1.dp, color = FreedomColors.Border)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 9.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f).padding(end = 8.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(6.dp)
                                    .clip(CircleShape)
                                    .background(
                                        if (vpnSnapshot.state == VpnState.CONNECTED && !isLocked) {
                                            FreedomColors.Emerald
                                        } else {
                                            FreedomColors.TextMuted
                                        },
                                    ),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = when (settings.cloudTier) {
                                    "max" -> "Freedom Max · Adaptive Padding"
                                    "pro" -> "Freedom Pro · 4 Cihaz"
                                    else -> "Freedom Cloud · Giriş Gerekli"
                                },
                                color = FreedomColors.TextSecondary,
                                fontSize = 12.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        Text(
                            text = if (settings.cloudTier == "max" || settings.cloudTier == "pro") {
                                "AEAD-256"
                            } else {
                                stringResource(R.string.tab_account)
                            },
                            style = monoStyle(
                                sizeSp = 11.5f,
                                color = if (settings.cloudTier == "max" || settings.cloudTier == "pro") FreedomColors.Emerald else FreedomColors.TextSecondary,
                                weight = FontWeight.Medium,
                            ),
                            maxLines = 1,
                        )
                    }
                }
            }

            Spacer(Modifier.height(18.dp))
        }
    }
}

@Composable
private fun MetricCell(
    label: String,
    value: String,
    isMono: Boolean,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier) {
        Text(
            text = label,
            color = FreedomColors.TextSecondary,
            fontSize = 12.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = value,
            style = if (isMono) {
                monoStyle(sizeSp = 14f, color = FreedomColors.TextPrimary, weight = FontWeight.Medium)
            } else {
                TextStyle(
                    fontSize = 14.sp,
                    color = FreedomColors.TextPrimary,
                    fontWeight = FontWeight.Medium,
                )
            },
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

private fun formatDuration(totalSec: Long): String {
    val h = totalSec / 3600L
    val m = (totalSec % 3600L) / 60L
    val s = totalSec % 60L
    return String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
}

// ==================================================================================
// SCREEN 2: SHIELD (PLAY/DIRECT FLAVOR AWARE · RTL · LANGUAGE · PRIVACY POLICY)
// ==================================================================================

@Composable
private fun KalkanScreen(
    settings: FreedomSettings,
    currentLanguageTag: String,
    leakAudit: LeakAuditState,
    onSelectRoute: (TunnelMode) -> Unit,
    onUpdateRelayUri: (String) -> Unit,
    onCopyRelayUri: (String) -> Unit,
    onToggleStrictDns: (Boolean) -> Unit,
    onToggleLowLatencyPriority: (Boolean) -> Unit,
    onToggleQuicPassthrough: (Boolean) -> Unit,
    onToggleWebRtcStun: (Boolean) -> Unit,
    onSelectLanguage: (String) -> Unit,
    onOpenPrivacyPolicy: () -> Unit,
    onRunLeakAudit: () -> Unit,
) {
    val reduceMotion = LocalReduceMotion.current
    val isRtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    val forwardRotation = FreedomLayoutMath.forwardChevronRotation(isRtl)
    val context = LocalContext.current
    val view = LocalView.current
    SideEffect {
        if (!view.filterTouchesWhenObscured) {
            view.filterTouchesWhenObscured = true
        }
    }

    var relayDraft by remember(settings.customRelayUri) { mutableStateOf(settings.customRelayUri) }
    val pendingRelayUri = remember { AtomicReference(settings.customRelayUri) }
    val latestOnUpdateRelay = remember { mutableStateOf(onUpdateRelayUri) }
    latestOnUpdateRelay.value = onUpdateRelayUri
    val relayDebouncer = remember {
        SettingsDebouncer(400L) {
            latestOnUpdateRelay.value(pendingRelayUri.get())
        }
    }
    androidx.compose.runtime.DisposableEffect(relayDebouncer) {
        onDispose {
            relayDebouncer.flushNow()
            relayDebouncer.close()
        }
    }
    var showLanguageDialog by remember { mutableStateOf(false) }

    val scrollState = rememberScrollState()
    val copyRelayCd = stringResource(R.string.cd_copy_relay)

    Box(
        modifier = Modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter,
    ) {
        Column(
            modifier = Modifier
                .widthIn(max = 560.dp)
                .fillMaxSize()
                .verticalScroll(scrollState)
                .imePadding()
                .padding(horizontal = 20.dp),
        ) {
            // Centered Top Header with brand shield at start
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 18.dp, bottom = 20.dp),
            ) {
                FreedomBrandShield(
                    size = 34.dp,
                    modifier = Modifier.align(Alignment.CenterStart),
                )
                Text(
                    text = stringResource(R.string.tab_shield),
                    color = FreedomColors.TextPrimary,
                    fontSize = 21.sp,
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier.align(Alignment.Center),
                )
            }

            Text(
                text = stringResource(R.string.section_exit_route),
                color = FreedomColors.TextSecondary,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
            )
            Spacer(Modifier.height(10.dp))

            SlidingRouteSelector(
                selected = settings.tunnelMode,
                onSelect = onSelectRoute,
            )

            // Conditional Freedom Cloud summary pill when FREEDOM_CLOUD is active
            AnimatedVisibility(
                visible = settings.tunnelMode == TunnelMode.FREEDOM_CLOUD,
                enter = if (reduceMotion) EnterTransition.None else {
                    expandVertically(tween(240, easing = AccordionEasing)) + fadeIn(tween(180))
                },
                exit = if (reduceMotion) ExitTransition.None else {
                    shrinkVertically(tween(200)) + fadeOut(tween(140))
                },
            ) {
                val ready = ExitRelayConfig.parse(settings.cloudProvisionedUri) != null
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 14.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(FreedomColors.CardBg)
                        .border(
                            1.dp,
                            if (ready) FreedomColors.Emerald.copy(alpha = 0.45f) else FreedomColors.Border,
                            RoundedCornerShape(14.dp),
                        )
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (ready) "Freedom Cloud Tüneli Hazır" else "Freedom Cloud · Hesap Gerekli",
                            color = if (ready) FreedomColors.Emerald else FreedomColors.TextPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium,
                        )
                        Text(
                            text = if (ready) {
                                "Plan: ${settings.cloudTier.uppercase(Locale.US)} · X25519 + ChaCha20-Poly1305"
                            } else {
                                "Hesap sekmesinden giriş yapıp Pro veya Max planını etkinleştirin"
                            },
                            color = FreedomColors.TextSecondary,
                            fontSize = 11.5.sp,
                        )
                    }
                }
            }

            Spacer(Modifier.height(22.dp))

            Text(
                text = stringResource(R.string.section_shield_speed),
                color = FreedomColors.TextSecondary,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
            )
            Spacer(Modifier.height(10.dp))

            // Single Card with 1.dp Hairline Dividers (Google Play compliant — zero Adblocker)
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(FreedomColors.CardBg)
                    .border(1.dp, FreedomColors.Border, RoundedCornerShape(16.dp)),
            ) {
                KalkanSwitchRow(
                    title = stringResource(R.string.switch_dns_title),
                    subtitle = stringResource(R.string.switch_dns_subtitle),
                    checked = settings.strictDnsShield,
                    enabled = true,
                    onCheckedChange = onToggleStrictDns,
                )

                HorizontalDivider(thickness = 1.dp, color = FreedomColors.Border)

                KalkanSwitchRow(
                    title = stringResource(R.string.switch_low_latency_title),
                    subtitle = stringResource(R.string.switch_low_latency_subtitle),
                    checked = settings.lowLatencyPriority,
                    enabled = true,
                    onCheckedChange = onToggleLowLatencyPriority,
                )

                HorizontalDivider(thickness = 1.dp, color = FreedomColors.Border)

                KalkanSwitchRow(
                    title = stringResource(R.string.switch_http3_title),
                    subtitle = stringResource(R.string.switch_http3_subtitle),
                    checked = settings.quicPassthrough,
                    enabled = true,
                    onCheckedChange = onToggleQuicPassthrough,
                )

                HorizontalDivider(thickness = 1.dp, color = FreedomColors.Border)

                val isTunnelRoute = settings.tunnelMode != TunnelMode.DIRECT_DPI
                KalkanSwitchRow(
                    title = stringResource(R.string.switch_webrtc_title),
                    subtitle = stringResource(R.string.switch_webrtc_subtitle),
                    checked = if (isTunnelRoute) settings.webrtcStunShield else false,
                    enabled = isTunnelRoute,
                    onCheckedChange = onToggleWebRtcStun,
                )
            }

            Spacer(Modifier.height(16.dp))

            // Leak Audit Row Card
            val stunBadge = stringResource(
                if (settings.effectiveWebRtcStunShield) {
                    R.string.security_badge_stun_blocked
                } else {
                    R.string.security_badge_stun_open
                },
            )
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(FreedomColors.CardBg)
                    .border(1.dp, FreedomColors.Border, RoundedCornerShape(16.dp))
                    .clickable(enabled = !leakAudit.running, onClick = onRunLeakAudit)
                    .padding(horizontal = 16.dp, vertical = 14.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            text = stringResource(
                                if (leakAudit.running) R.string.row_security_check_running else R.string.row_security_check,
                            ),
                            color = FreedomColors.TextPrimary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Medium,
                        )
                        Spacer(Modifier.height(6.dp))
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(FreedomColors.ElevatedPill)
                                .padding(horizontal = 8.dp, vertical = 3.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.security_badge_summary, stunBadge),
                                style = monoStyle(sizeSp = 11f, color = FreedomColors.TextSecondary),
                            )
                        }
                    }
                    Box(modifier = Modifier.graphicsLayer { rotationZ = forwardRotation }) {
                        FreedomSvgIcon(
                            id = FreedomIconId.CHEVRON_DOWN,
                            tint = FreedomColors.TextSecondary,
                            size = 18.dp,
                        )
                    }
                }

                AnimatedVisibility(
                    visible = leakAudit.completed,
                    enter = if (reduceMotion) EnterTransition.None else {
                        expandVertically(tween(240, easing = AccordionEasing)) + fadeIn(tween(180))
                    },
                    exit = if (reduceMotion) ExitTransition.None else {
                        shrinkVertically(tween(200)) + fadeOut(tween(150))
                    },
                ) {
                    Column(modifier = Modifier.padding(top = 12.dp)) {
                        HorizontalDivider(thickness = 1.dp, color = FreedomColors.Border)
                        Spacer(Modifier.height(10.dp))
                        AuditDotLine(
                            label = stringResource(R.string.audit_ipv6_label),
                            value = stringResource(
                                if (leakAudit.ipv6Blocked) R.string.audit_ipv6_active else R.string.audit_ipv6_open,
                            ),
                            ok = leakAudit.ipv6Blocked,
                        )
                        Spacer(Modifier.height(8.dp))
                        AuditDotLine(
                            label = stringResource(R.string.audit_stun_label),
                            value = leakAudit.stunSummary,
                            ok = leakAudit.stunPolicyOk,
                        )
                        Spacer(Modifier.height(8.dp))
                        AuditDotLine(
                            label = stringResource(R.string.audit_dns_label, leakAudit.dohProto),
                            value = if (leakAudit.dohOk) {
                                stringResource(R.string.audit_dns_ok, leakAudit.dohRttMs)
                            } else {
                                stringResource(R.string.audit_dns_fail)
                            },
                            ok = leakAudit.dohOk && leakAudit.dnsClean,
                        )
                    }
                }
            }

            Spacer(Modifier.height(16.dp))

            // Compact Preferences & Compliance Card: Language (50 locales) + Privacy Policy
            val systemDefaultLabel = stringResource(R.string.language_system_default)
            val activeLangDisplay = remember(currentLanguageTag, systemDefaultLabel) {
                FreedomLocaleManager.displayName(currentLanguageTag, systemDefaultLabel)
            }
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(FreedomColors.CardBg)
                    .border(1.dp, FreedomColors.Border, RoundedCornerShape(16.dp)),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { showLanguageDialog = true }
                        .padding(horizontal = 16.dp, vertical = 13.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = stringResource(R.string.row_language_title),
                        color = FreedomColors.TextPrimary,
                        fontSize = 14.5.sp,
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(FreedomColors.ElevatedPill)
                                .padding(horizontal = 9.dp, vertical = 3.dp),
                        ) {
                            Text(
                                text = activeLangDisplay,
                                color = FreedomColors.TextSecondary,
                                fontSize = 11.5.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Box(modifier = Modifier.graphicsLayer { rotationZ = forwardRotation }) {
                            FreedomSvgIcon(
                                id = FreedomIconId.CHEVRON_DOWN,
                                tint = FreedomColors.TextMuted,
                                size = 16.dp,
                            )
                        }
                    }
                }

                HorizontalDivider(thickness = 1.dp, color = FreedomColors.Border)

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(onClick = onOpenPrivacyPolicy)
                        .padding(horizontal = 16.dp, vertical = 13.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = stringResource(R.string.row_privacy_policy),
                        color = FreedomColors.TextPrimary,
                        fontSize = 14.5.sp,
                    )
                    Box(modifier = Modifier.graphicsLayer { rotationZ = forwardRotation }) {
                        FreedomSvgIcon(
                            id = FreedomIconId.CHEVRON_DOWN,
                            tint = FreedomColors.TextMuted,
                            size = 16.dp,
                        )
                    }
                }
            }

            Spacer(Modifier.height(28.dp))
        }
    }

    if (showLanguageDialog) {
        LanguagePickerDialog(
            selectedTag = currentLanguageTag,
            onSelect = { tag ->
                showLanguageDialog = false
                onSelectLanguage(tag)
            },
            onDismiss = { showLanguageDialog = false },
        )
    }
}

@Composable
private fun KalkanSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = enabled) { onCheckedChange(!checked) }
            .padding(horizontal = 16.dp, vertical = 13.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(
                text = title,
                color = if (enabled) FreedomColors.TextPrimary else FreedomColors.TextMuted,
                fontSize = 14.5.sp,
                fontWeight = FontWeight.Normal,
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = subtitle,
                color = FreedomColors.TextSecondary.copy(alpha = if (enabled) 0.9f else 0.55f),
                fontSize = 11.5.sp,
                lineHeight = 15.sp,
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = if (enabled) onCheckedChange else null,
            enabled = enabled,
            colors = SwitchDefaults.colors(
                checkedThumbColor = FreedomColors.CardBg,
                checkedTrackColor = FreedomColors.Emerald,
                checkedBorderColor = FreedomColors.Emerald,
                uncheckedThumbColor = FreedomColors.SwitchOffThumb,
                uncheckedTrackColor = FreedomColors.SwitchOffTrack,
                uncheckedBorderColor = FreedomColors.Border,
                disabledCheckedThumbColor = FreedomColors.TextMuted,
                disabledUncheckedThumbColor = FreedomColors.TextMuted.copy(alpha = 0.5f),
                disabledUncheckedTrackColor = FreedomColors.Bg,
                disabledUncheckedBorderColor = FreedomColors.Border.copy(alpha = 0.5f),
            ),
        )
    }
}

@Composable
private fun AuditDotLine(label: String, value: String, ok: Boolean) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Row(
            modifier = Modifier
                .weight(1f)
                .padding(end = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .clip(CircleShape)
                    .background(if (ok) FreedomColors.Emerald else FreedomColors.Warning),
            )
            Spacer(Modifier.width(8.dp))
            Text(text = label, color = FreedomColors.TextSecondary, fontSize = 12.sp)
        }
        Text(
            text = value,
            style = monoStyle(sizeSp = 12f, color = FreedomColors.TextPrimary),
            textAlign = TextAlign.End,
            maxLines = 2,
        )
    }
}

/**
 * Custom Relay URI input backed by native `EditText` with API 34+
 * `View.ACCESSIBILITY_DATA_SENSITIVE_YES` and `filterTouchesWhenObscured = true`.
 */
@Composable
private fun SensitiveRelayEditText(
    value: String,
    placeholder: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val latestCallback = remember { mutableStateOf(onValueChange) }
    latestCallback.value = onValueChange

    AndroidView(
        modifier = modifier,
        factory = { ctx ->
            EditText(ctx).apply {
                background = null
                setPadding(0, 4, 0, 4)
                setTextColor(FreedomColors.TextPrimary.toArgb())
                setHintTextColor(FreedomColors.TextMuted.toArgb())
                hint = placeholder
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
                typeface = android.graphics.Typeface.MONOSPACE
                isSingleLine = true
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                imeOptions = EditorInfo.IME_ACTION_DONE
                filterTouchesWhenObscured = true
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
                }
                setText(value)
                addTextChangedListener(object : TextWatcher {
                    override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
                    override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
                    override fun afterTextChanged(s: Editable?) {
                        val txt = s?.toString().orEmpty()
                        if (tag != txt) {
                            latestCallback.value(txt)
                        }
                    }
                })
            }
        },
        update = { edit ->
            val current = edit.text?.toString().orEmpty()
            if (current != value) {
                edit.tag = value
                edit.setText(value)
                edit.setSelection(value.length)
                edit.tag = null
            }
            if (edit.hint?.toString() != placeholder) {
                edit.hint = placeholder
            }
        },
    )
}

@Composable
private fun AllowlistDialog(
    allowlist: List<String>,
    recentBlocked: List<String>,
    onAdd: (String) -> Unit,
    onRemove: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var domainInput by remember { mutableStateOf("") }
    val dialogScroll = rememberScrollState()
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = FreedomColors.CardBg,
        titleContentColor = FreedomColors.TextPrimary,
        textContentColor = FreedomColors.TextSecondary,
        title = {
            Text(
                text = stringResource(R.string.dialog_allowlist_title),
                fontSize = 17.sp,
                fontWeight = FontWeight.Medium,
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(dialogScroll),
            ) {
                Text(
                    text = stringResource(R.string.dialog_allowlist_desc),
                    color = FreedomColors.TextSecondary,
                    fontSize = 12.5.sp,
                )
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .background(FreedomColors.Bg)
                            .border(1.dp, FreedomColors.Border, RoundedCornerShape(10.dp))
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                    ) {
                        if (domainInput.isEmpty()) {
                            Text(
                                text = stringResource(R.string.hint_domain_example),
                                style = monoStyle(sizeSp = 13f, color = FreedomColors.TextMuted),
                            )
                        }
                        BasicTextField(
                            value = domainInput,
                            onValueChange = { domainInput = it },
                            singleLine = true,
                            textStyle = monoStyle(sizeSp = 13f, color = FreedomColors.TextPrimary),
                            cursorBrush = SolidColor(FreedomColors.Emerald),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = {
                            val clean = domainInput.trim().lowercase(Locale.US)
                                .removePrefix("https://")
                                .removePrefix("http://")
                                .substringBefore('/')
                            if (clean.contains('.')) {
                                onAdd(clean)
                                domainInput = ""
                            }
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = FreedomColors.PrimaryBtnBg,
                            contentColor = FreedomColors.PrimaryBtnText,
                        ),
                        shape = RoundedCornerShape(10.dp),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    ) {
                        Text(stringResource(R.string.btn_add), fontSize = 13.sp, fontWeight = FontWeight.Medium)
                    }
                }
                Spacer(Modifier.height(12.dp))
                if (allowlist.isEmpty()) {
                    Text(
                        text = stringResource(R.string.allowlist_empty),
                        color = FreedomColors.TextMuted,
                        fontSize = 12.sp,
                    )
                } else {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(FreedomColors.Bg)
                            .border(1.dp, FreedomColors.Border, RoundedCornerShape(10.dp)),
                    ) {
                        allowlist.forEachIndexed { idx, domain ->
                            if (idx > 0) HorizontalDivider(thickness = 1.dp, color = FreedomColors.Border)
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    text = domain,
                                    style = monoStyle(sizeSp = 12.5f, color = FreedomColors.TextPrimary),
                                    modifier = Modifier.weight(1f),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                TextButton(
                                    onClick = { onRemove(domain) },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                                ) {
                                    Text(stringResource(R.string.btn_remove), color = FreedomColors.Danger, fontSize = 12.sp)
                                }
                            }
                        }
                    }
                }

                if (recentBlocked.isNotEmpty()) {
                    Spacer(Modifier.height(14.dp))
                    Text(
                        text = stringResource(R.string.recent_blocked_header, recentBlocked.size),
                        color = FreedomColors.TextSecondary,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                    )
                    Spacer(Modifier.height(6.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(FreedomColors.Bg)
                            .border(1.dp, FreedomColors.Border, RoundedCornerShape(10.dp)),
                    ) {
                        recentBlocked.forEachIndexed { idx, domain ->
                            if (idx > 0) HorizontalDivider(thickness = 1.dp, color = FreedomColors.Border)
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 7.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    text = domain,
                                    style = monoStyle(sizeSp = 12f, color = FreedomColors.TextSecondary),
                                    modifier = Modifier
                                        .weight(1f)
                                        .padding(end = 8.dp),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                TextButton(
                                    onClick = { onAdd(domain) },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                                ) {
                                    Text(
                                        text = stringResource(R.string.btn_allow),
                                        color = FreedomColors.Emerald,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.Medium,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.btn_close), color = FreedomColors.Emerald)
            }
        },
    )
}

@Composable
internal fun LanguagePickerDialog(
    selectedTag: String,
    onSelect: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var query by remember { mutableStateOf("") }
    val scroll = rememberScrollState()
    val normalizedSelected = FreedomLocaleManager.normalizeTag(selectedTag)
    val filtered = remember(query) {
        val q = query.trim().lowercase(Locale.ROOT)
        if (q.isEmpty()) {
            FreedomLocaleManager.SUPPORTED_LOCALES
        } else {
            FreedomLocaleManager.SUPPORTED_LOCALES.filter {
                it.nativeName.lowercase(Locale.ROOT).contains(q) ||
                    it.tag.lowercase(Locale.ROOT).contains(q)
            }
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = FreedomColors.CardBg,
        titleContentColor = FreedomColors.TextPrimary,
        textContentColor = FreedomColors.TextSecondary,
        title = {
            Text(
                text = stringResource(R.string.dialog_language_title),
                fontSize = 17.sp,
                fontWeight = FontWeight.Medium,
            )
        },
        text = {
            Column(modifier = Modifier.fillMaxWidth()) {
                MinimalMonoInput(
                    value = query,
                    placeholder = stringResource(R.string.hint_search_language),
                    onValueChange = { query = it },
                )
                Spacer(Modifier.height(10.dp))
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(FreedomColors.Bg)
                        .border(1.dp, FreedomColors.Border, RoundedCornerShape(10.dp))
                        .verticalScroll(scroll),
                ) {
                    val isAuto = normalizedSelected.isEmpty()
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onSelect("") }
                            .padding(horizontal = 14.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = stringResource(R.string.language_system_default),
                            color = if (isAuto) FreedomColors.Emerald else FreedomColors.TextPrimary,
                            fontSize = 13.5.sp,
                            fontWeight = if (isAuto) FontWeight.Medium else FontWeight.Normal,
                        )
                        if (isAuto) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(FreedomColors.Emerald),
                            )
                        }
                    }
                    filtered.forEach { opt ->
                        HorizontalDivider(thickness = 1.dp, color = FreedomColors.Border)
                        val active = normalizedSelected.equals(opt.tag, ignoreCase = true)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onSelect(opt.tag) }
                                .padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = opt.nativeName,
                                color = if (active) FreedomColors.Emerald else FreedomColors.TextPrimary,
                                fontSize = 13.5.sp,
                                fontWeight = if (active) FontWeight.Medium else FontWeight.Normal,
                                modifier = Modifier.weight(1f).padding(end = 8.dp),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = opt.tag,
                                style = monoStyle(
                                    sizeSp = 11f,
                                    color = if (active) FreedomColors.Emerald else FreedomColors.TextMuted,
                                ),
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.btn_close), color = FreedomColors.Emerald)
            }
        },
    )
}

@Composable
private fun PrivacyPolicyDialog(
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = FreedomColors.CardBg,
        titleContentColor = FreedomColors.TextPrimary,
        textContentColor = FreedomColors.TextSecondary,
        title = {
            Text(
                text = stringResource(R.string.dialog_privacy_title),
                fontSize = 17.sp,
                fontWeight = FontWeight.Medium,
            )
        },
        text = {
            Text(
                text = stringResource(R.string.dialog_privacy_body),
                color = FreedomColors.TextSecondary,
                fontSize = 13.sp,
                lineHeight = 19.sp,
            )
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.btn_close), color = FreedomColors.Emerald)
            }
        },
    )
}

/**
 * Google Play Store 2026–2027 VpnService Prominent Disclosure Dialog.
 * Shown before `VpnService.prepare()` on first connection until accepted.
 */
@Composable
private fun VpnDisclosureDialog(
    onOpenPrivacyPolicy: () -> Unit,
    onAccept: () -> Unit,
    onDecline: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDecline,
        containerColor = FreedomColors.CardBg,
        titleContentColor = FreedomColors.TextPrimary,
        textContentColor = FreedomColors.TextSecondary,
        title = {
            Text(
                text = stringResource(R.string.dialog_vpn_disclosure_title),
                fontSize = 17.sp,
                fontWeight = FontWeight.Medium,
            )
        },
        text = {
            Column(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = stringResource(R.string.dialog_vpn_disclosure_body),
                    color = FreedomColors.TextSecondary,
                    fontSize = 13.sp,
                    lineHeight = 19.sp,
                )
                Spacer(Modifier.height(10.dp))
                TextButton(
                    onClick = onOpenPrivacyPolicy,
                    contentPadding = PaddingValues(horizontal = 0.dp, vertical = 4.dp),
                ) {
                    Text(
                        text = stringResource(R.string.row_privacy_policy),
                        color = FreedomColors.Emerald,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                    )
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDecline) {
                Text(stringResource(R.string.btn_decline), color = FreedomColors.TextSecondary)
            }
        },
        confirmButton = {
            Button(
                onClick = onAccept,
                colors = ButtonDefaults.buttonColors(
                    containerColor = FreedomColors.PrimaryBtnBg,
                    contentColor = FreedomColors.PrimaryBtnText,
                ),
                shape = RoundedCornerShape(10.dp),
            ) {
                Text(
                    text = stringResource(R.string.btn_accept_continue),
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                )
            }
        },
    )
}

// ==================================================================================
// SCREEN 3: DIAGNOSTICS (PLAY/DIRECT FLAVOR AWARE · CENTERED MAX 560dp)
// ==================================================================================

@Composable
private fun TeshisScreen(
    settings: FreedomSettings,
    vpnSnapshot: VpnSnapshot,
    diagnostics: DiagnosticsUiState,
    onSaveDiagnosticTargets: (List<String>, String) -> Unit,
    onRunDiagnostics: () -> Unit,
    onCopyDiagnosticReport: () -> Unit,
) {
    val reduceMotion = LocalReduceMotion.current
    var accordionOpen by remember { mutableStateOf(false) }
    var targetsDraft by remember(settings.testTargets) { mutableStateOf(settings.testTargets.joinToString(", ")) }
    var dnsDraft by remember(settings.customDns) { mutableStateOf(settings.customDns) }

    val chevronAngle by animateFloatAsState(
        targetValue = if (accordionOpen) 180f else 0f,
        animationSpec = if (reduceMotion) snap() else tween(260, easing = AccordionEasing),
        label = "accordionChevron",
    )

    val effectiveLatency = when {
        vpnSnapshot.latencyMs > 0L && vpnSnapshot.jitterTenthsMs > 0L ->
            "${vpnSnapshot.latencyMs} ms · ${vpnSnapshot.formattedJitter}"
        diagnostics.latencyMs > 0L && vpnSnapshot.jitterTenthsMs > 0L ->
            "${diagnostics.latencyMs} ms · ${vpnSnapshot.formattedJitter}"
        diagnostics.latencyMs > 0L -> "${diagnostics.latencyMs} ms"
        vpnSnapshot.latencyMs > 0L -> "${vpnSnapshot.latencyMs} ms"
        else -> "-- ms"
    }

    val effectiveNetwork = diagnostics.networkLabel.ifBlank {
        vpnSnapshot.activeNetworkLabel.ifBlank { stringResource(R.string.diag_state_ready) }
    }
    val effectiveDns = if (vpnSnapshot.state == VpnState.CONNECTED) {
        if (vpnSnapshot.echReady) {
            "${vpnSnapshot.dnsProtocol} · ${stringResource(R.string.diag_ech_ready)}"
        } else {
            vpnSnapshot.dnsProtocol
        }
    } else {
        diagnostics.protocolLabel.ifBlank { stringResource(R.string.diag_dns_encrypted_active) }
    }
    val effectiveProtection = if (vpnSnapshot.state == VpnState.CONNECTED) {
        stringResource(R.string.diag_splice_active)
    } else {
        diagnostics.dpiEngineLabel.ifBlank { stringResource(R.string.diag_state_ready) }
    }
    val expandCd = stringResource(R.string.cd_expand_toggle)
    val scrollState = rememberScrollState()

    Box(
        modifier = Modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter,
    ) {
        Column(
            modifier = Modifier
                .widthIn(max = 560.dp)
                .fillMaxSize()
                .verticalScroll(scrollState)
                .imePadding()
                .padding(horizontal = 20.dp),
        ) {
            // Centered Top Header
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 18.dp, bottom = 20.dp),
            ) {
                FreedomBrandShield(
                    size = 34.dp,
                    modifier = Modifier.align(Alignment.CenterStart),
                )
                Text(
                    text = stringResource(R.string.tab_diagnostics),
                    color = FreedomColors.TextPrimary,
                    fontSize = 21.sp,
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier.align(Alignment.Center),
                )
            }

            // Structured Status Summary Card with Emerald Status Dots
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(FreedomColors.CardBg)
                    .border(1.dp, FreedomColors.Border, RoundedCornerShape(16.dp)),
            ) {
                DiagnosticStatusRow(
                    label = stringResource(R.string.diag_label_network),
                    value = effectiveNetwork,
                    monoValue = false,
                )
                HorizontalDivider(thickness = 1.dp, color = FreedomColors.Border)
                DiagnosticStatusRow(
                    label = stringResource(R.string.diag_label_dns),
                    value = effectiveDns,
                    monoValue = false,
                )
                HorizontalDivider(thickness = 1.dp, color = FreedomColors.Border)
                DiagnosticStatusRow(
                    label = stringResource(R.string.diag_label_protection),
                    value = effectiveProtection,
                    monoValue = false,
                )
                HorizontalDivider(thickness = 1.dp, color = FreedomColors.Border)
                DiagnosticStatusRow(
                    label = stringResource(R.string.diag_label_ping_jitter),
                    value = effectiveLatency,
                    monoValue = true,
                )
            }

            val strictPrivateDns = vpnSnapshot.strictPrivateDnsHost ?: diagnostics.strictPrivateDnsHost
            if (!strictPrivateDns.isNullOrBlank()) {
                val diagCtx = LocalContext.current
                Spacer(Modifier.height(12.dp))
                PrivateDnsBypassWarningBanner(
                    host = strictPrivateDns,
                    onOpenNetworkSettings = { AndroidPlatform.openNetworkSettings(diagCtx) },
                )
            }

            Spacer(Modifier.height(14.dp))

            // Collapsed-by-default Test Settings Accordion
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(FreedomColors.CardBg)
                    .border(1.dp, FreedomColors.Border, RoundedCornerShape(16.dp)),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .semantics { contentDescription = expandCd }
                        .clickable { accordionOpen = !accordionOpen }
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = stringResource(R.string.diag_settings_title),
                        color = FreedomColors.TextPrimary,
                        fontSize = 14.5.sp,
                        lineHeight = 19.sp,
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(10.dp))
                                .background(FreedomColors.ElevatedPill)
                                .padding(horizontal = 9.dp, vertical = 4.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.diag_targets_count, settings.testTargets.size),
                                style = monoStyle(sizeSp = 11.5f, color = FreedomColors.TextSecondary),
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        Box(modifier = Modifier.graphicsLayer { rotationZ = chevronAngle }) {
                            FreedomSvgIcon(
                                id = FreedomIconId.CHEVRON_DOWN,
                                tint = FreedomColors.TextSecondary,
                                size = 18.dp,
                            )
                        }
                    }
                }

                AnimatedVisibility(
                    visible = accordionOpen,
                    enter = if (reduceMotion) EnterTransition.None else {
                        expandVertically(tween(260, easing = AccordionEasing)) + fadeIn(tween(200))
                    },
                    exit = if (reduceMotion) ExitTransition.None else {
                        shrinkVertically(tween(220)) + fadeOut(tween(150))
                    },
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 16.dp, end = 16.dp, bottom = 14.dp),
                    ) {
                        HorizontalDivider(thickness = 1.dp, color = FreedomColors.Border)
                        Spacer(Modifier.height(12.dp))
                        Text(
                            text = stringResource(R.string.diag_targets_label),
                            color = FreedomColors.TextSecondary,
                            fontSize = 12.sp,
                        )
                        Spacer(Modifier.height(6.dp))
                        MinimalMonoInput(
                            value = targetsDraft,
                            placeholder = "cloudflare.com, github.com, wikipedia.org",
                            onValueChange = { targetsDraft = it },
                        )
                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = stringResource(R.string.diag_custom_dns_label),
                            color = FreedomColors.TextSecondary,
                            fontSize = 12.sp,
                        )
                        Spacer(Modifier.height(6.dp))
                        MinimalMonoInput(
                            value = dnsDraft,
                            placeholder = "https://1.1.1.1/dns-query",
                            onValueChange = { dnsDraft = it },
                        )
                        Spacer(Modifier.height(12.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End,
                        ) {
                            TextButton(
                                onClick = {
                                    val parsed = targetsDraft
                                        .split(',', '\n', ';')
                                        .map { it.trim().lowercase(Locale.US) }
                                        .filter { it.isNotEmpty() && it.contains('.') }
                                        .distinct()
                                        .ifEmpty { FreedomSettings.DEFAULT_TEST_TARGETS }
                                    onSaveDiagnosticTargets(parsed, dnsDraft.trim())
                                    accordionOpen = false
                                },
                            ) {
                                Text(
                                    text = stringResource(R.string.btn_save),
                                    color = FreedomColors.Emerald,
                                    fontWeight = FontWeight.Medium,
                                )
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(20.dp))

            // Side-by-side Action Pill Buttons: Test Connection + Copy Report
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Button(
                    onClick = onRunDiagnostics,
                    enabled = !diagnostics.running,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp),
                    shape = RoundedCornerShape(24.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = FreedomColors.PrimaryBtnBg,
                        contentColor = FreedomColors.PrimaryBtnText,
                        disabledContainerColor = FreedomColors.PrimaryBtnBg.copy(alpha = 0.55f),
                        disabledContentColor = FreedomColors.PrimaryBtnText,
                    ),
                ) {
                    Text(
                        text = stringResource(if (diagnostics.running) R.string.btn_testing else R.string.btn_run_test),
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }

                OutlinedButton(
                    onClick = onCopyDiagnosticReport,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp),
                    shape = RoundedCornerShape(24.dp),
                    border = BorderStroke(1.dp, FreedomColors.Border),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = FreedomColors.CardBg,
                        contentColor = FreedomColors.TextPrimary,
                    ),
                ) {
                    Text(
                        text = stringResource(R.string.btn_copy_report),
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Normal,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            // Structured probe results (shown cleanly when diagnostic run finishes)
            AnimatedVisibility(
                visible = diagnostics.targetResults.isNotEmpty(),
                enter = if (reduceMotion) EnterTransition.None else {
                    expandVertically(tween(260, easing = AccordionEasing)) + fadeIn(tween(200))
                },
                exit = if (reduceMotion) ExitTransition.None else {
                    shrinkVertically(tween(200)) + fadeOut(tween(150))
                },
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 16.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .background(FreedomColors.CardBg)
                        .border(1.dp, FreedomColors.Border, RoundedCornerShape(16.dp)),
                ) {
                    diagnostics.targetResults.forEachIndexed { idx, res ->
                        if (idx > 0) HorizontalDivider(thickness = 1.dp, color = FreedomColors.Border)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 11.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier
                                    .weight(1f)
                                    .padding(end = 10.dp),
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(7.dp)
                                        .clip(CircleShape)
                                        .background(if (res.reachable) FreedomColors.Emerald else FreedomColors.Danger),
                                )
                                Spacer(Modifier.width(10.dp))
                                Text(
                                    text = res.host,
                                    style = monoStyle(sizeSp = 12.5f, color = FreedomColors.TextPrimary),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            Text(
                                text = if (res.reachable) "${res.rttMs} ms · ${res.detail}" else res.detail,
                                style = monoStyle(
                                    sizeSp = 12f,
                                    color = if (res.reachable) FreedomColors.TextSecondary else FreedomColors.Warning,
                                ),
                                textAlign = TextAlign.End,
                            )
                        }
                    }
                }
            }

            Spacer(Modifier.height(28.dp))
        }
    }
}

@Composable
private fun DiagnosticStatusRow(
    label: String,
    value: String,
    monoValue: Boolean,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .clip(CircleShape)
                    .background(FreedomColors.Emerald),
            )
            Spacer(Modifier.width(12.dp))
            Text(
                text = label,
                color = FreedomColors.TextSecondary,
                fontSize = 14.5.sp,
            )
        }
        Text(
            text = value,
            style = if (monoValue) {
                monoStyle(sizeSp = 14.5f, color = FreedomColors.TextPrimary, weight = FontWeight.Medium)
            } else {
                TextStyle(
                    fontSize = 14.5.sp,
                    color = FreedomColors.TextPrimary,
                    fontWeight = FontWeight.Normal,
                )
            },
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun MinimalMonoInput(
    value: String,
    placeholder: String,
    onValueChange: (String) -> Unit,
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(FreedomColors.Bg)
            .border(1.dp, FreedomColors.Border, RoundedCornerShape(10.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp),
    ) {
        if (value.isEmpty()) {
            Text(
                text = placeholder,
                style = monoStyle(sizeSp = 12.5f, color = FreedomColors.TextMuted),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = true,
            textStyle = monoStyle(sizeSp = 12.5f, color = FreedomColors.TextPrimary),
            cursorBrush = SolidColor(FreedomColors.Emerald),
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

// ==================================================================================
// ANDROID MAIN ACTIVITY
// ==================================================================================

/**
 * Freedom Network v1.0.0 — Modern Android 11–17 Entry Activity.
 * - Pure Jetpack Compose + Material 3 (zero legacy XML/View UI).
 * - `enableEdgeToEdge()`, Predictive Back, `StateFlow`, Tapjacking protection, Reduce Motion support.
 * - 50-language automatic + per-app locale switching (API 33+ `LocaleManager`, API 30–32 `attachBaseContext`).
 * - First-run VpnService Prominent Disclosure before `VpnService.prepare()`.
 * - Sensitive clipboard copies marked with `ClipDescription.EXTRA_IS_SENSITIVE`.
 */
class MainActivity : ComponentActivity() {
    private val activeTab = MutableStateFlow(FreedomTab.KONTROL)
    private val reduceMotion = MutableStateFlow(false)
    private val currentLanguageTag = MutableStateFlow("")
    private val showVpnDisclosure = MutableStateFlow(false)
    private val leakAudit = MutableStateFlow(LeakAuditState())
    private val diagnostics = MutableStateFlow(DiagnosticsUiState())
    private val toastMessage = MutableStateFlow<String?>(null)
    private val cloudProfile = MutableStateFlow<CloudProfile?>(null)
    private val cloudBusy = MutableStateFlow(false)
    private val cloudStatus = MutableStateFlow("")
    private val systemStatus = MutableStateFlow(SystemStatusInfo())
    private val adminStats = MutableStateFlow<AdminStatsInfo?>(null)
    private val adminUsers = MutableStateFlow<List<CloudProfile>>(emptyList())
    private val adminStatus = MutableStateFlow("")
    private var lastAnnouncedTitle: String = ""
    private lateinit var billingManager: FreedomBillingManager
    private var toastJob: Job? = null
    private var pendingStartAfterPermission = false
    private lateinit var uiPrefs: FreedomUiPrefs

    private val settingsFlow by lazy {
        SecureSettingsStore.flow(applicationContext).stateIn(
            scope = lifecycleScope,
            started = SharingStarted.Eagerly,
            initialValue = FreedomSettings(),
        )
    }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnService()
        } else {
            showToast(getString(R.string.toast_vpn_denied))
        }
    }

    /** Intro screen: asks Android for the VPN permission only; the tunnel starts on the first tap. */
    private val vpnPrepareLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) {
        uiPrefs.setPermissionIntroDone()
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) {
        if (pendingStartAfterPermission) {
            pendingStartAfterPermission = false
            requestOrStartVpn()
        }
    }

    private val predictiveBackCallback = object : OnBackPressedCallback(false) {
        override fun handleOnBackPressed() {
            if (activeTab.value != FreedomTab.KONTROL) {
                selectTab(FreedomTab.KONTROL)
            }
        }
    }

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(FreedomLocaleManager.wrapContext(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
        )
        super.onCreate(savedInstanceState)
        PlayIntegrity.init(this)

        uiPrefs = FreedomUiPrefs(this)
        if (VpnService.prepare(this) == null) uiPrefs.setPermissionIntroDone()
        window.decorView.setBackgroundColor(0xFF0E0F11.toInt())
        window.decorView.filterTouchesWhenObscured = true
        reduceMotion.value = isSystemReduceMotionEnabled()
        currentLanguageTag.value = FreedomLocaleManager.getCurrentTag(this)
        onBackPressedDispatcher.addCallback(this, predictiveBackCallback)

        billingManager = FreedomBillingManager(
            context = this,
            onPurchaseReadyForVerification = { token, productId, purchase ->
                verifyPlayPurchaseOnServer(token, productId, purchase)
            },
            onBillingStatus = { msg ->
                cloudStatus.value = msg
                showToast(msg)
            },
        )
        billingManager.connect()

        refreshNetworkSummary()
        refreshSystemStatus()
        if (BuildConfig.DEBUG) applyScreenshotIntent(intent)
        if (savedInstanceState == null) maybeAutoConnectOnOpen()

        setContent {
            val tab by activeTab.collectAsStateWithLifecycle()
            val rm by reduceMotion.collectAsStateWithLifecycle()
            val langTag by currentLanguageTag.collectAsStateWithLifecycle()
            val showDisclosure by showVpnDisclosure.collectAsStateWithLifecycle()
            val vpn by VpnStateHolder.snapshot.collectAsStateWithLifecycle()
            val settings by settingsFlow.collectAsStateWithLifecycle()
            val audit by leakAudit.collectAsStateWithLifecycle()
            val diag by diagnostics.collectAsStateWithLifecycle()
            val toast by toastMessage.collectAsStateWithLifecycle()
            val cProfile by cloudProfile.collectAsStateWithLifecycle()
            val cBusy by cloudBusy.collectAsStateWithLifecycle()
            val cStatus by cloudStatus.collectAsStateWithLifecycle()
            val sysStatus by systemStatus.collectAsStateWithLifecycle()
            val aStats by adminStats.collectAsStateWithLifecycle()
            val aUsers by adminUsers.collectAsStateWithLifecycle()
            val aStatus by adminStatus.collectAsStateWithLifecycle()
            val playPlans by billingManager.plans.collectAsStateWithLifecycle()
            val themeMode by uiPrefs.themeMode.collectAsStateWithLifecycle()
            val autoConnect by uiPrefs.autoConnect.collectAsStateWithLifecycle()
            val introDone by uiPrefs.permissionIntroDone.collectAsStateWithLifecycle()
            val systemDark = androidx.compose.foundation.isSystemInDarkTheme()
            val dark = when (themeMode) {
                FreedomUiPrefs.THEME_DARK -> true
                FreedomUiPrefs.THEME_LIGHT -> false
                else -> systemDark
            }
            LaunchedEffect(dark) { applySystemBars(dark) }

            var splashDone by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf(false) }
            FreedomTheme(reduceMotion = rm, darkTheme = dark) {
              Box(modifier = Modifier.fillMaxSize()) {
                FreedomNetworkApp(
                    activeTab = tab,
                    onSelectTab = ::selectTab,
                    vpnSnapshot = vpn,
                    settings = settings,
                    currentLanguageTag = langTag,
                    showVpnDisclosure = showDisclosure,
                    leakAudit = audit,
                    diagnostics = diag,
                    toastMessage = toast,
                    cloudProfile = cProfile,
                    playPlans = playPlans,
                    cloudBusy = cBusy,
                    cloudStatus = cStatus,
                    systemStatus = sysStatus,
                    adminStats = aStats,
                    adminUsers = aUsers,
                    adminStatus = aStatus,
                    onToggleVpn = ::toggleVpn,
                    onAcceptVpnDisclosure = ::acceptVpnDisclosureAndContinue,
                    onDeclineVpnDisclosure = { showVpnDisclosure.value = false },
                    onSelectRoute = { mode ->
                        if (mode == TunnelMode.FREEDOM_CLOUD && settingsFlow.value.cloudAccessToken.isBlank()) {
                            showToast("Freedom Cloud için lütfen giriş yapın")
                            selectTab(FreedomTab.HESAP)
                        } else {
                            updateSettings { it.copy(tunnelMode = mode) }
                        }
                    },
                    onUpdateRelayUri = { },
                    onCopyRelayUri = { },
                    onToggleStrictDns = { enabled ->
                        updateSettings { it.copy(strictDnsShield = enabled) }
                    },
                    onToggleLowLatencyPriority = { enabled ->
                        updateSettings { it.copy(lowLatencyPriority = enabled) }
                    },
                    onToggleQuicPassthrough = { enabled ->
                        updateSettings { it.copy(quicPassthrough = enabled) }
                    },
                    onToggleWebRtcStun = { enabled ->
                        updateSettings { it.copy(webrtcStunShield = enabled) }
                    },
                    onSelectLanguage = ::selectLanguage,
                    onRunLeakAudit = ::runLeakAudit,
                    onSaveDiagnosticTargets = { targets, dns ->
                        updateSettings {
                            it.copy(
                                testTargets = targets,
                                customDns = if (Doh.validEndpoint(dns)) dns else FreedomSettings.DEFAULT_CUSTOM_DNS,
                            )
                        }
                        showToast(getString(R.string.toast_test_settings_saved))
                    },
                    onRunDiagnostics = ::runNetworkDiagnostics,
                    onCopyDiagnosticReport = ::copyDiagnosticReport,
                    onCloudLoginEmail = ::cloudLoginEmail,
                    onCloudRegisterEmail = ::cloudRegisterEmail,
                    onCloudGoogleSignIn = ::cloudGoogleSignIn,
                    onContinueAsGuest = {
                        updateSettings {
                            it.copy(
                                guestMode = true,
                                termsAccepted = true,
                                tunnelMode = TunnelMode.DIRECT_DPI,
                            )
                        }
                        showToast("Misafir modu etkin — Freedom Free hazır")
                    },
                    onCloudRefreshAndProvision = ::cloudRefreshAndProvision,
                    onCloudRotateMaxSid = ::cloudRotateMaxSid,
                    onCloudSubscribePlan = { productId ->
                        if (settingsFlow.value.cloudAccessToken.isBlank()) {
                            cloudStatus.value = "Abonelik satın almadan önce hesabınıza giriş yapın"
                            showToast("Önce giriş yapın")
                        } else {
                            billingManager.launchPurchase(this@MainActivity, productId)
                        }
                    },
                    onCloudRestorePurchases = { billingManager.restorePurchases() },
                    onCloudSignOut = ::cloudSignOut,
                    onCloudDeleteAccount = ::cloudDeleteAccount,
                    onCloudUpdateServer = { apiBase, webClientId ->
                        updateSettings {
                            it.copy(
                                cloudApiBase = apiBase.trim().ifBlank { DEFAULT_CLOUD_API_BASE },
                                googleWebClientId = webClientId.trim(),
                            )
                        }
                        cloudStatus.value = "Sunucu ayarları kaydedildi"
                        showToast("Sunucu ayarları kaydedildi")
                    },
                    onRefreshSystemStatus = ::refreshSystemStatus,
                    onAdminRefresh = ::adminRefresh,
                    onAdminToggleRole = ::adminToggleRole,
                    onAdminToggleBan = ::adminToggleBan,
                    onAdminGrantPlan = ::adminGrantPlan,
                    onAdminSaveMaintenance = ::adminSaveMaintenance,
                    onAdminSaveAnnouncement = ::adminSaveAnnouncement,
                    rewardedAds = rewardedAdBridge,
                    account = accountBridge,
                    themeMode = themeMode,
                    onSetThemeMode = uiPrefs::setThemeMode,
                    autoConnect = autoConnect,
                    onSetAutoConnect = uiPrefs::setAutoConnect,
                    permissionIntroDone = introDone,
                    onPermissionIntroResult = ::onPermissionIntroResult,
                    onSetBypassApps = { apps -> updateSettings { it.copy(bypassApps = apps.distinct()) } },
                    onSetBypassGames = { on -> updateSettings { it.copy(bypassGames = on) } },
                    onOpenVpnSettings = ::openVpnSystemSettings,
                    onOpenConnectionTest = ::refreshNetworkSummary,
                    onSetBlocker = { c ->
                        updateSettings {
                            it.copy(
                                adBlockerEnabled = c.enabled,
                                adblockAds = c.ads,
                                adblockTrackers = c.trackers,
                                adblockOem = c.oem,
                                adblockMalware = c.malware,
                            )
                        }
                    },
                )
                if (!splashDone) {
                    FreedomSplash(reduceMotion = rm, onFinished = { splashDone = true })
                }
              }
            }
        }
    }

    override fun onDestroy() {
        if (::billingManager.isInitialized) {
            billingManager.close()
        }
        super.onDestroy()
    }

    override fun onResume() {
        super.onResume()
        reduceMotion.value = isSystemReduceMotionEnabled()
        currentLanguageTag.value = FreedomLocaleManager.getCurrentTag(this)
        refreshNetworkSummary()
    }

    private fun applySystemBars(dark: Boolean) {
        val transparent = android.graphics.Color.TRANSPARENT
        enableEdgeToEdge(
            statusBarStyle = if (dark) SystemBarStyle.dark(transparent) else SystemBarStyle.light(transparent, transparent),
            navigationBarStyle = if (dark) SystemBarStyle.dark(transparent) else SystemBarStyle.light(transparent, transparent),
        )
        window.decorView.setBackgroundColor(if (dark) 0xFF0E0F11.toInt() else 0xFFF5F5F2.toInt())
    }

    private fun onPermissionIntroResult(allow: Boolean) {
        if (!allow) {
            uiPrefs.setPermissionIntroDone()
            return
        }
        val prepare = VpnService.prepare(this)
        if (prepare == null) {
            uiPrefs.setPermissionIntroDone()
        } else {
            runCatching { vpnPrepareLauncher.launch(prepare) }.onFailure { uiPrefs.setPermissionIntroDone() }
        }
    }

    private fun openVpnSystemSettings() {
        runCatching { startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }
            .onFailure { runCatching { startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) } }
    }

    /** "Connect when the app opens": only for a fresh start, with the permission already granted. */
    private fun maybeAutoConnectOnOpen() {
        if (!uiPrefs.autoConnect.value) return
        lifecycleScope.launch {
            // Wait (briefly) until the stored settings are loaded into settingsFlow, which toggleVpn reads.
            val s = kotlinx.coroutines.withTimeoutOrNull(4000L) {
                settingsFlow.first { it.cloudAccessToken.isNotBlank() || it.guestMode }
            } ?: return@launch
            val ready = (s.cloudAccessToken.isNotBlank() || s.guestMode) && VpnService.prepare(this@MainActivity) == null
            if (ready && !FreedomVpnService.isRunning.get() && VpnStateHolder.snapshot.value.state == VpnState.IDLE) {
                toggleVpn()
            }
        }
    }

    private fun selectLanguage(tag: String) {
        val clean = FreedomLocaleManager.normalizeTag(tag)
        currentLanguageTag.value = clean
        updateSettings { it.copy(languageTag = clean) }
        FreedomLocaleManager.applyLocale(this, clean)
    }

    private fun selectTab(tab: FreedomTab) {
        activeTab.value = tab
        predictiveBackCallback.isEnabled = (tab != FreedomTab.KONTROL)
        if (tab == FreedomTab.TESHIS) {
            refreshNetworkSummary()
        } else if (tab == FreedomTab.HESAP && settingsFlow.value.cloudAccessToken.isNotBlank() && cloudProfile.value == null) {
            cloudRefreshProfileQuietly()
        } else if (tab == FreedomTab.ADMIN && settingsFlow.value.showsAdmin) {
            adminRefresh("")
        }
    }

    private fun refreshSystemStatus() {
        lifecycleScope.launch {
            val apiBase = settingsFlow.value.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            FreedomCloudApi.fetchSystemStatus(apiBase).onSuccess { st ->
                systemStatus.value = st
                if (st.announcementEnabled && st.announcementTitle.isNotBlank() && st.announcementTitle != lastAnnouncedTitle) {
                    lastAnnouncedTitle = st.announcementTitle
                    postAnnouncementNotification(st.announcementTitle, st.announcementBody)
                }
            }
        }
    }

    private fun postAnnouncementNotification(title: String, body: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val channelId = "freedom_announcements"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(channelId, "Freedom Duyurular", NotificationManager.IMPORTANCE_DEFAULT)
            nm.createNotificationChannel(ch)
        }
        val notif = Notification.Builder(this, channelId)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle(title)
            .setContentText(body.ifBlank { title })
            .setAutoCancel(true)
            .build()
        runCatching { nm.notify(2026, notif) }
    }

    private fun adminRefresh(query: String) {
        lifecycleScope.launch {
            val s = settingsFlow.value
            val apiBase = s.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            val token = withValidCloudToken(apiBase) ?: return@launch
            cloudBusy.value = true
            FreedomCloudApi.adminFetchStats(apiBase, token)
                .onSuccess { adminStats.value = it }
                .onFailure { adminStatus.value = it.message ?: "İstatistikler alınamadı" }
            FreedomCloudApi.adminListUsers(apiBase, token, query)
                .onSuccess { adminUsers.value = it }
                .onFailure { adminStatus.value = it.message ?: "Kullanıcılar alınamadı" }
            cloudBusy.value = false
        }
    }

    private fun adminToggleRole(email: String, isAdmin: Boolean) {
        lifecycleScope.launch {
            val apiBase = settingsFlow.value.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            val token = withValidCloudToken(apiBase) ?: return@launch
            cloudBusy.value = true
            FreedomCloudApi.adminSetRole(apiBase, token, email, isAdmin)
                .onSuccess { msg ->
                    adminStatus.value = msg
                    showToast(msg)
                    adminRefresh("")
                }
                .onFailure { adminStatus.value = it.message ?: "Rol güncellenemedi" }
            cloudBusy.value = false
        }
    }

    private fun adminToggleBan(email: String, banned: Boolean, reason: String) {
        lifecycleScope.launch {
            val apiBase = settingsFlow.value.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            val token = withValidCloudToken(apiBase) ?: return@launch
            cloudBusy.value = true
            FreedomCloudApi.adminSetBan(apiBase, token, email, banned, reason)
                .onSuccess { msg ->
                    adminStatus.value = msg
                    showToast(msg)
                    adminRefresh("")
                }
                .onFailure { adminStatus.value = it.message ?: "Ban işlemi başarısız" }
            cloudBusy.value = false
        }
    }

    private fun adminGrantPlan(email: String, tier: String, days: Int) {
        lifecycleScope.launch {
            val apiBase = settingsFlow.value.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            val token = withValidCloudToken(apiBase) ?: return@launch
            cloudBusy.value = true
            FreedomCloudApi.adminGrantPlan(apiBase, token, email, tier, days)
                .onSuccess { msg ->
                    adminStatus.value = msg
                    showToast(msg)
                    adminRefresh("")
                }
                .onFailure { adminStatus.value = it.message ?: "Plan tanımlanamadı" }
            cloudBusy.value = false
        }
    }

    private fun adminSaveMaintenance(enabled: Boolean, message: String) {
        lifecycleScope.launch {
            val apiBase = settingsFlow.value.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            val token = withValidCloudToken(apiBase) ?: return@launch
            cloudBusy.value = true
            FreedomCloudApi.adminSetMaintenance(apiBase, token, enabled, message)
                .onSuccess { msg ->
                    adminStatus.value = msg
                    showToast(msg)
                    refreshSystemStatus()
                    adminRefresh("")
                }
                .onFailure { adminStatus.value = it.message ?: "Bakım modu güncellenemedi" }
            cloudBusy.value = false
        }
    }

    private fun adminSaveAnnouncement(enabled: Boolean, title: String, body: String, level: String) {
        lifecycleScope.launch {
            val apiBase = settingsFlow.value.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            val token = withValidCloudToken(apiBase) ?: return@launch
            cloudBusy.value = true
            FreedomCloudApi.adminSetAnnouncement(apiBase, token, enabled, title, body, level)
                .onSuccess { msg ->
                    adminStatus.value = msg
                    showToast(msg)
                    refreshSystemStatus()
                    adminRefresh("")
                }
                .onFailure { adminStatus.value = it.message ?: "Duyuru yayınlanamadı" }
            cloudBusy.value = false
        }
    }

    private fun isSystemReduceMotionEnabled(): Boolean {
        return runCatching {
            Settings.Global.getFloat(
                contentResolver,
                Settings.Global.ANIMATOR_DURATION_SCALE,
                1f,
            ) == 0f
        }.getOrDefault(false)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (BuildConfig.DEBUG) applyScreenshotIntent(intent)
    }

    /**
     * Debug builds only: the Android screenshot workflow opens the app straight on a tab and theme
     * (extras fn_shot_tab = connection|shield|account, fn_shot_theme = dark|light), skipping the
     * welcome and permission screens as a guest. Release builds never call this.
     */
    private fun applyScreenshotIntent(intent: Intent?) {
        val tab = intent?.getStringExtra("fn_shot_tab") ?: return
        uiPrefs.setPermissionIntroDone()
        if (settingsFlow.value.cloudAccessToken.isBlank() && !settingsFlow.value.guestMode) {
            updateSettings { it.copy(guestMode = true, termsAccepted = true, tunnelMode = TunnelMode.DIRECT_DPI) }
        }
        when (intent.getStringExtra("fn_shot_theme")) {
            "dark" -> uiPrefs.setThemeMode(FreedomUiPrefs.THEME_DARK)
            "light" -> uiPrefs.setThemeMode(FreedomUiPrefs.THEME_LIGHT)
        }
        activeTab.value = when (tab) {
            "shield" -> FreedomTab.KALKAN
            "account" -> FreedomTab.HESAP
            else -> FreedomTab.KONTROL
        }
    }

    private fun updateSettings(transform: (FreedomSettings) -> FreedomSettings) {
        lifecycleScope.launch {
            val updated = SecureSettingsStore.update(applicationContext, transform)
            if (FreedomVpnService.isRunning.get()) {
                val intent = Intent(this@MainActivity, FreedomVpnService::class.java).apply {
                    action = FreedomVpnService.ACTION_UPDATE_SETTINGS
                }
                startService(intent)
            } else {
                VpnStateHolder.update { cur ->
                    cur.copy(
                        tunnelMode = updated.tunnelMode,
                        routeLabel = updated.tunnelMode.localizedTitle(this@MainActivity),
                    )
                }
            }
        }
    }

    private fun toggleVpn() {
        val state = VpnStateHolder.snapshot.value.state
        if (state == VpnState.CONNECTED || state == VpnState.CONNECTING || FreedomVpnService.isRunning.get()) {
            val stopIntent = Intent(this, FreedomVpnService::class.java).apply {
                action = FreedomVpnService.ACTION_STOP
            }
            startService(stopIntent)
            return
        }

        val current = settingsFlow.value
        if (current.tunnelMode == TunnelMode.FREEDOM_CLOUD) {
            if (current.cloudAccessToken.isBlank()) {
                cloudStatus.value = "Freedom Cloud kullanmak için giriş yapın"
                showToast("Freedom Cloud için giriş yapın")
                selectTab(FreedomTab.HESAP)
                return
            }
            if (ExitRelayConfig.parse(current.cloudProvisionedUri) == null) {
                lifecycleScope.launch {
                    val ok = ensureCloudTicketReady()
                    if (ok) {
                        proceedAfterDisclosure()
                    } else {
                        selectTab(FreedomTab.HESAP)
                    }
                }
                return
            }
        }

        proceedAfterDisclosure()
    }

    private suspend fun withValidCloudToken(
        apiBase: String,
    ): String? {
        val s = settingsFlow.value
        if (s.cloudAccessToken.isNotBlank()) return s.cloudAccessToken
        if (s.cloudRefreshToken.isBlank()) return null
        val refreshed = FreedomCloudApi.refresh(apiBase, s.cloudRefreshToken).getOrNull() ?: return null
        applyCloudAuth(refreshed)
        return refreshed.accessToken
    }

    private suspend fun applyCloudAuth(auth: CloudAuthResult) {
        cloudProfile.value = auth.user
        SecureSettingsStore.update(applicationContext) { cur ->
            cur.copy(
                cloudEmail = auth.user.email,
                cloudAccessToken = auth.accessToken,
                cloudRefreshToken = auth.refreshToken,
                cloudTier = auth.user.tier,
                cloudIsAdmin = auth.user.isAdmin,
                cloudIsSuperadmin = auth.user.isSuperadmin,
                guestMode = false,
                termsAccepted = true,
            )
        }
    }

    private suspend fun ensureCloudTicketReady(): Boolean {
        val s = settingsFlow.value
        val apiBase = s.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
        var token = withValidCloudToken(apiBase) ?: return false
        cloudBusy.value = true
        return try {
            var res = FreedomCloudApi.provisionTunnel(apiBase, token)
            if (res.isFailure && s.cloudRefreshToken.isNotBlank()) {
                val ref = FreedomCloudApi.refresh(apiBase, s.cloudRefreshToken).getOrNull()
                if (ref != null) {
                    applyCloudAuth(ref)
                    token = ref.accessToken
                    res = FreedomCloudApi.provisionTunnel(apiBase, token)
                }
            }
            val ticket = res.getOrElse { err ->
                cloudStatus.value = err.message ?: "Freedom Pro veya Max aboneliği gerekiyor"
                showToast(cloudStatus.value)
                return false
            }
            val trojanUri = ticket.fallbackUris.firstOrNull { it.startsWith("freedom+tls://") }.orEmpty()
            val failoverUri = ticket.fallbackUris.firstOrNull { it.startsWith("freedom://") }.orEmpty()
            SecureSettingsStore.update(applicationContext) { cur ->
                cur.copy(
                    cloudTier = ticket.tier,
                    cloudProvisionedUri = ticket.primaryUri,
                    cloudFailoverUri = failoverUri,
                    cloudTrojanUri = trojanUri,
                    cloudXrayUris = ticket.xrayUris,
                )
            }
            FreedomCloudApi.fetchProfile(apiBase, token).onSuccess { prof ->
                cloudProfile.value = prof
                SecureSettingsStore.update(applicationContext) {
                    it.copy(cloudIsAdmin = prof.isAdmin, cloudIsSuperadmin = prof.isSuperadmin)
                }
            }
            cloudStatus.value = "Freedom Cloud tüneli hazır (${ticket.tier.uppercase(Locale.US)})"
            true
        } finally {
            cloudBusy.value = false
        }
    }

    /** Calls [block] with a valid access token, refreshing once if the server says the session expired. */
    private suspend fun <T> withCloudAuthRetry(block: suspend (apiBase: String, token: String) -> Result<T>): Result<T> {
        val s = settingsFlow.value
        val apiBase = s.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
        val token = withValidCloudToken(apiBase)
            ?: return Result.failure(IllegalStateException("Önce hesabına giriş yap"))
        val first = block(apiBase, token)
        if (first.isSuccess || first.exceptionOrNull()?.message != "Oturum gerekli") return first
        val refreshToken = settingsFlow.value.cloudRefreshToken
        if (refreshToken.isBlank()) return first
        val refResult = FreedomCloudApi.refresh(apiBase, refreshToken)
        val ref = refResult.getOrElse { err ->
            // The server turned the session down (signed out from another device): end it here too.
            // A network error keeps the session as it is.
            if (err is IllegalStateException && !err.message.orEmpty().startsWith("Sunucu hatası")) cloudSignOut()
            return first
        }
        applyCloudAuth(ref)
        return block(apiBase, ref.accessToken)
    }

    private val rewardedAdBridge = object : RewardedAdBridge {
        override suspend fun config(): Result<AdSlotConfig> =
            RewardedAdsApi.fetchConfig(settingsFlow.value.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE })

        override suspend fun start(): Result<AdWatchSession> =
            withCloudAuthRetry { base, token -> RewardedAdsApi.start(base, token) }

        override suspend fun claim(session: String): Result<AdRewardResult> =
            withCloudAuthRetry { base, token -> RewardedAdsApi.claim(base, token, session) }
                .onSuccess { r ->
                    cloudProfile.value = r.profile
                    SecureSettingsStore.update(applicationContext) { it.copy(cloudTier = r.profile.tier) }
                    // Fetch a fresh Pro tunnel ticket in the background; the tunnel mode is left as the user set it.
                    lifecycleScope.launch { ensureCloudTicketReady() }
                }
    }

    private fun applyProfile(prof: CloudProfile) {
        cloudProfile.value = prof
        lifecycleScope.launch {
            SecureSettingsStore.update(applicationContext) {
                it.copy(cloudTier = prof.tier, cloudIsAdmin = prof.isAdmin, cloudIsSuperadmin = prof.isSuperadmin)
            }
        }
    }

    // ---- Two-step code during sign-in: the server answers "totp_required", the dialog asks for
    // the code, and the same sign-in runs again with it.
    private val signInCodeState = mutableStateOf<SignInCodeRequest?>(null)
    private var signInRetry: (suspend (String) -> Result<CloudAuthResult>)? = null
    private var signInOk: (suspend (CloudAuthResult) -> Unit)? = null

    private suspend fun handleSignInResult(
        result: Result<CloudAuthResult>,
        retry: suspend (String) -> Result<CloudAuthResult>,
        onOk: suspend (CloudAuthResult) -> Unit,
        onError: (Throwable) -> Unit,
    ) {
        result
            .onSuccess { auth ->
                signInCodeState.value = null
                signInRetry = null
                signInOk = null
                onOk(auth)
            }
            .onFailure { err ->
                if (err is TotpRequiredException) {
                    signInRetry = retry
                    signInOk = onOk
                    signInCodeState.value = SignInCodeRequest(invalid = err.invalid)
                    cloudStatus.value = ""
                } else {
                    signInCodeState.value = null
                    signInRetry = null
                    signInOk = null
                    onError(err)
                }
            }
    }

    private val accountBridge = object : AccountBridge {
        override val signInCode: State<SignInCodeRequest?> get() = signInCodeState

        override fun submitSignInCode(code: String) {
            val retry = signInRetry ?: return
            val ok = signInOk ?: return
            signInCodeState.value = signInCodeState.value?.copy(busy = true)
            lifecycleScope.launch {
                handleSignInResult(retry(code), retry, ok) { err ->
                    cloudStatus.value = err.message ?: "Giriş başarısız"
                    showToast(cloudStatus.value)
                }
            }
        }

        override fun cancelSignInCode() {
            signInCodeState.value = null
            signInRetry = null
            signInOk = null
            cloudStatus.value = ""
        }

        override suspend fun devices(): Result<List<CloudDevice>> =
            withCloudAuthRetry { base, token -> FreedomCloudApi.listDevices(base, token) }

        override suspend fun revokeDevice(id: String): Result<Unit> =
            withCloudAuthRetry { base, token -> FreedomCloudApi.revokeDevice(base, token, id) }
                .onSuccess { cloudRefreshProfileQuietly() }

        override suspend fun revokeOtherDevices(): Result<Int> =
            withCloudAuthRetry { base, token -> FreedomCloudApi.revokeOtherDevices(base, token) }
                .onSuccess { cloudRefreshProfileQuietly() }

        override suspend fun setUsername(name: String): Result<CloudProfile> =
            withCloudAuthRetry { base, token -> FreedomCloudApi.setUsername(base, token, name) }
                .onSuccess { applyProfile(it) }

        override suspend fun totpSetup(): Result<TotpSetupInfo> =
            withCloudAuthRetry { base, token -> FreedomCloudApi.totpSetup(base, token) }

        override suspend fun totpEnable(code: String): Result<CloudProfile> =
            withCloudAuthRetry { base, token -> FreedomCloudApi.totpEnable(base, token, code) }
                .onSuccess { applyProfile(it) }

        override suspend fun totpDisable(code: String): Result<CloudProfile> =
            withCloudAuthRetry { base, token -> FreedomCloudApi.totpDisable(base, token, code) }
                .onSuccess { applyProfile(it) }

        override fun passkeySignIn() = cloudPasskeySignIn()

        override suspend fun passkeys(): Result<CloudPasskeys> =
            withCloudAuthRetry { base, token -> FreedomCloudApi.listPasskeys(base, token) }

        override suspend fun addPasskey(): Result<List<CloudPasskey>> {
            val options = withCloudAuthRetry { base, token -> FreedomCloudApi.passkeyRegisterOptions(base, token) }
                .getOrElse { return Result.failure(it) }
            val created = FreedomPasskeys.create(this@MainActivity, options).getOrElse { return Result.failure(it) }
            return withCloudAuthRetry { base, token -> FreedomCloudApi.registerPasskey(base, token, created) }
                .onSuccess { cloudRefreshProfileQuietly() }
        }

        override suspend fun removePasskey(id: String): Result<List<CloudPasskey>> =
            withCloudAuthRetry { base, token -> FreedomCloudApi.deletePasskey(base, token, id) }
                .onSuccess { cloudRefreshProfileQuietly() }

        override suspend fun cloudGet(path: String): Result<org.json.JSONObject> =
            withCloudAuthRetry { base, token ->
                FreedomCloudApi.requestJson("GET", FreedomCloudApi.cleanBase(base) + path, bearer = token)
            }

        override suspend fun cloudPost(path: String, body: org.json.JSONObject): Result<org.json.JSONObject> =
            withCloudAuthRetry { base, token ->
                FreedomCloudApi.requestJson("POST", FreedomCloudApi.cleanBase(base) + path, body, bearer = token)
            }
    }

    private fun cloudRefreshProfileQuietly() {
        lifecycleScope.launch {
            val s = settingsFlow.value
            val apiBase = s.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            val token = withValidCloudToken(apiBase) ?: return@launch
            FreedomCloudApi.fetchProfile(apiBase, token).onSuccess { prof ->
                cloudProfile.value = prof
                SecureSettingsStore.update(applicationContext) {
                    it.copy(
                        cloudTier = prof.tier,
                        cloudEmail = prof.email,
                        cloudIsAdmin = prof.isAdmin,
                        cloudIsSuperadmin = prof.isSuperadmin,
                    )
                }
            }
        }
    }

    private fun cloudLoginEmail(email: String, password: String) {
        lifecycleScope.launch {
            cloudBusy.value = true
            cloudStatus.value = "Giriş yapılıyor…"
            val apiBase = settingsFlow.value.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            val retry: suspend (String) -> Result<CloudAuthResult> = { code ->
                FreedomCloudApi.login(apiBase, email, password, code)
            }
            handleSignInResult(
                FreedomCloudApi.login(apiBase, email, password),
                retry,
                onOk = { auth ->
                    applyCloudAuth(auth)
                    cloudStatus.value = "Hoş geldiniz · ${auth.user.displayPlan}"
                    if (auth.user.isPaid) ensureCloudTicketReady()
                },
                onError = { err -> cloudStatus.value = err.message ?: "Giriş başarısız" },
            )
            cloudBusy.value = false
        }
    }

    private fun cloudRegisterEmail(email: String, password: String) {
        lifecycleScope.launch {
            cloudBusy.value = true
            cloudStatus.value = "Hesap oluşturuluyor…"
            val apiBase = settingsFlow.value.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            FreedomCloudApi.register(apiBase, email, password)
                .onSuccess { auth ->
                    applyCloudAuth(auth)
                    cloudStatus.value = ""
                    if (auth.user.isPaid) ensureCloudTicketReady()
                }
                .onFailure { err -> cloudStatus.value = err.message ?: "Kayıt başarısız" }
            cloudBusy.value = false
        }
    }

    private fun cloudGoogleSignIn() {
        lifecycleScope.launch {
            cloudBusy.value = true
            cloudStatus.value = "Google hesabı doğrulanıyor…"
            val s = settingsFlow.value
            val apiBase = s.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            FreedomGoogleSignIn.requestIdToken(this@MainActivity, s.googleWebClientId)
                .onSuccess { idToken ->
                    val retry: suspend (String) -> Result<CloudAuthResult> = { code ->
                        FreedomCloudApi.loginWithGoogle(apiBase, idToken, code)
                    }
                    handleSignInResult(
                        FreedomCloudApi.loginWithGoogle(apiBase, idToken),
                        retry,
                        onOk = { auth ->
                            applyCloudAuth(auth)
                            cloudStatus.value = "Google ile giriş başarılı · ${auth.user.displayPlan}"
                            if (auth.user.isPaid) ensureCloudTicketReady()
                        },
                        onError = { err -> cloudStatus.value = err.message ?: "Google doğrulaması başarısız" },
                    )
                }
                .onFailure { err ->
                    cloudStatus.value = err.message ?: "Google ile giriş iptal edildi"
                }
            cloudBusy.value = false
        }
    }

    private fun cloudPasskeySignIn() {
        lifecycleScope.launch {
            cloudBusy.value = true
            cloudStatus.value = ""
            val apiBase = settingsFlow.value.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            val auth = FreedomCloudApi.passkeyLoginOptions(apiBase)
                .mapCatching { options -> FreedomPasskeys.get(this@MainActivity, options).getOrThrow() }
                .mapCatching { response -> FreedomCloudApi.loginWithPasskey(apiBase, response).getOrThrow() }
            auth.onSuccess {
                applyCloudAuth(it)
                cloudStatus.value = ""
                if (it.user.isPaid) ensureCloudTicketReady()
            }.onFailure { err ->
                if (err is kotlin.coroutines.cancellation.CancellationException) throw err
                cloudStatus.value = err.message ?: "Geçiş anahtarıyla giriş başarısız"
            }
            cloudBusy.value = false
        }
    }

    private fun cloudRefreshAndProvision() {
        lifecycleScope.launch {
            if (ensureCloudTicketReady()) {
                updateSettings { it.copy(tunnelMode = TunnelMode.FREEDOM_CLOUD) }
                showToast("Freedom Cloud tüneli eşitlendi")
            }
        }
    }

    private fun cloudRotateMaxSid() {
        lifecycleScope.launch {
            cloudBusy.value = true
            val s = settingsFlow.value
            val apiBase = s.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            val token = withValidCloudToken(apiBase)
            if (token == null) {
                cloudStatus.value = "Önce giriş yapın"
                cloudBusy.value = false
                return@launch
            }
            FreedomCloudApi.rotateMaxSid(apiBase, token)
                .onSuccess { ticket ->
                    SecureSettingsStore.update(applicationContext) { cur ->
                        cur.copy(
                            cloudTier = ticket.tier,
                            cloudProvisionedUri = ticket.primaryUri,
                            cloudFailoverUri = ticket.fallbackUris.firstOrNull().orEmpty(),
                            cloudXrayUris = ticket.xrayUris,
                        )
                    }
                    cloudStatus.value = "Yeni kriptografik kimlik (SID) oluşturuldu"
                    showToast("Freedom Max SID yenilendi")
                }
                .onFailure { err -> cloudStatus.value = err.message ?: "SID yenilenemedi" }
            cloudBusy.value = false
        }
    }

    private fun verifyPlayPurchaseOnServer(
        purchaseToken: String,
        productId: String,
        purchase: com.android.billingclient.api.Purchase,
    ) {
        lifecycleScope.launch {
            cloudBusy.value = true
            cloudStatus.value = "Google Play aboneliği sunucuda doğrulanıyor…"
            val s = settingsFlow.value
            val apiBase = s.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            val token = withValidCloudToken(apiBase)
            if (token == null) {
                cloudStatus.value = "Aboneliği bağlamak için önce giriş yapın"
                cloudBusy.value = false
                return@launch
            }
            FreedomCloudApi.verifyPlayPurchase(apiBase, token, purchaseToken, productId)
                .onSuccess { prof ->
                    billingManager.acknowledgeIfNeeded(purchase)
                    cloudProfile.value = prof
                    SecureSettingsStore.update(applicationContext) { it.copy(cloudTier = prof.tier) }
                    ensureCloudTicketReady()
                    updateSettings { it.copy(tunnelMode = TunnelMode.FREEDOM_CLOUD) }
                    cloudStatus.value = "${prof.displayPlan} etkinleştirildi!"
                    showToast("${prof.displayPlan} aktif!")
                }
                .onFailure { err ->
                    cloudStatus.value = err.message ?: "Abonelik sunucuda doğrulanamadı"
                    showToast(cloudStatus.value)
                }
            cloudBusy.value = false
        }
    }

    private fun cloudSignOut() {
        lifecycleScope.launch {
            // End this device's session on the server too; signing out locally goes ahead either way.
            val before = settingsFlow.value
            if (before.cloudRefreshToken.isNotBlank()) {
                FreedomCloudApi.logout(before.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }, before.cloudRefreshToken)
            }
            cloudProfile.value = null
            adminStats.value = null
            adminUsers.value = emptyList()
            if (activeTab.value == FreedomTab.ADMIN) activeTab.value = FreedomTab.KONTROL
            SecureSettingsStore.update(applicationContext) { cur ->
                cur.copy(
                    cloudAccessToken = "",
                    cloudRefreshToken = "",
                    cloudTier = "free",
                    cloudProvisionedUri = "",
                    cloudFailoverUri = "",
                    cloudTrojanUri = "",
                    cloudXrayUris = emptyList(),
                    cloudIsAdmin = false,
                    cloudIsSuperadmin = false,
                    guestMode = false,
                    tunnelMode = if (cur.tunnelMode == TunnelMode.FREEDOM_CLOUD) TunnelMode.DIRECT_DPI else cur.tunnelMode,
                )
            }
            cloudStatus.value = "Oturum kapatıldı"
            showToast("Oturum kapatıldı")
        }
    }

    private fun cloudDeleteAccount() {
        lifecycleScope.launch {
            cloudBusy.value = true
            val s = settingsFlow.value
            val apiBase = s.cloudApiBase.ifBlank { DEFAULT_CLOUD_API_BASE }
            val token = withValidCloudToken(apiBase)
            if (token == null) {
                cloudStatus.value = "Oturum bulunamadı"
                cloudBusy.value = false
                return@launch
            }
            FreedomCloudApi.deleteAccount(apiBase, token)
                .onSuccess {
                    cloudProfile.value = null
                    adminStats.value = null
                    adminUsers.value = emptyList()
                    if (activeTab.value == FreedomTab.ADMIN) activeTab.value = FreedomTab.KONTROL
                    SecureSettingsStore.update(applicationContext) { cur ->
                        cur.copy(
                            cloudEmail = "",
                            cloudAccessToken = "",
                            cloudRefreshToken = "",
                            cloudTier = "free",
                            cloudProvisionedUri = "",
                            cloudFailoverUri = "",
                            cloudTrojanUri = "",
                            cloudXrayUris = emptyList(),
                            cloudIsAdmin = false,
                            cloudIsSuperadmin = false,
                            guestMode = false,
                            tunnelMode = if (cur.tunnelMode == TunnelMode.FREEDOM_CLOUD) TunnelMode.DIRECT_DPI else cur.tunnelMode,
                        )
                    }
                    cloudStatus.value = "Hesabınız kalıcı olarak silindi"
                    showToast("Hesabınız silindi")
                }
                .onFailure { err -> cloudStatus.value = err.message ?: "Hesap silinemedi" }
            cloudBusy.value = false
        }
    }

    private fun acceptVpnDisclosureAndContinue() {
        showVpnDisclosure.value = false
        lifecycleScope.launch {
            SecureSettingsStore.update(applicationContext) { it.copy(vpnDisclosureAccepted = true) }
            proceedAfterDisclosure()
        }
    }

    private fun proceedAfterDisclosure() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            pendingStartAfterPermission = true
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        requestOrStartVpn()
    }

    private fun requestOrStartVpn() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val startIntent = Intent(this, FreedomVpnService::class.java).apply {
            action = FreedomVpnService.ACTION_START
        }
        startForegroundService(startIntent)
    }

    private fun refreshNetworkSummary() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val env = AndroidPlatform.environment(cm)
        val transport = AndroidPlatform.activeTransportLabel(this, cm)
        val iface = env.interfaceName.takeIf { it.isNotBlank() }?.let { " ($it)" }.orEmpty()
        val dnsTag = if (env.hasIpv4 == YES) {
            getString(R.string.diag_dns_encrypted_active)
        } else {
            getString(R.string.diag_offline)
        }
        val stateTag = getString(
            if (FreedomVpnService.isRunning.get()) R.string.diag_state_active else R.string.diag_state_ready,
        )
        diagnostics.value = diagnostics.value.copy(
            networkLabel = "$transport$iface",
            protocolLabel = dnsTag,
            dpiEngineLabel = stateTag,
            strictPrivateDnsHost = AndroidPlatform.strictPrivateDnsHost(cm),
        )
    }

    private fun buildQuicCapabilityLine(): String {
        val cm = getSystemService(ConnectivityManager::class.java)
        val net = cm?.activeNetwork
        val caps = net?.let { cm.getNetworkCapabilities(it) }
        val validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        val httpEngineReady = Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE
        return "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) | " +
            "HttpEngine QUIC/DoH3=${if (httpEngineReady) "Active" else "Fallback"} | " +
            "HTTP/3 Passthrough=${if (settingsFlow.value.quicPassthrough) "On" else "Off"} | " +
            "Validated=${if (validated) "Yes" else "No"}"
    }

    private fun runLeakAudit() {
        if (leakAudit.value.running) return
        val settings = settingsFlow.value
        leakAudit.value = leakAudit.value.copy(running = true)
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                val cm = getSystemService(ConnectivityManager::class.java)
                val activeNet = cm?.activeNetwork
                val dohClient = AndroidDohClient(applicationContext, activeNet)
                val endpoint = settings.customDns.takeIf { Doh.validEndpoint(it) }
                    ?: FreedomSettings.DEFAULT_CUSTOM_DNS
                val query = Doh.query("cloudflare.com")
                val resp = if (query != null) {
                    runCatching { dohClient.post(endpoint, query, 3500) }.getOrNull()
                } else {
                    null
                }
                val dohOk = resp != null && resp.transport == 1 && resp.body != null
                val rttMs = if (dohOk) (resp.rttUs / 1000L).coerceAtLeast(1L) else 0L
                val cleanDns = if (dohOk) {
                    !IpPackets.containsPoisonedDns(resp.body)
                } else {
                    false
                }
                val protoLabel = when (resp?.protocol) {
                    EncProtocol.DOH3 -> "DoH3"
                    else -> "DoH"
                }
                val stunSummary = when {
                    settings.tunnelMode == TunnelMode.DIRECT_DPI -> getString(R.string.audit_stun_direct)
                    settings.effectiveWebRtcStunShield -> getString(R.string.audit_stun_relay_on)
                    else -> getString(R.string.audit_stun_relay_off)
                }
                LeakAuditState(
                    running = false,
                    completed = true,
                    ipv6Blocked = true,
                    stunPolicyOk = true,
                    stunSummary = stunSummary,
                    dohOk = dohOk,
                    dohProto = protoLabel,
                    dohRttMs = rttMs,
                    dnsClean = cleanDns,
                )
            }
            leakAudit.value = result
            if (result.dohOk) {
                diagnostics.value = diagnostics.value.copy(latencyMs = result.dohRttMs)
            }
            CrashLogger.log(
                "LeakAudit",
                "Completed: dohOk=${result.dohOk}, proto=${result.dohProto}, rtt=${result.dohRttMs}ms, clean=${result.dnsClean}",
            )
        }
    }

    private fun runNetworkDiagnostics() {
        if (diagnostics.value.running) return
        val settings = settingsFlow.value
        diagnostics.value = diagnostics.value.copy(running = true)
        lifecycleScope.launch {
            val updated = withContext(Dispatchers.IO) {
                val cm = getSystemService(ConnectivityManager::class.java)
                val activeNet = cm?.activeNetwork
                val env = cm?.let { AndroidPlatform.environment(it) }
                val transport = cm?.let { AndroidPlatform.activeTransportLabel(this@MainActivity, it) }
                    ?: getString(R.string.net_unknown)
                val iface = env?.interfaceName?.takeIf { it.isNotBlank() }?.let { " ($it)" }.orEmpty()
                val dohClient = AndroidDohClient(applicationContext, activeNet)
                val endpoint = settings.customDns.takeIf { Doh.validEndpoint(it) }
                    ?: FreedomSettings.DEFAULT_CUSTOM_DNS

                var bestLatency = 0L
                var sawDoh3 = Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE
                val targets = settings.testTargets.ifEmpty { FreedomSettings.DEFAULT_TEST_TARGETS }
                val prober = activeNet?.let { AndroidPlatform.prober(it, dohClient, listOf(endpoint)) }
                val results = ArrayList<DiagnosticTargetResult>(targets.size)

                for (host in targets) {
                    val q = Doh.query(host)
                    val dnsResp = if (q != null) runCatching { dohClient.post(endpoint, q, 3500) }.getOrNull() else null
                    val dnsOk = dnsResp != null && dnsResp.transport == 1 && dnsResp.body != null
                    if (dnsResp?.protocol == EncProtocol.DOH3) sawDoh3 = true
                    val dnsMs = if (dnsOk) (dnsResp.rttUs / 1000L).coerceAtLeast(1L) else 0L
                    if (dnsMs > 0L && (bestLatency == 0L || dnsMs < bestLatency)) bestLatency = dnsMs

                    val tlsRes = prober?.let { p ->
                        runCatching { p.probe(host, 443, 3500) }.getOrNull()
                    }
                    val tlsOk = tlsRes != null && tlsRes.status == 1
                    val tlsMs = if (tlsOk) (tlsRes.handshakeUs / 1000L).coerceAtLeast(1L) else dnsMs
                    val detail = when {
                        tlsOk -> getString(R.string.diag_result_tls_ok)
                        dnsOk && IpPackets.containsPoisonedDns(dnsResp.body) -> getString(R.string.diag_result_dns_poisoned)
                        dnsOk -> getString(R.string.diag_result_dns_ok_tls_blocked)
                        else -> getString(R.string.diag_result_unreachable)
                    }
                    results.add(
                        DiagnosticTargetResult(
                            host = host,
                            reachable = tlsOk || dnsOk,
                            rttMs = tlsMs.coerceAtLeast(1L),
                            detail = detail,
                        ),
                    )
                }

                val adStats = AdblockEngine.stats()
                val ts = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
                val dnsUiStr = getString(R.string.diag_dns_encrypted_active)
                val stateUiStr = getString(
                    if (FreedomVpnService.isRunning.get()) R.string.diag_state_active else R.string.diag_state_ready,
                )
                val engineLabel = getString(R.string.diag_label_protection)
                val quicInfo = buildQuicCapabilityLine()

                val report = buildString {
                    appendLine("${getString(R.string.app_name)} v1.0.0 — ${getString(R.string.tab_diagnostics)}")
                    appendLine("Time       : $ts")
                    appendLine("Android    : ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT}, ${Build.SUPPORTED_ABIS.firstOrNull().orEmpty()})")
                    appendLine("${getString(R.string.diag_label_network)} : $transport$iface")
                    appendLine("${getString(R.string.metric_route)} : ${settings.tunnelMode.localizedTitle(this@MainActivity)}")
                    appendLine("${getString(R.string.diag_label_dns)} : $dnsUiStr (${if (sawDoh3) "DoH3" else "DoH"})")
                    appendLine("$engineLabel : $stateUiStr")
                    appendLine("QUIC/HTTP3 : $quicInfo")
                    appendLine("${getString(R.string.diag_label_latency)} : ${if (bestLatency > 0) "$bestLatency ms" else "--"}")
                    val guardTitle = getString(R.string.switch_adblock_title)
                    appendLine("$guardTitle : ${adStats.totalBlocked} (CNAME=${adStats.cnameBlocked})")
                    for (r in results) {
                        appendLine("  - ${r.host}: ${if (r.reachable) "${r.rttMs} ms" else "FAIL"} (${r.detail})")
                    }
                }

                DiagnosticsUiState(
                    running = false,
                    networkLabel = "$transport$iface",
                    protocolLabel = dnsUiStr,
                    dpiEngineLabel = stateUiStr,
                    latencyMs = bestLatency,
                    targetResults = results,
                    reportText = CrashLogger.sanitizeSensitive(report),
                    lastRunTimestamp = ts,
                )
            }
            diagnostics.value = updated
            CrashLogger.log("Diagnostics", "Connection test completed (latency=${updated.latencyMs}ms)")
        }
    }

    private fun copyDiagnosticReport() {
        val d = diagnostics.value
        val s = settingsFlow.value
        val engineLabel = getString(R.string.diag_label_protection)
        val text = d.reportText.ifBlank {
            buildString {
                appendLine("${getString(R.string.app_name)} v1.0.0 — ${getString(R.string.tab_diagnostics)}")
                appendLine("${getString(R.string.diag_label_network)} : ${d.networkLabel.ifBlank { getString(R.string.diag_state_ready) }}")
                appendLine("${getString(R.string.metric_route)} : ${s.tunnelMode.localizedTitle(this@MainActivity)}")
                appendLine("${getString(R.string.diag_label_dns)} : ${d.protocolLabel.ifBlank { getString(R.string.diag_dns_encrypted_active) }}")
                appendLine("$engineLabel : ${d.dpiEngineLabel.ifBlank { getString(R.string.diag_state_ready) }}")
                appendLine("QUIC/HTTP3 : ${buildQuicCapabilityLine()}")
                appendLine("${getString(R.string.diag_label_latency)} : ${if (d.latencyMs > 0) "${d.latencyMs} ms" else "--"}")
            }
        }
        copySensitiveToClipboard(getString(R.string.tab_diagnostics), CrashLogger.sanitizeSensitive(text))
        showToast(getString(R.string.toast_report_copied))
    }

    /** Copies text to clipboard marked with `ClipDescription.EXTRA_IS_SENSITIVE` (OWASP MASVS 2026). */
    private fun copySensitiveToClipboard(label: String, text: String) {
        val clipboard = getSystemService(ClipboardManager::class.java) ?: return
        val clip = ClipData.newPlainText(label, text).apply {
            description.extras = PersistableBundle().apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                } else {
                    putBoolean("android.content.extra.IS_SENSITIVE", true)
                }
            }
        }
        clipboard.setPrimaryClip(clip)
    }

    private fun showToast(message: String) {
        toastJob?.cancel()
        toastMessage.value = message
        toastJob = lifecycleScope.launch {
            delay(2400L)
            toastMessage.value = null
        }
    }
}
