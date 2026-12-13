// Freedom Network — threat protection list.
//
// The server merges public malware, botnet and phishing host lists once a day and serves them
// gzipped at /v1/threats/domains. This keeps a copy in the app's files, loads it into the Rust
// core's DNS filter (the "Malware and phishing" switch on the blocker screen), and checks for a
// new copy at most once a day, sending the ETag so an unchanged list costs a few bytes.

package com.freedom.network

import android.content.Context
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.GZIPInputStream

object ThreatList {
    private const val FILE = "threats.txt"
    private const val ETAG_FILE = "threats.etag"
    private const val CHECKED_FILE = "threats.checked"
    private const val PATH = "/v1/threats/domains"
    private const val CHECK_EVERY_MS = 24L * 3600 * 1000
    private const val RETRY_AFTER_MS = 3600L * 1000
    private const val MAX_TEXT_BYTES = 64L * 1024 * 1024

    private val loaded = AtomicBoolean(false)
    private val running = AtomicBoolean(false)
    @Volatile var hostCount: Long = 0
        private set

    /** Loads the saved list into the core once per process; cheap to call on every tunnel start. */
    fun ensureLoaded(context: Context) {
        if (loaded.get()) return
        val f = File(context.filesDir, FILE)
        if (!f.isFile) return
        if (load(f) >= 0) loaded.set(true)
    }

    /** Starts a background check for a newer list when the last check is old enough. */
    fun refreshIfDue(context: Context, apiBase: String = DEFAULT_CLOUD_API_BASE) {
        val dir = context.filesDir
        val checked = File(dir, CHECKED_FILE)
        val last = runCatching { checked.readText().trim().toLong() }.getOrDefault(0L)
        val now = System.currentTimeMillis()
        if (now - last < CHECK_EVERY_MS && now >= last) return
        if (!running.compareAndSet(false, true)) return
        Thread({
            try {
                // Let a starting tunnel settle before the download goes out.
                Thread.sleep(5_000)
                val ok = download(dir, apiBase.trimEnd('/') + PATH)
                val next = if (ok) now else now - CHECK_EVERY_MS + RETRY_AFTER_MS
                runCatching { checked.writeText(next.toString()) }
            } catch (t: Throwable) {
                CrashLogger.log("ThreatList", "refresh failed: ${t.message}")
            } finally {
                running.set(false)
            }
        }, "freedom-threats").apply { isDaemon = true }.start()
    }

    private fun load(f: File): Long {
        if (!Native.available) return -1
        val rec = Record().text(Tags.Adblock.THREAT_FILE, f.absolutePath)
        val n = runCatching { Native.adblockLoadThreats(Wire.encode(rec)) }.getOrDefault(-1L)
        if (n >= 0) hostCount = n
        return n
    }

    /** Returns true when the list is current (downloaded or unchanged). */
    private fun download(dir: File, url: String): Boolean {
        val etagFile = File(dir, ETAG_FILE)
        val target = File(dir, FILE)
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = 20_000
            conn.readTimeout = 60_000
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("Accept", "application/gzip")
            if (target.isFile) {
                runCatching { etagFile.readText().trim() }.getOrNull()
                    ?.takeIf { it.isNotEmpty() }
                    ?.let { conn.setRequestProperty("If-None-Match", it) }
            }
            when (conn.responseCode) {
                HttpURLConnection.HTTP_NOT_MODIFIED -> return true
                HttpURLConnection.HTTP_OK -> Unit
                else -> return false
            }
            val tmp = File(dir, "$FILE.part")
            var written = 0L
            GZIPInputStream(conn.inputStream.buffered()).use { input ->
                tmp.outputStream().buffered().use { out ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val r = input.read(buf)
                        if (r < 0) break
                        written += r
                        if (written > MAX_TEXT_BYTES) {
                            tmp.delete()
                            return false
                        }
                        out.write(buf, 0, r)
                    }
                }
            }
            if (!tmp.renameTo(target)) {
                tmp.delete()
                return false
            }
            conn.getHeaderField("ETag")?.let { tag -> runCatching { etagFile.writeText(tag) } }
            if (load(target) >= 0) loaded.set(true)
            return true
        } finally {
            conn.disconnect()
        }
    }
}
