package com.freedom.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import org.json.JSONObject
import java.security.MessageDigest
import kotlin.math.roundToInt

/**
 * What worked on each network, kept on this phone only. A network is known by a hash of its
 * gateway, DNS servers and kind (no name, no address leaves the phone). Each route has a count
 * of connections that worked and failed there; the planner turns that into a cost change, so a
 * route that kept working moves up and one that kept failing moves down but is still tried now
 * and then (the network may have changed). Nothing here is sent to the server. Same rules as
 * the Windows app.
 */
object RouteMemory {
    private const val PREFS = "freedom_route_memory"
    private const val KEY = "db"
    private const val MAX_NETWORKS = 40
    private const val HEX = "0123456789abcdef"
    private val gate = Any()

    /** A short local hash for the network we are on now; empty when offline. */
    fun networkKey(context: Context): String = runCatching {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return ""
        val n = NetProbe.underlyingNetwork(context) ?: return ""
        val lp = cm.getLinkProperties(n) ?: return ""
        val caps = cm.getNetworkCapabilities(n)
        val parts = ArrayList<String>()
        parts.add(
            when {
                caps == null -> "other"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                else -> "other"
            },
        )
        lp.routes.mapNotNullTo(parts) { r -> r.gateway?.hostAddress?.takeIf { r.isDefaultRoute } }
        lp.dnsServers.mapNotNullTo(parts) { it.hostAddress }
        parts.add(lp.domains.orEmpty())
        if (parts.size <= 2) return ""
        parts.sort()
        val hash = MessageDigest.getInstance("SHA-256").digest(parts.joinToString("|").toByteArray())
        buildString { for (i in 0 until 8) { val b = hash[i].toInt() and 0xff; append(HEX[b shr 4]); append(HEX[b and 15]) } }
    }.getOrDefault("")

    /**
     * Cost changes by route name for this network: about -8 for a route that keeps working,
     * up to +24 for one that keeps failing, and -10 more for the route that worked last time.
     */
    fun hints(context: Context, key: String): Map<String, Int> {
        if (key.isEmpty()) return emptyMap()
        synchronized(gate) {
            val net = load(context).optJSONObject(key) ?: return emptyMap()
            return hintsFor(net)
        }
    }

    internal fun hintsFor(net: JSONObject): Map<String, Int> {
        val out = HashMap<String, Int>()
        val routes = net.optJSONObject("routes") ?: JSONObject()
        for (name in routes.keys()) {
            val s = routes.optJSONObject(name) ?: continue
            val ok = s.optInt("ok")
            val fail = s.optInt("fail")
            // Laplace-smoothed success rate: 0.5 for an unknown route, so new routes get tried.
            val rate = (ok + 1.0) / (ok + fail + 2.0)
            var delta = (8 - 16 * rate).roundToInt()
            if (ok == 0 && fail >= 3) delta += 16
            out[name] = delta
        }
        val last = net.optString("last")
        if (last.isNotEmpty()) out[last] = (out[last] ?: 0) - 10
        return out
    }

    /** Records one connection attempt on [key]. */
    fun record(context: Context, key: String, worked: String?, failed: List<String>) {
        if (key.isEmpty()) return
        val now = System.currentTimeMillis() / 1000
        synchronized(gate) {
            val db = load(context)
            val net = db.optJSONObject(key) ?: JSONObject().also { db.put(key, it) }
            val routes = net.optJSONObject("routes") ?: JSONObject().also { net.put("routes", it) }
            net.put("seen", now)
            fun bump(name: String, ok: Boolean) {
                val s = routes.optJSONObject(name) ?: JSONObject().also { routes.put(name, it) }
                var o = s.optInt("ok")
                var f = s.optInt("fail")
                if (ok) o++ else f++
                // Old results fade, so a network that changed is learned again.
                if (o + f > 20) { o /= 2; f /= 2 }
                s.put("ok", o).put("fail", f).put("at", now)
            }
            if (!worked.isNullOrEmpty()) {
                bump(worked, true)
                net.put("last", worked)
            } else {
                failed.take(6).forEach { bump(it, false) }
                net.put("last", "")
            }
            while (db.length() > MAX_NETWORKS) {
                val oldest = db.keys().asSequence().minByOrNull { db.optJSONObject(it)?.optLong("seen") ?: 0L } ?: break
                db.remove(oldest)
            }
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY, db.toString()).apply()
        }
    }

    /** Forgets everything. */
    fun clear(context: Context) {
        synchronized(gate) { context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply() }
    }

    private fun load(context: Context): JSONObject = runCatching {
        JSONObject(context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY, null) ?: "{}")
    }.getOrDefault(JSONObject())
}
