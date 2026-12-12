@file:Suppress("TooManyFunctions")

package com.freedom.network

import android.app.Activity
import android.content.Context
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import com.android.billingclient.api.AcknowledgePurchaseParams
import com.android.billingclient.api.BillingClient
import com.android.billingclient.api.BillingClientStateListener
import com.android.billingclient.api.BillingFlowParams
import com.android.billingclient.api.BillingResult
import com.android.billingclient.api.PendingPurchasesParams
import com.android.billingclient.api.ProductDetails
import com.android.billingclient.api.Purchase
import com.android.billingclient.api.PurchasesUpdatedListener
import com.android.billingclient.api.QueryProductDetailsParams
import com.android.billingclient.api.QueryPurchasesParams
import com.google.android.libraries.identity.googleid.GetGoogleIdOption
import com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** Public Google OAuth *Web* client ID (safe to ship; the client secret stays server-side only). */
/** The only account that sees the admin screens (the server enforces the same rule). */
const val PANEL_OWNER_EMAIL = "eaquelxonline@gmail.com"

const val DEFAULT_GOOGLE_WEB_CLIENT_ID =
    "490145785577-sknq2ti4pr8vnj4bg430iqokkp6r0qmi.apps.googleusercontent.com"
const val DEFAULT_CLOUD_API_BASE = "https://freedom.eaquel.blahaj.tr"

/**
 * Real Pro/Max purchases are off until a payment system exists. While false, the buy
 * buttons stay visible but explain that and point to the "watch a video, get Pro" reward.
 */
const val PAYMENTS_ENABLED = false
const val PRODUCT_ID_PRO_MONTHLY = "freedom_pro_monthly"
const val PRODUCT_ID_MAX_MONTHLY = "freedom_max_monthly"

val VioletAccent = Color(0xFF8B5CF6)
// Older cards follow the v2 palette, so the admin and maintenance screens match the theme.
val GlassCardTop: Color get() = FreedomUi.palette.surface
val GlassCardBottom: Color get() = FreedomUi.palette.surface
val GlassBorderTop: Color get() = FreedomUi.palette.line
val GlassBorderBottom: Color get() = FreedomUi.palette.line

data class CloudProfile(
    val id: Long = 0L,
    val email: String = "",
    val emailVerified: Boolean = false,
    val tier: String = "free",
    val expiresAt: Long = 0L,
    val maxDevices: Int = 0,
    val activeDevices: Int = 0,
    val adaptivePadding: Boolean = false,
    val sidRotation: Boolean = false,
    val multiPortFailover: Boolean = false,
    val isAdmin: Boolean = false,
    val isSuperadmin: Boolean = false,
    val banned: Boolean = false,
    val banReason: String = "",
    val username: String = "",
    val totpEnabled: Boolean = false,
) {
    val isPaid: Boolean get() = isSuperadmin || tier == "pro" || tier == "max"
    val displayPlan: String
        get() = when {
            isSuperadmin -> "Superadmin · Max"
            tier == "max" -> "Freedom Max"
            tier == "pro" -> "Freedom Pro"
            else -> "Ücretsiz"
        }
}

data class SystemStatusInfo(
    val status: String = "ok",
    val maintenanceEnabled: Boolean = false,
    val maintenanceMessage: String = "",
    val announcementEnabled: Boolean = false,
    val announcementTitle: String = "",
    val announcementBody: String = "",
    val announcementLevel: String = "info",
)

data class AdminStatsInfo(
    val totalUsers: Int = 0,
    val proUsers: Int = 0,
    val maxUsers: Int = 0,
    val adminUsers: Int = 0,
    val bannedUsers: Int = 0,
    val activeSessions: Long = 0L,
    val activeDevices: Int = 0,
    val trojanStealthSessions: Long = 0L,
    val trojanDecoyServed: Long = 0L,
    val uptimeSecs: Long = 0L,
    val memoryRssMb: Long = 0L,
    val maintenanceEnabled: Boolean = false,
    val maintenanceMessage: String = "",
    val announcementEnabled: Boolean = false,
    val announcementTitle: String = "",
    val announcementBody: String = "",
    val announcementLevel: String = "info",
)

/** The server asked for a two-step code; [invalid] is true when the code sent was wrong. */
class TotpRequiredException(message: String, val invalid: Boolean) : IllegalStateException(message)

/** One signed-in device of the account, as the server lists it. Times are unix seconds. */
data class CloudDevice(
    val id: String,
    val name: String,
    val createdAt: Long,
    val lastSeen: Long,
    val current: Boolean,
)

/** One passkey of the account. Times are unix seconds; [lastUsedAt] is 0 until first use. */
data class CloudPasskey(
    val id: String,
    val name: String,
    val createdAt: Long,
    val lastUsedAt: Long,
)

/** The account's passkeys, and whether the server accepts passkeys at all. */
data class CloudPasskeys(val list: List<CloudPasskey>, val available: Boolean)

/** Two-step setup: the base32 key and the otpauth:// link that authenticator apps open. */
data class TotpSetupInfo(val secret: String, val otpauthUri: String)

data class CloudAuthResult(
    val accessToken: String,
    val refreshToken: String,
    val user: CloudProfile,
)

data class CloudTunnelTicket(
    val tier: String,
    val primaryUri: String,
    val fallbackUris: List<String>,
    val maxDevices: Int,
    val activeDevices: Int,
    val adaptivePadding: Boolean,
    val expiresAt: Long,
    /** This device's Xray share links, best first; empty on older servers. */
    val xrayUris: List<String> = emptyList(),
)

/**
 * Pure HTTPS client for the Freedom Cloud Control Plane (`https://freedom.eaquel.blahaj.tr`).
 */
object FreedomCloudApi {
    internal fun cleanBase(apiBase: String): String {
        val clean = apiBase.trim().trimEnd('/')
        return if (clean.startsWith("https://") || clean.startsWith("http://127.0.0.1")) clean else DEFAULT_CLOUD_API_BASE
    }

    internal fun parseProfile(obj: JSONObject): CloudProfile = CloudProfile(
        id = obj.optLong("id", 0L),
        email = obj.optString("email", ""),
        emailVerified = obj.optBoolean("email_verified", false),
        tier = obj.optString("tier", "free"),
        expiresAt = obj.optLong("expires_at", 0L),
        maxDevices = obj.optInt("max_devices", 0),
        activeDevices = obj.optInt("active_devices", 0),
        adaptivePadding = obj.optBoolean("adaptive_padding", false),
        sidRotation = obj.optBoolean("sid_rotation", false),
        multiPortFailover = obj.optBoolean("multi_port_failover", false),
        isAdmin = obj.optBoolean("is_admin", false),
        isSuperadmin = obj.optBoolean("is_superadmin", false),
        banned = obj.optBoolean("banned", false),
        banReason = obj.optString("ban_reason", ""),
        username = if (obj.isNull("username")) "" else obj.optString("username", ""),
        totpEnabled = obj.optBoolean("totp_enabled", false),
    )

    private fun parseAuthResult(json: JSONObject): CloudAuthResult = CloudAuthResult(
        accessToken = json.getString("access_token"),
        refreshToken = json.getString("refresh_token"),
        user = parseProfile(json.getJSONObject("user")),
    )

    private fun parseTicket(json: JSONObject): CloudTunnelTicket {
        val fbs = ArrayList<String>()
        val arr = json.optJSONArray("fallback_uris")
        if (arr != null) {
            for (i in 0 until arr.length()) {
                val u = arr.optString(i, "")
                if (u.isNotBlank()) fbs.add(u)
            }
        }
        val xray = ArrayList<String>()
        val xarr = json.optJSONArray("xray_uris")
        if (xarr != null) {
            for (i in 0 until minOf(xarr.length(), 8)) {
                val u = xarr.optString(i, "").trim()
                if (u.startsWith("vless://") || u.startsWith("trojan://") || u.startsWith("hysteria2://")) xray.add(u)
            }
        }
        return CloudTunnelTicket(
            tier = json.optString("tier", "free"),
            primaryUri = json.getString("primary_uri"),
            fallbackUris = fbs,
            maxDevices = json.optInt("max_devices", 0),
            activeDevices = json.optInt("active_devices", 0),
            adaptivePadding = json.optBoolean("adaptive_padding", false),
            expiresAt = json.optLong("expires_at", 0L),
            xrayUris = xray,
        )
    }

    internal suspend fun requestJson(
        method: String,
        url: String,
        body: JSONObject? = null,
        bearer: String? = null,
    ): Result<JSONObject> = withContext(Dispatchers.IO) {
        runCatching {
            val conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = 9000
                readTimeout = 10000
                setRequestProperty("Accept", "application/json")
                if (!bearer.isNullOrBlank()) {
                    setRequestProperty("Authorization", "Bearer ${bearer.trim()}")
                }
                if (body != null) {
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                    OutputStreamWriter(outputStream, Charsets.UTF_8).use { it.write(body.toString()) }
                }
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val raw = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            conn.disconnect()
            val obj = runCatching { JSONObject(raw) }.getOrElse { JSONObject() }
            if (code !in 200..299) {
                val errMsg = obj.optString("error", "").ifBlank { "Sunucu hatası (HTTP $code)" }
                if (obj.optBoolean("totp_required", false)) {
                    throw TotpRequiredException(errMsg, obj.optBoolean("totp_invalid", false))
                }
                throw IllegalStateException(errMsg)
            }
            obj
        }
    }

    suspend fun fetchSystemStatus(apiBase: String): Result<SystemStatusInfo> =
        requestJson("GET", "${cleanBase(apiBase)}/v1/system/status").map { obj ->
            SystemStatusInfo(
                status = obj.optString("status", "ok"),
                maintenanceEnabled = obj.optBoolean("maintenance_enabled", false),
                maintenanceMessage = obj.optString("maintenance_message", ""),
                announcementEnabled = obj.optBoolean("announcement_enabled", false),
                announcementTitle = obj.optString("announcement_title", ""),
                announcementBody = obj.optString("announcement_body", ""),
                announcementLevel = obj.optString("announcement_level", "info"),
            )
        }

    /** A readable name for this phone, sent at sign-in so the device list can show it. */
    fun deviceName(): String {
        val maker = android.os.Build.MANUFACTURER.orEmpty().trim()
        val model = android.os.Build.MODEL.orEmpty().trim()
        val name = if (maker.isNotEmpty() && !model.startsWith(maker, ignoreCase = true)) {
            "${maker.replaceFirstChar { it.titlecase(java.util.Locale.ROOT) }} $model"
        } else {
            model
        }
        return name.ifBlank { "Android" }.take(60)
    }

    /**
     * Sends this phone's public key so the new session is tied to it (see DeviceKey), with a
     * Play Integrity statement bound to that key when Play can give one (see PlayIntegrity).
     */
    private suspend fun JSONObject.putDeviceKey(): JSONObject {
        val key = DeviceKey.publicKeyB64() ?: return this
        put("device_key", key)
        PlayIntegrity.tokenFor(key)?.let { put("integrity_token", it) }
        return this
    }

    private fun JSONObject.putCode(totpCode: String?): JSONObject =
        if (totpCode.isNullOrBlank()) this else put("totp_code", totpCode.trim())

    // Keystore work for the device key stays off the main thread.
    suspend fun register(apiBase: String, email: String, password: String): Result<CloudAuthResult> = withContext(Dispatchers.IO) {
        requestJson(
            "POST",
            "${cleanBase(apiBase)}/v1/auth/register",
            JSONObject().put("email", email.trim()).put("password", password).put("device_name", deviceName())
                .putDeviceKey(),
        ).map { parseAuthResult(it) }
    }

    // Keystore work for the device key stays off the main thread.
    suspend fun login(apiBase: String, email: String, password: String, totpCode: String? = null): Result<CloudAuthResult> = withContext(Dispatchers.IO) {
        requestJson(
            "POST",
            "${cleanBase(apiBase)}/v1/auth/login",
            JSONObject().put("email", email.trim()).put("password", password)
                .put("device_name", deviceName()).putDeviceKey().putCode(totpCode),
        ).map { parseAuthResult(it) }
    }

    // Keystore work for the device key stays off the main thread.
    suspend fun loginWithGoogle(apiBase: String, idToken: String, totpCode: String? = null): Result<CloudAuthResult> = withContext(Dispatchers.IO) {
        requestJson(
            "POST",
            "${cleanBase(apiBase)}/v1/auth/google",
            JSONObject().put("id_token", idToken.trim()).put("device_name", deviceName()).putDeviceKey()
                .putCode(totpCode),
        ).map { parseAuthResult(it) }
    }

    suspend fun logout(apiBase: String, refreshToken: String): Result<Unit> =
        requestJson(
            "POST",
            "${cleanBase(apiBase)}/v1/auth/logout",
            JSONObject().put("refresh_token", refreshToken.trim()),
        ).map { }

    suspend fun listDevices(apiBase: String, accessToken: String): Result<List<CloudDevice>> =
        requestJson("GET", "${cleanBase(apiBase)}/v1/account/devices", bearer = accessToken).map { obj ->
            val arr = obj.optJSONArray("devices")
            (0 until (arr?.length() ?: 0)).mapNotNull { i ->
                val d = arr?.optJSONObject(i) ?: return@mapNotNull null
                CloudDevice(
                    id = d.optString("id", ""),
                    name = d.optString("name", ""),
                    createdAt = d.optLong("created_at", 0L),
                    lastSeen = d.optLong("last_seen", 0L),
                    current = d.optBoolean("current", false),
                )
            }
        }

    suspend fun revokeDevice(apiBase: String, accessToken: String, id: String): Result<Unit> =
        requestJson(
            "POST",
            "${cleanBase(apiBase)}/v1/account/devices/revoke",
            JSONObject().put("id", id),
            bearer = accessToken,
        ).map { }

    suspend fun revokeOtherDevices(apiBase: String, accessToken: String): Result<Int> =
        requestJson("POST", "${cleanBase(apiBase)}/v1/account/devices/revoke-others", JSONObject(), bearer = accessToken)
            .map { it.optInt("ended", 0) }

    suspend fun setUsername(apiBase: String, accessToken: String, username: String): Result<CloudProfile> =
        requestJson(
            "POST",
            "${cleanBase(apiBase)}/v1/account/username",
            JSONObject().put("username", username.trim()),
            bearer = accessToken,
        ).map { parseProfile(it) }

    suspend fun totpSetup(apiBase: String, accessToken: String): Result<TotpSetupInfo> =
        requestJson("POST", "${cleanBase(apiBase)}/v1/account/2fa/setup", JSONObject(), bearer = accessToken)
            .map { TotpSetupInfo(it.getString("secret"), it.optString("otpauth_uri", "")) }

    suspend fun totpEnable(apiBase: String, accessToken: String, code: String): Result<CloudProfile> =
        requestJson(
            "POST",
            "${cleanBase(apiBase)}/v1/account/2fa/enable",
            JSONObject().put("code", code.trim()),
            bearer = accessToken,
        ).map { parseProfile(it) }

    private fun parsePasskeys(obj: JSONObject): List<CloudPasskey> {
        val arr = obj.optJSONArray("passkeys")
        return (0 until (arr?.length() ?: 0)).mapNotNull { i ->
            val k = arr?.optJSONObject(i) ?: return@mapNotNull null
            CloudPasskey(
                id = k.optString("id", ""),
                name = k.optString("name", ""),
                createdAt = k.optLong("created_at", 0L),
                lastUsedAt = k.optLong("last_used_at", 0L),
            )
        }
    }

    private fun optionsOf(obj: JSONObject): String =
        obj.optJSONObject("options")?.toString() ?: throw IllegalStateException("Sunucu geçiş anahtarı ayarlarını göndermedi")

    suspend fun listPasskeys(apiBase: String, accessToken: String): Result<CloudPasskeys> =
        requestJson("GET", "${cleanBase(apiBase)}/v1/account/passkeys", bearer = accessToken).map {
            CloudPasskeys(parsePasskeys(it), it.optBoolean("available", false))
        }

    /** Options JSON for Credential Manager's CreatePublicKeyCredentialRequest. */
    suspend fun passkeyRegisterOptions(apiBase: String, accessToken: String): Result<String> =
        requestJson("POST", "${cleanBase(apiBase)}/v1/account/passkeys/options", JSONObject(), bearer = accessToken)
            .mapCatching { optionsOf(it) }

    suspend fun registerPasskey(apiBase: String, accessToken: String, registrationJson: String): Result<List<CloudPasskey>> =
        requestJson(
            "POST",
            "${cleanBase(apiBase)}/v1/account/passkeys",
            JSONObject().put("response", registrationJson).put("device_name", deviceName()),
            bearer = accessToken,
        ).map { parsePasskeys(it) }

    suspend fun deletePasskey(apiBase: String, accessToken: String, id: String): Result<List<CloudPasskey>> =
        requestJson(
            "POST",
            "${cleanBase(apiBase)}/v1/account/passkeys/delete",
            JSONObject().put("id", id),
            bearer = accessToken,
        ).map { parsePasskeys(it) }

    /** Options JSON for Credential Manager's GetPublicKeyCredentialOption. */
    suspend fun passkeyLoginOptions(apiBase: String): Result<String> =
        requestJson("POST", "${cleanBase(apiBase)}/v1/auth/passkey/options", JSONObject())
            .mapCatching { optionsOf(it) }

    // Keystore work for the device key stays off the main thread.
    suspend fun loginWithPasskey(apiBase: String, authenticationJson: String): Result<CloudAuthResult> = withContext(Dispatchers.IO) {
        requestJson(
            "POST",
            "${cleanBase(apiBase)}/v1/auth/passkey",
            JSONObject().put("response", authenticationJson).put("device_name", deviceName()).putDeviceKey(),
        ).map { parseAuthResult(it) }
    }

    suspend fun totpDisable(apiBase: String, accessToken: String, code: String): Result<CloudProfile> =
        requestJson(
            "POST",
            "${cleanBase(apiBase)}/v1/account/2fa/disable",
            JSONObject().put("code", code.trim()),
            bearer = accessToken,
        ).map { parseProfile(it) }

    // Keystore work for the device key stays off the main thread.
    suspend fun refresh(apiBase: String, refreshToken: String): Result<CloudAuthResult> = withContext(Dispatchers.IO) {
        requestJson(
            "POST",
            "${cleanBase(apiBase)}/v1/auth/refresh",
            JSONObject().put("refresh_token", refreshToken.trim()).apply {
                DeviceKey.refreshProof(refreshToken.trim())?.forEach { (k, v) -> put(k, v) }
            },
        ).map { parseAuthResult(it) }
    }

    suspend fun fetchProfile(apiBase: String, accessToken: String): Result<CloudProfile> =
        requestJson("GET", "${cleanBase(apiBase)}/v1/account/me", bearer = accessToken)
            .map { parseProfile(it) }

    suspend fun verifyPlayPurchase(
        apiBase: String,
        accessToken: String,
        purchaseToken: String,
        productId: String,
    ): Result<CloudProfile> = requestJson(
        "POST",
        "${cleanBase(apiBase)}/v1/billing/google/verify",
        JSONObject().put("purchase_token", purchaseToken).put("product_id", productId),
        bearer = accessToken,
    ).map { parseProfile(it.getJSONObject("user")) }

    suspend fun provisionTunnel(apiBase: String, accessToken: String): Result<CloudTunnelTicket> =
        requestJson("POST", "${cleanBase(apiBase)}/v1/tunnel/provision", bearer = accessToken)
            .map { parseTicket(it) }

    suspend fun rotateMaxSid(apiBase: String, accessToken: String): Result<CloudTunnelTicket> =
        requestJson("POST", "${cleanBase(apiBase)}/v1/tunnel/rotate-sid", bearer = accessToken)
            .map { parseTicket(it) }

    suspend fun deleteAccount(apiBase: String, accessToken: String): Result<Unit> =
        requestJson("DELETE", "${cleanBase(apiBase)}/v1/account", bearer = accessToken).map { }

    suspend fun adminFetchStats(apiBase: String, accessToken: String): Result<AdminStatsInfo> =
        requestJson("GET", "${cleanBase(apiBase)}/v1/admin/stats", bearer = accessToken).map { o ->
            AdminStatsInfo(
                totalUsers = o.optInt("total_users", 0),
                proUsers = o.optInt("pro_users", 0),
                maxUsers = o.optInt("max_users", 0),
                adminUsers = o.optInt("admin_users", 0),
                bannedUsers = o.optInt("banned_users", 0),
                activeSessions = o.optLong("active_sessions", 0L),
                activeDevices = o.optInt("active_devices", 0),
                trojanStealthSessions = o.optLong("trojan_stealth_sessions", 0L),
                trojanDecoyServed = o.optLong("trojan_decoy_served", 0L),
                uptimeSecs = o.optLong("uptime_secs", 0L),
                memoryRssMb = o.optLong("memory_rss_mb", 0L),
                maintenanceEnabled = o.optBoolean("maintenance_enabled", false),
                maintenanceMessage = o.optString("maintenance_message", ""),
                announcementEnabled = o.optBoolean("announcement_enabled", false),
                announcementTitle = o.optString("announcement_title", ""),
                announcementBody = o.optString("announcement_body", ""),
                announcementLevel = o.optString("announcement_level", "info"),
            )
        }

    suspend fun adminListUsers(
        apiBase: String,
        accessToken: String,
        query: String,
    ): Result<List<CloudProfile>> {
        val enc = URLEncoder.encode(query.trim(), "UTF-8")
        return requestJson("GET", "${cleanBase(apiBase)}/v1/admin/users?q=$enc", bearer = accessToken)
            .map { obj ->
                val arr = obj.optJSONArray("users")
                val list = ArrayList<CloudProfile>()
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        list.add(parseProfile(arr.getJSONObject(i)))
                    }
                }
                list
            }
    }

    suspend fun adminSetRole(
        apiBase: String,
        accessToken: String,
        email: String,
        isAdmin: Boolean,
    ): Result<String> = requestJson(
        "POST",
        "${cleanBase(apiBase)}/v1/admin/users/role",
        JSONObject().put("email", email.trim()).put("is_admin", isAdmin),
        bearer = accessToken,
    ).map {
        if (isAdmin) "$email yönetici yapıldı" else "$email yönetici yetkisi alındı"
    }

    suspend fun adminSetBan(
        apiBase: String,
        accessToken: String,
        email: String,
        banned: Boolean,
        reason: String,
    ): Result<String> = requestJson(
        "POST",
        "${cleanBase(apiBase)}/v1/admin/users/ban",
        JSONObject()
            .put("email", email.trim())
            .put("banned", banned)
            .put("reason", reason.trim()),
        bearer = accessToken,
    ).map {
        if (banned) "$email banlandı ve oturumları kesildi" else "$email yasağı kaldırıldı"
    }

    suspend fun adminGrantPlan(
        apiBase: String,
        accessToken: String,
        email: String,
        tier: String,
        days: Int,
    ): Result<String> = requestJson(
        "POST",
        "${cleanBase(apiBase)}/v1/admin/users/grant",
        JSONObject()
            .put("email", email.trim())
            .put("tier", tier)
            .put("days", days),
        bearer = accessToken,
    ).map { "$email → ${tier.uppercase()} ($days gün) tanımlandı" }

    suspend fun adminSetMaintenance(
        apiBase: String,
        accessToken: String,
        enabled: Boolean,
        message: String,
    ): Result<String> = requestJson(
        "POST",
        "${cleanBase(apiBase)}/v1/admin/maintenance",
        JSONObject().put("enabled", enabled).put("message", message.trim()),
        bearer = accessToken,
    ).map {
        if (enabled) "Sunucu Bakım Moduna alındı" else "Sunucu Bakım Modundan çıkarıldı"
    }

    suspend fun adminSetAnnouncement(
        apiBase: String,
        accessToken: String,
        enabled: Boolean,
        title: String,
        body: String,
        level: String,
    ): Result<String> = requestJson(
        "POST",
        "${cleanBase(apiBase)}/v1/admin/announcement",
        JSONObject()
            .put("enabled", enabled)
            .put("title", title.trim())
            .put("body", body.trim())
            .put("level", level),
        bearer = accessToken,
    ).map {
        if (enabled) "Canlı duyuru yayınlandı" else "Canlı duyuru kaldırıldı"
    }
}

/**
 * Modern Android Credential Manager Sign in with Google helper.
 *
 * The button uses [GetSignInWithGoogleOption] (the full "Sign in with Google" sheet, which also
 * lets the user add an account). If that sheet is unavailable it falls back to the One Tap style
 * [GetGoogleIdOption]. Errors are turned into plain Turkish messages; a Google Cloud setup problem
 * (this build's signing key not registered on the Android OAuth client) shows the package name and
 * the SHA-1 that has to be added, so it can be fixed without guessing.
 */
object FreedomGoogleSignIn {
    private const val TAG = "GoogleSignIn"

    suspend fun requestIdToken(activity: Activity, webClientId: String): Result<String> {
        val clientId = webClientId.trim()
        if (clientId.isBlank()) {
            return Result.failure(
                IllegalStateException(
                    "Google Web Client ID yapılandırılmamış — Hesap ayarlarından girin veya hesapsız devam edin",
                ),
            )
        }
        val cm = CredentialManager.create(activity)
        val buttonOption = GetSignInWithGoogleOption.Builder(clientId).build()
        val first = runCatching {
            cm.getCredential(context = activity, request = GetCredentialRequest.Builder().addCredentialOption(buttonOption).build())
        }
        val response = first.getOrElse { e1 ->
            if (e1 is androidx.credentials.exceptions.GetCredentialCancellationException) {
                return Result.failure(IllegalStateException("Google ile giriş iptal edildi"))
            }
            CrashLogger.log(TAG, "Sign in with Google sheet failed: ${e1.javaClass.simpleName}: ${e1.message?.take(200)}")
            // Second try: One Tap style picker with every account on the device.
            val oneTap = GetGoogleIdOption.Builder()
                .setFilterByAuthorizedAccounts(false)
                .setServerClientId(clientId)
                .setAutoSelectEnabled(false)
                .build()
            runCatching {
                cm.getCredential(context = activity, request = GetCredentialRequest.Builder().addCredentialOption(oneTap).build())
            }.getOrElse { e2 ->
                CrashLogger.log(TAG, "One Tap fallback failed: ${e2.javaClass.simpleName}: ${e2.message?.take(200)}")
                return Result.failure(IllegalStateException(describeFailure(activity, e1, e2)))
            }
        }
        return runCatching {
            val data = response.credential.data
            GoogleIdTokenCredential.createFrom(data).idToken
        }.recoverCatching {
            throw IllegalStateException("Google beklenmeyen bir yanıt verdi — lütfen tekrar deneyin")
        }
    }

    private fun describeFailure(activity: Activity, first: Throwable, second: Throwable): String {
        val all = listOf(first, second)
        val text = all.joinToString(" | ") { "${it.javaClass.simpleName} ${it.message.orEmpty()}" }
        if (all.any { it is androidx.credentials.exceptions.GetCredentialCancellationException }) {
            return "Google ile giriş iptal edildi"
        }
        if (all.any { it is androidx.credentials.exceptions.GetCredentialProviderConfigurationException }) {
            return "Bu cihazda Google Play Hizmetleri güncel değil veya kapalı. Play Hizmetleri'ni güncelleyip tekrar deneyin."
        }
        val developerError = text.contains("28444") || text.contains("Developer console", ignoreCase = true) ||
            text.contains("[10]") || text.contains(" 10:") || text.contains("DEVELOPER_ERROR", ignoreCase = true)
        val sha1 = signingSha1(activity) ?: "okunamadı"
        if (developerError) {
            return "Google bu uygulama sürümünü tanımadı. Google Cloud'daki Android OAuth istemcisine şu paket ve " +
                "SHA-1 eklenmeli — paket: ${activity.packageName} · SHA-1: $sha1"
        }
        if (all.any { it is androidx.credentials.exceptions.NoCredentialException }) {
            return "Google hesabı seçilemedi. Telefonda Google hesabı yoksa ayarlardan ekleyin; varsa bu sürümün imzası " +
                "Google Cloud'a kayıtlı olmayabilir — paket: ${activity.packageName} · SHA-1: $sha1"
        }
        if (text.contains("network", ignoreCase = true) || text.contains("7:")) {
            return "Google'a ulaşılamadı. İnternet bağlantınızı kontrol edip tekrar deneyin."
        }
        return "Google ile giriş açılamadı (${first.javaClass.simpleName}). Lütfen tekrar deneyin."
    }

    /** SHA-1 of the certificate this APK is signed with, as AA:BB:… (what Google Cloud asks for). */
    fun signingSha1(context: Context): String? {
        val cert = runCatching {
            val pm = context.packageManager
            val info = pm.getPackageInfo(context.packageName, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES)
            val signing = info.signingInfo
            val certs = when {
                signing == null -> null
                signing.hasMultipleSigners() -> signing.apkContentsSigners
                else -> signing.signingCertificateHistory
            }
            certs?.lastOrNull()
        }.getOrNull() ?: return null
        return runCatching {
            java.security.MessageDigest.getInstance("SHA-1").digest(cert.toByteArray())
                .joinToString(":") { "%02X".format(it) }
        }.getOrNull()
    }
}

/**
 * The Pro price as Google Play shows it to this buyer, in their own currency and format
 * (for example "₺119,99" or "2,99 €"). It reads [PRO_PRICE_LABEL] until Play answers, and
 * keeps that label where Play has no product yet (no Play Console listing, sideloaded builds).
 */
object PlayPrices {
    val pro = MutableStateFlow(PRO_PRICE_LABEL)
}

@Composable
internal fun rememberProPrice(): String = PlayPrices.pro.collectAsState().value

data class PlayPlanUiInfo(
    val productId: String,
    val formattedPrice: String,
    val availableOnPlay: Boolean,
)

/**
 * Official Google Play Billing Library v9 manager for the `freedom_pro_monthly` subscription
 * ($2.99 a month base price; Play converts it to each buyer's local currency).
 */
class FreedomBillingManager(
    context: Context,
    private val onPurchaseReadyForVerification: (purchaseToken: String, productId: String, purchase: Purchase) -> Unit,
    private val onBillingStatus: (String) -> Unit,
) : PurchasesUpdatedListener {
    private val billingClient: BillingClient = BillingClient.newBuilder(context.applicationContext)
        .setListener(this)
        .enablePendingPurchases(
            PendingPurchasesParams.newBuilder()
                .enableOneTimeProducts()
                .enablePrepaidPlans()
                .build(),
        )
        .enableAutoServiceReconnection()
        .build()

    private val detailsMap = HashMap<String, ProductDetails>()
    private val _plans = MutableStateFlow(
        mapOf(
            PRODUCT_ID_PRO_MONTHLY to PlayPlanUiInfo(PRODUCT_ID_PRO_MONTHLY, PRO_PRICE_LABEL, false),
            PRODUCT_ID_MAX_MONTHLY to PlayPlanUiInfo(PRODUCT_ID_MAX_MONTHLY, "179,99 ₺ / ay (€3,49)", false),
        ),
    )
    val plans: StateFlow<Map<String, PlayPlanUiInfo>> = _plans.asStateFlow()

    fun connect() {
        if (billingClient.isReady) {
            querySubscriptions()
            return
        }
        billingClient.startConnection(object : BillingClientStateListener {
            override fun onBillingSetupFinished(result: BillingResult) {
                if (result.responseCode == BillingClient.BillingResponseCode.OK) {
                    querySubscriptions()
                }
            }

            override fun onBillingServiceDisconnected() {
                // Auto-reconnection enabled via BillingClient builder
            }
        })
    }

    fun querySubscriptions() {
        if (!billingClient.isReady) return
        val products = listOf(PRODUCT_ID_PRO_MONTHLY, PRODUCT_ID_MAX_MONTHLY).map { id ->
            QueryProductDetailsParams.Product.newBuilder()
                .setProductId(id)
                .setProductType(BillingClient.ProductType.SUBS)
                .build()
        }
        val params = QueryProductDetailsParams.newBuilder()
            .setProductList(products)
            .build()
        billingClient.queryProductDetailsAsync(params) { result, queryResult ->
            if (result.responseCode != BillingClient.BillingResponseCode.OK) return@queryProductDetailsAsync
            val updated = _plans.value.toMutableMap()
            for (pd in queryResult.productDetailsList) {
                detailsMap[pd.productId] = pd
                val price = pd.subscriptionOfferDetails
                    ?.firstOrNull()
                    ?.pricingPhases
                    ?.pricingPhaseList
                    ?.lastOrNull()
                    ?.formattedPrice
                    ?: updated[pd.productId]?.formattedPrice.orEmpty()
                updated[pd.productId] = PlayPlanUiInfo(pd.productId, price, true)
                if (pd.productId == PRODUCT_ID_PRO_MONTHLY && price.isNotBlank()) PlayPrices.pro.value = price
            }
            _plans.value = updated
        }
    }

    fun launchPurchase(activity: Activity, productId: String) {
        if (!billingClient.isReady) {
            onBillingStatus("Google Play Faturalandırma henüz hazır değil — tekrar deneyin")
            connect()
            return
        }
        val pd = detailsMap[productId]
        val offerToken = pd?.subscriptionOfferDetails?.firstOrNull()?.offerToken
        if (pd == null || offerToken.isNullOrBlank()) {
            onBillingStatus("Abonelik ürünü ($productId) Play Console'da yayınlandıktan sonra satın alınabilir")
            return
        }
        val productParams = BillingFlowParams.ProductDetailsParams.newBuilder()
            .setProductDetails(pd)
            .setOfferToken(offerToken)
            .build()
        val flowParams = BillingFlowParams.newBuilder()
            .setProductDetailsParamsList(listOf(productParams))
            .build()
        val res = billingClient.launchBillingFlow(activity, flowParams)
        if (res.responseCode != BillingClient.BillingResponseCode.OK) {
            onBillingStatus("Satın alma başlatılamadı (kod ${res.responseCode})")
        }
    }

    fun restorePurchases() {
        if (!billingClient.isReady) {
            onBillingStatus("Google Play bağlantısı bekleniyor…")
            connect()
            return
        }
        val params = QueryPurchasesParams.newBuilder()
            .setProductType(BillingClient.ProductType.SUBS)
            .build()
        billingClient.queryPurchasesAsync(params) { result, purchases ->
            if (result.responseCode != BillingClient.BillingResponseCode.OK) {
                onBillingStatus("Satın alımlar sorgulanamadı")
                return@queryPurchasesAsync
            }
            val active = purchases.filter { it.purchaseState == Purchase.PurchaseState.PURCHASED }
            if (active.isEmpty()) {
                onBillingStatus("Aktif Google Play aboneliği bulunamadı")
                return@queryPurchasesAsync
            }
            for (p in active) {
                val prod = p.products.firstOrNull() ?: PRODUCT_ID_PRO_MONTHLY
                onPurchaseReadyForVerification(p.purchaseToken, prod, p)
            }
        }
    }

    fun acknowledgeIfNeeded(purchase: Purchase) {
        if (purchase.isAcknowledged) return
        val params = AcknowledgePurchaseParams.newBuilder()
            .setPurchaseToken(purchase.purchaseToken)
            .build()
        billingClient.acknowledgePurchase(params) { }
    }

    override fun onPurchasesUpdated(result: BillingResult, purchases: MutableList<Purchase>?) {
        when (result.responseCode) {
            BillingClient.BillingResponseCode.OK -> {
                purchases.orEmpty()
                    .filter { it.purchaseState == Purchase.PurchaseState.PURCHASED }
                    .forEach { p ->
                        val prod = p.products.firstOrNull() ?: PRODUCT_ID_PRO_MONTHLY
                        onPurchaseReadyForVerification(p.purchaseToken, prod, p)
                    }
            }
            BillingClient.BillingResponseCode.USER_CANCELED -> onBillingStatus("Satın alma iptal edildi")
            else -> onBillingStatus("Google Play hatası (kod ${result.responseCode})")
        }
    }

    fun close() {
        runCatching { billingClient.endConnection() }
    }
}

private enum class AndroidAuthStep { LOGIN, REGISTER }

@Composable
fun HesapScreen(
    settings: FreedomSettings,
    profile: CloudProfile?,
    playPlans: Map<String, PlayPlanUiInfo>,
    busy: Boolean,
    statusMessage: String,
    onLoginEmail: (String, String) -> Unit,
    onRegisterEmail: (String, String) -> Unit,
    onGoogleSignIn: () -> Unit,
    onRefreshAndProvision: () -> Unit,
    onRotateMaxSid: () -> Unit,
    onSubscribePlan: (String) -> Unit,
    onRestorePurchases: () -> Unit,
    onSignOut: () -> Unit,
    onDeleteAccount: () -> Unit,
    onUpdateCloudServer: (String, String) -> Unit,
    onGiftPlan: (String, String, Int) -> Unit = { _, _, _ -> },
    rewardedAds: RewardedAdBridge? = null,
) {
    var showDeleteConfirm by remember { mutableStateOf(false) }
    var showPaymentSoon by remember { mutableStateOf(false) }
    var adStartRequest by remember { mutableIntStateOf(0) }
    var showGiftDialog by remember { mutableStateOf(false) }
    var giftEmail by remember { mutableStateOf("") }
    var giftTier by remember { mutableStateOf("pro") }
    var giftDays by remember { mutableStateOf("30") }
    var showServerConfig by remember { mutableStateOf(false) }
    var apiBaseDraft by remember(settings.cloudApiBase) { mutableStateOf(settings.cloudApiBase) }
    var googleClientDraft by remember(settings.googleWebClientId) { mutableStateOf(settings.googleWebClientId) }

    val scroll = rememberScrollState()
    Box(
        modifier = Modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter,
    ) {
        Column(
            modifier = Modifier
                .widthIn(max = 560.dp)
                .fillMaxSize()
                .verticalScroll(scroll)
                .padding(horizontal = 20.dp, vertical = 18.dp),
        ) {
            Text(
                text = "Freedom Cloud",
                color = FreedomColors.TextPrimary,
                fontSize = 22.sp,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                text = stringResource(R.string.auth_tagline),
                color = FreedomColors.TextSecondary,
                fontSize = 12.5.sp,
            )
            Spacer(Modifier.height(16.dp))

            val signedIn = settings.cloudAccessToken.isNotBlank()
            if (signedIn) {
                val eff = profile ?: CloudProfile(
                    email = settings.cloudEmail,
                    tier = settings.cloudTier,
                    maxDevices = when (settings.cloudTier) {
                        "max" -> 6
                        "pro" -> 4
                        else -> 0
                    },
                )
                val accent = when (eff.tier) {
                    "max" -> VioletAccent
                    "pro" -> FreedomColors.Emerald
                    else -> FreedomColors.Warning
                }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(16.dp))
                        .background(FreedomColors.CardBg)
                        .border(1.dp, accent.copy(alpha = 0.55f), RoundedCornerShape(16.dp))
                        .padding(16.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = eff.email.ifBlank { "Freedom Hesabı" },
                                color = FreedomColors.TextPrimary,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = "${eff.displayPlan} · Cihaz: ${eff.activeDevices}/${eff.maxDevices}",
                                color = accent,
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.Medium,
                            )
                        }
                    }

                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Button(
                            onClick = onRefreshAndProvision,
                            enabled = !busy,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = FreedomColors.Emerald,
                                contentColor = Color(0xFF090B0E),
                            ),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Tüneli Eşitle", fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
                        }
                        if (eff.tier == "max") {
                            Button(
                                onClick = onRotateMaxSid,
                                enabled = !busy,
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = VioletAccent,
                                    contentColor = Color.White,
                                ),
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.weight(1f),
                            ) {
                                Text("SID Yenile", fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
                            }
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Button(
                            onClick = { showGiftDialog = true },
                            enabled = !busy,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = VioletAccent.copy(alpha = 0.22f),
                                contentColor = FreedomColors.TextPrimary,
                            ),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.weight(1f).border(1.dp, VioletAccent.copy(alpha = 0.55f), RoundedCornerShape(10.dp)),
                        ) {
                            Image(
                                painter = painterResource(id = R.drawable.icon_3d_gift),
                                contentDescription = null,
                                contentScale = ContentScale.Fit,
                                modifier = Modifier.size(20.dp),
                            )
                            Spacer(Modifier.width(6.dp))
                            Text("Arkadaşa Hediye", fontWeight = FontWeight.SemiBold, fontSize = 12.sp, maxLines = 1)
                        }
                        Button(
                            onClick = onSignOut,
                            enabled = !busy,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = FreedomColors.Danger.copy(alpha = 0.16f),
                                contentColor = FreedomColors.TextPrimary,
                            ),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.weight(1f).border(1.dp, FreedomColors.Danger.copy(alpha = 0.5f), RoundedCornerShape(10.dp)),
                        ) {
                            Image(
                                painter = painterResource(id = R.drawable.icon_3d_logout),
                                contentDescription = null,
                                contentScale = ContentScale.Fit,
                                modifier = Modifier.size(20.dp),
                            )
                            Spacer(Modifier.width(6.dp))
                            Text("Çıkış Yap", fontWeight = FontWeight.SemiBold, fontSize = 12.sp, maxLines = 1)
                        }
                    }
                    Spacer(Modifier.height(4.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.End,
                    ) {
                        TextButton(onClick = { showDeleteConfirm = true }) {
                            Text("Hesabı Kalıcı Olarak Sil", color = FreedomColors.Danger, fontSize = 11.5.sp)
                        }
                    }
                }
            } else {
                AuthFormCard(
                    busy = busy,
                    statusMessage = "",
                    onGoogleSignIn = onGoogleSignIn,
                    onLoginEmail = onLoginEmail,
                    onRegisterEmail = onRegisterEmail,
                    onContinueAsGuest = null,
                    initialEmail = settings.cloudEmail,
                )
            }

            if (signedIn && rewardedAds != null) {
                RewardedAdCard(
                    bridge = rewardedAds,
                    profile = profile,
                    busy = busy,
                    startRequest = adStartRequest,
                )
            }

            if (statusMessage.isNotBlank()) {
                Spacer(Modifier.height(10.dp))
                Text(
                    text = statusMessage,
                    color = FreedomColors.Warning,
                    fontSize = 12.5.sp,
                )
            }

            Spacer(Modifier.height(20.dp))
            Text(
                text = stringResource(R.string.plans_title).uppercase(),
                color = FreedomColors.TextSecondary,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
            )
            Spacer(Modifier.height(10.dp))

            val proPrice = playPlans[PRODUCT_ID_PRO_MONTHLY]?.formattedPrice ?: PRO_PRICE_LABEL
            val maxPrice = playPlans[PRODUCT_ID_MAX_MONTHLY]?.formattedPrice ?: "179,99 ₺ / ay (€3,49)"

            SubscriptionTierCard(
                title = "Freedom Pro",
                price = proPrice,
                badge = stringResource(R.string.plan_badge_popular),
                accent = FreedomColors.Emerald,
                features = listOf(
                    stringResource(R.string.feat_high_speed),
                    stringResource(R.string.feat_high_security),
                    stringResource(R.string.feat_devices_4),
                    stringResource(R.string.feat_stable),
                    stringResource(R.string.feat_leak),
                ),
                buttonLabel = if (settings.cloudTier == "pro") stringResource(R.string.plan_active) else stringResource(R.string.plan_get_pro),
                enabled = !busy && settings.cloudTier != "pro",
                onSubscribe = {
                    if (PAYMENTS_ENABLED) { onSubscribePlan(PRODUCT_ID_PRO_MONTHLY) } else { showPaymentSoon = true }
                },
            )

            Spacer(Modifier.height(12.dp))

            SubscriptionTierCard(
                title = "Freedom Max",
                price = maxPrice,
                badge = stringResource(R.string.plan_badge_max),
                accent = VioletAccent,
                features = listOf(
                    stringResource(R.string.feat_max_speed),
                    stringResource(R.string.feat_max_security),
                    stringResource(R.string.feat_devices_6),
                    stringResource(R.string.feat_priority),
                    stringResource(R.string.feat_stable),
                    stringResource(R.string.feat_leak),
                ),
                buttonLabel = if (settings.cloudTier == "max") stringResource(R.string.plan_active) else stringResource(R.string.plan_get_max),
                enabled = !busy && settings.cloudTier != "max",
                onSubscribe = {
                    if (PAYMENTS_ENABLED) { onSubscribePlan(PRODUCT_ID_MAX_MONTHLY) } else { showPaymentSoon = true }
                },
            )

            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                if (PAYMENTS_ENABLED) {
                    TextButton(onClick = onRestorePurchases) {
                        Text("Satın Alımları Geri Yükle", color = FreedomColors.TextSecondary, fontSize = 12.5.sp)
                    }
                } else {
                    Spacer(Modifier.width(1.dp))
                }
                TextButton(onClick = { showServerConfig = !showServerConfig }) {
                    Text("Bulut Sunucusu", color = FreedomColors.TextMuted, fontSize = 12.sp)
                }
            }

            if (showServerConfig) {
                LiquidGlassCard(cornerRadius = 14.dp) {
                    OutlinedTextField(
                        value = apiBaseDraft,
                        onValueChange = { apiBaseDraft = it },
                        label = { Text("Bulut API Adresi (freedom.eaquel.blahaj.tr)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = googleClientDraft,
                        onValueChange = { googleClientDraft = it },
                        label = { Text("Google OAuth Web Client ID (opsiyonel)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(8.dp))
                    Button(
                        onClick = {
                            onUpdateCloudServer(apiBaseDraft.trim(), googleClientDraft.trim())
                            showServerConfig = false
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = FreedomColors.Emerald,
                            contentColor = Color(0xFF06090C),
                        ),
                    ) { Text("Kaydet", fontWeight = FontWeight.SemiBold) }
                }
            }

            Spacer(Modifier.height(24.dp))
        }
    }

    if (showPaymentSoon) {
        val signedIn = settings.cloudAccessToken.isNotBlank()
        val canWatch = signedIn && rewardedAds != null
        AlertDialog(
            onDismissRequest = { showPaymentSoon = false },
            containerColor = FreedomColors.CardBg,
            title = { Text("Ödeme sistemi henüz hazır değil", color = FreedomColors.TextPrimary) },
            text = {
                Text(
                    if (canWatch) {
                        "Şimdilik satın alma yapılamıyor. Kısa bir tanıtım videosunu sonuna kadar izleyerek Pro'yu ücretsiz açabilirsin."
                    } else {
                        "Şimdilik satın alma yapılamıyor. Hesabına giriş yaparsan kısa bir video izleyerek Pro'yu ücretsiz açabilirsin."
                    },
                    color = FreedomColors.TextSecondary,
                    fontSize = 13.sp,
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showPaymentSoon = false
                        if (canWatch) adStartRequest += 1
                    },
                ) {
                    Text(
                        if (canWatch) "Video izle" else "Tamam",
                        color = FreedomColors.Emerald,
                        fontWeight = FontWeight.Bold,
                    )
                }
            },
            dismissButton = if (canWatch) {
                {
                    TextButton(onClick = { showPaymentSoon = false }) {
                        Text("Vazgeç", color = FreedomColors.TextSecondary)
                    }
                }
            } else {
                null
            },
        )
    }

    if (showDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            containerColor = FreedomColors.CardBg,
            title = { Text("Hesabı Kalıcı Olarak Sil", color = FreedomColors.TextPrimary) },
            text = {
                Text(
                    "Freedom Cloud hesabınız, oturum anahtarlarınız ve tünel erişiminiz kalıcı olarak silinecektir. Google Play aboneliğinizi Play Store → Abonelikler ekranından ayrıca iptal etmeyi unutmayın.",
                    color = FreedomColors.TextSecondary,
                    fontSize = 13.sp,
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showDeleteConfirm = false
                        onDeleteAccount()
                    },
                ) { Text("Sil", color = FreedomColors.Danger, fontWeight = FontWeight.Bold) }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteConfirm = false }) {
                    Text("Vazgeç", color = FreedomColors.TextSecondary)
                }
            },
        )
    }

    if (showGiftDialog) {
        val canGrantDirectly = settings.showsAdmin
        AlertDialog(
            onDismissRequest = { showGiftDialog = false },
            containerColor = FreedomColors.CardBg,
            title = {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Image(
                        painter = painterResource(id = R.drawable.icon_3d_gift),
                        contentDescription = null,
                        contentScale = ContentScale.Fit,
                        modifier = Modifier.size(26.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("Arkadaşa Abonelik Ver", color = FreedomColors.TextPrimary, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                }
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (canGrantDirectly) {
                        Text(
                            "Arkadaşının kayıtlı e-postasını gir, anında Freedom Pro veya Max tanımla:",
                            color = FreedomColors.TextSecondary,
                            fontSize = 12.5.sp,
                        )
                        OutlinedTextField(
                            value = giftEmail,
                            onValueChange = { giftEmail = it },
                            label = { Text("Arkadaşın E-postası") },
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            listOf("pro" to "Freedom Pro", "max" to "Freedom Max").forEach { (id, lbl) ->
                                val sel = giftTier == id
                                val c = if (id == "max") VioletAccent else FreedomColors.Emerald
                                Box(
                                    modifier = Modifier
                                        .weight(1f)
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(if (sel) c.copy(alpha = 0.24f) else Color.Transparent)
                                        .border(1.dp, if (sel) c else FreedomColors.Border, RoundedCornerShape(10.dp))
                                        .clickable { giftTier = id }
                                        .padding(vertical = 8.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text(lbl, color = if (sel) c else FreedomColors.TextSecondary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                        OutlinedTextField(
                            value = giftDays,
                            onValueChange = { giftDays = it.filter { ch -> ch.isDigit() } },
                            label = { Text("Süre (Gün)") },
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } else {
                        Text(
                            "Arkadaşlarına Freedom Pro / Max hediye etmek için admin hesabı (eaquelxonline@gmail.com) üzerinden e-postalarına anında plan tanımlayabilirsin.",
                            color = FreedomColors.TextSecondary,
                            fontSize = 13.sp,
                        )
                    }
                }
            },
            confirmButton = {
                if (canGrantDirectly) {
                    TextButton(
                        onClick = {
                            val d = giftDays.toIntOrNull()?.coerceIn(1, 3650) ?: 30
                            if (giftEmail.contains("@")) {
                                onGiftPlan(giftEmail.trim(), giftTier, d)
                                showGiftDialog = false
                                giftEmail = ""
                            }
                        },
                    ) { Text("Abonelik Ver", color = FreedomColors.Emerald, fontWeight = FontWeight.Bold) }
                } else {
                    TextButton(onClick = { showGiftDialog = false }) {
                        Text("Tamam", color = FreedomColors.Emerald)
                    }
                }
            },
            dismissButton = {
                if (canGrantDirectly) {
                    TextButton(onClick = { showGiftDialog = false }) {
                        Text("Vazgeç", color = FreedomColors.TextSecondary)
                    }
                }
            },
        )
    }
}

@Composable
private fun SubscriptionTierCard(
    title: String,
    price: String,
    badge: String,
    accent: Color,
    features: List<String>,
    buttonLabel: String,
    enabled: Boolean,
    onSubscribe: () -> Unit,
) {
    LiquidGlassCard(accentBorder = accent.copy(alpha = 0.58f), cornerRadius = 18.dp) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(title, color = accent, fontSize = 17.sp, fontWeight = FontWeight.Bold)
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .background(accent.copy(alpha = 0.16f))
                    .padding(horizontal = 8.dp, vertical = 3.dp),
            ) {
                Text(badge, color = accent, fontSize = 10.sp, fontWeight = FontWeight.Bold)
            }
        }
        Spacer(Modifier.height(4.dp))
        Text(price, color = FreedomColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(10.dp))
        for (f in features) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.padding(vertical = 2.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(6.dp)
                        .clip(CircleShape)
                        .background(accent),
                )
                Spacer(Modifier.width(8.dp))
                Text(f, color = FreedomColors.TextSecondary, fontSize = 12.5.sp)
            }
        }
        Spacer(Modifier.height(12.dp))
        Button(
            onClick = onSubscribe,
            enabled = enabled,
            colors = ButtonDefaults.buttonColors(
                containerColor = accent,
                contentColor = if (accent == FreedomColors.Emerald) Color(0xFF06090C) else Color.White,
            ),
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier.fillMaxWidth().height(44.dp),
        ) {
            Text(buttonLabel, fontWeight = FontWeight.SemiBold, fontSize = 13.5.sp)
        }
    }
}

// ==================================================================================
// EMERALD-OBSIDIAN LIQUID GLASS DESIGN SYSTEM
// ==================================================================================

@Composable
fun LiquidGlassBackground(
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    val palette = FreedomUi.palette
    Box(
        modifier = modifier
            .fillMaxSize()
            .background(palette.bg),
    ) {
        if (palette.isDark) {
            // A faint texture in the dark theme only; the light theme stays flat.
            Image(
                painter = painterResource(id = R.drawable.bg_obsidian_glass),
                contentDescription = null,
                contentScale = ContentScale.Crop,
                alpha = 0.10f,
                modifier = Modifier.fillMaxSize(),
            )
        }
        content()
    }
}

@Composable
fun LiquidGlassCard(
    modifier: Modifier = Modifier,
    accentBorder: Color? = null,
    cornerRadius: Dp = 18.dp,
    padding: Dp = 16.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    val shape = RoundedCornerShape(cornerRadius)
    val borderBrush = if (accentBorder != null) {
        Brush.verticalGradient(listOf(accentBorder, accentBorder.copy(alpha = 0.25f)))
    } else {
        Brush.verticalGradient(listOf(GlassBorderTop, GlassBorderBottom))
    }
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .background(Brush.verticalGradient(listOf(GlassCardTop, GlassCardBottom)))
            .border(1.dp, borderBrush, shape)
            .padding(padding),
        content = content,
    )
}

@Composable
fun LiveAnnouncementBanner(status: SystemStatusInfo) {
    if (!status.announcementEnabled) return
    if (status.announcementTitle.isBlank() && status.announcementBody.isBlank()) return
    val accent = when (status.announcementLevel) {
        "critical" -> FreedomColors.Danger
        "warning" -> FreedomColors.Warning
        else -> FreedomColors.Emerald
    }
    LiquidGlassCard(
        accentBorder = accent.copy(alpha = 0.7f),
        cornerRadius = 14.dp,
        padding = 12.dp,
        modifier = Modifier.padding(horizontal = 18.dp, vertical = 6.dp),
    ) {
        if (status.announcementTitle.isNotBlank()) {
            Text(
                text = status.announcementTitle,
                color = accent,
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold,
            )
        }
        if (status.announcementBody.isNotBlank()) {
            Spacer(Modifier.height(2.dp))
            Text(
                text = status.announcementBody,
                color = FreedomColors.TextPrimary,
                fontSize = 12.sp,
            )
        }
    }
}

@Composable
fun MaintenanceOverlayScreen(
    message: String,
    onRetry: () -> Unit,
    onSwitchToDirectDpi: () -> Unit,
) {
    LiquidGlassBackground {
        Box(
            modifier = Modifier.fillMaxSize().padding(24.dp),
            contentAlignment = Alignment.Center,
        ) {
            LiquidGlassCard(
                accentBorder = FreedomColors.Warning.copy(alpha = 0.75f),
                cornerRadius = 24.dp,
                padding = 22.dp,
                modifier = Modifier.widthIn(max = 440.dp),
            ) {
                Image(
                    painter = painterResource(id = R.drawable.maintenance_glass_banner),
                    contentDescription = null,
                    contentScale = ContentScale.Crop,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(156.dp)
                        .clip(RoundedCornerShape(16.dp)),
                )
                Spacer(Modifier.height(16.dp))
                Text(
                    text = "Sunucu Bakım Modunda",
                    color = FreedomColors.Warning,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = message.ifBlank { "Freedom Cloud sunucuları planlı bakımdadır. Kısa süre sonra yeniden açılacaktır." },
                    color = FreedomColors.TextSecondary,
                    fontSize = 13.5.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(18.dp))
                Button(
                    onClick = onRetry,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = FreedomColors.Emerald,
                        contentColor = Color(0xFF06090C),
                    ),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth().height(46.dp),
                ) {
                    Text("Durumu Yenile", fontWeight = FontWeight.SemiBold)
                }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = onSwitchToDirectDpi,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth().height(44.dp),
                ) {
                    Text(stringResource(R.string.maint_continue_free), color = FreedomColors.TextPrimary, fontSize = 13.sp)
                }
            }
        }
    }
}

@Composable
fun AuthGateScreen(
    busy: Boolean,
    statusMessage: String,
    onGoogleSignIn: () -> Unit,
    onLoginEmail: (String, String) -> Unit,
    onRegisterEmail: (String, String) -> Unit,
    onContinueAsGuest: () -> Unit,
) {
    LiquidGlassBackground {
        BoxWithConstraints(
            modifier = Modifier.fillMaxSize(),
            contentAlignment = Alignment.Center,
        ) {
            val isWide = maxWidth >= 600.dp
            val scroll = rememberScrollState()
            if (isWide) {
                // Foldable / Tablet unfolded 2-column proportional layout
                Row(
                    modifier = Modifier
                        .widthIn(max = 900.dp)
                        .fillMaxSize()
                        .padding(horizontal = 28.dp, vertical = 18.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(28.dp),
                ) {
                    Column(
                        modifier = Modifier.weight(0.42f),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Image(
                            painter = painterResource(id = R.drawable.hero_orb_connected),
                            contentDescription = null,
                            contentScale = ContentScale.Fit,
                            modifier = Modifier.size(116.dp),
                        )
                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = "Freedom Network",
                            color = FreedomColors.TextPrimary,
                            fontSize = 26.sp,
                            fontWeight = FontWeight.Bold,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = stringResource(R.string.auth_tagline),
                            color = FreedomColors.TextSecondary,
                            fontSize = 13.sp,
                            textAlign = TextAlign.Center,
                        )
                    }
                    Column(
                        modifier = Modifier
                            .weight(0.58f)
                            .verticalScroll(scroll),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        AuthFormCard(
                            busy = busy,
                            statusMessage = statusMessage,
                            onGoogleSignIn = onGoogleSignIn,
                            onLoginEmail = onLoginEmail,
                            onRegisterEmail = onRegisterEmail,
                            onContinueAsGuest = onContinueAsGuest,
                            initialEmail = "",
                        )
                    }
                }
            } else {
                // Single-screen compact phone layout (fits Login & Register on 1 page without scrolling)
                Column(
                    modifier = Modifier
                        .widthIn(max = 440.dp)
                        .fillMaxSize()
                        .verticalScroll(scroll)
                        .padding(horizontal = 18.dp, vertical = 10.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center,
                ) {
                    Image(
                        painter = painterResource(id = R.drawable.hero_orb_connected),
                        contentDescription = null,
                        contentScale = ContentScale.Fit,
                        modifier = Modifier.size(62.dp),
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Freedom Network",
                        color = FreedomColors.TextPrimary,
                        fontSize = 21.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = stringResource(R.string.auth_tagline),
                        color = FreedomColors.TextSecondary,
                        fontSize = 11.5.sp,
                        textAlign = TextAlign.Center,
                    )
                    Spacer(Modifier.height(10.dp))
                    AuthFormCard(
                        busy = busy,
                        statusMessage = statusMessage,
                        onGoogleSignIn = onGoogleSignIn,
                        onLoginEmail = onLoginEmail,
                        onRegisterEmail = onRegisterEmail,
                        onContinueAsGuest = onContinueAsGuest,
                        initialEmail = "",
                    )
                }
            }
        }
    }
}

/** 3D Liquid Glass Google "G" emblem (transparent background). */
@Composable
fun GoogleGIcon(modifier: Modifier = Modifier) {
    Image(
        painter = painterResource(id = R.drawable.icon_3d_google),
        contentDescription = null,
        contentScale = ContentScale.Fit,
        modifier = modifier.size(22.dp),
    )
}

private fun passwordRuleResults(pw: String): List<Boolean> = listOf(
    pw.length >= 8,
    pw.any { it.isUpperCase() },
    pw.any { it.isLowerCase() },
    pw.any { it.isDigit() },
    pw.any { !it.isLetterOrDigit() && !it.isWhitespace() },
)

/** Compact 2-column password strength bar + live checkmark suggestions so Register fits on 1 page. */
@Composable
private fun PasswordStrengthPanel(password: String) {
    val results = passwordRuleResults(password)
    val met = results.count { it }
    val (levelColor, levelLabel) = when {
        password.isEmpty() -> FreedomColors.TextMuted to stringResource(R.string.pw_not_strong)
        met <= 2 -> FreedomColors.Danger to stringResource(R.string.pw_not_strong)
        met <= 4 -> FreedomColors.Warning to stringResource(R.string.pw_medium)
        else -> FreedomColors.Emerald to stringResource(R.string.pw_strong)
    }
    Column(modifier = Modifier.fillMaxWidth().padding(top = 6.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(modifier = Modifier.weight(1f), horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                for (i in 0 until 5) {
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .height(4.dp)
                            .clip(RoundedCornerShape(2.dp))
                            .background(if (i < met && password.isNotEmpty()) levelColor else FreedomColors.Border),
                    )
                }
            }
            Spacer(Modifier.width(8.dp))
            Text(levelLabel, color = levelColor, fontSize = 11.sp, fontWeight = FontWeight.Bold)
        }
        Spacer(Modifier.height(4.dp))
        Text(
            stringResource(R.string.pw_hint_title),
            color = FreedomColors.TextMuted,
            fontSize = 10.sp,
        )
        val labels = listOf(
            stringResource(R.string.pw_rule_len),
            stringResource(R.string.pw_rule_upper),
            stringResource(R.string.pw_rule_lower),
            stringResource(R.string.pw_rule_digit),
            stringResource(R.string.pw_rule_special),
        )
        // Compact 2-column grid (3 rows total)
        for (rowIdx in 0 until 3) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(top = 1.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                for (col in 0 until 2) {
                    val idx = rowIdx * 2 + col
                    if (idx < labels.size) {
                        val ok = results[idx]
                        Row(
                            modifier = Modifier.weight(1f),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = if (ok) "✓" else "○",
                                color = if (ok) FreedomColors.Emerald else FreedomColors.TextMuted,
                                fontSize = 10.5.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.width(13.dp),
                            )
                            Text(
                                text = labels[idx],
                                color = if (ok) FreedomColors.Emerald else FreedomColors.TextSecondary,
                                fontSize = 10.sp,
                                maxLines = 1,
                            )
                        }
                    } else {
                        Spacer(Modifier.weight(1f))
                    }
                }
            }
        }
    }
}

/**
 * Shared sign-in card:
 * - Background-free 3D icons (Google, Login, Register, Email, Lock, Eye visibility toggle)
 * - Compact 1-page proportions
 * - Terms & Privacy pinned at the VERY BOTTOM; when unchecked and user taps an action,
 *   no error banner is shown — instead the checkbox emits a vivid animated glow halo!
 */
@Composable
private fun AuthFormCard(
    busy: Boolean,
    statusMessage: String,
    onGoogleSignIn: () -> Unit,
    onLoginEmail: (String, String) -> Unit,
    onRegisterEmail: (String, String) -> Unit,
    onContinueAsGuest: (() -> Unit)?,
    initialEmail: String,
) {
    var step by remember { mutableStateOf(AndroidAuthStep.LOGIN) }
    var email by remember { mutableStateOf(initialEmail) }
    var password by remember { mutableStateOf("") }
    var passwordVisible by remember { mutableStateOf(false) }
    var termsAccepted by remember { mutableStateOf(false) }
    var termsGlow by remember { mutableStateOf(false) }
    var showTermsDialog by remember { mutableStateOf(false) }
    var showPrivacyDialog by remember { mutableStateOf(false) }

    val termsA11y = stringResource(R.string.auth_terms_required)
    val glowAnim = rememberInfiniteTransition(label = "termsGlow")
    val glowPulse by glowAnim.animateFloat(
        initialValue = 0.35f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 650),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "termsGlowAlpha",
    )

    fun guarded(action: () -> Unit) {
        if (termsAccepted) {
            termsGlow = false
            action()
        } else {
            termsGlow = true
        }
    }

    LiquidGlassCard(cornerRadius = 20.dp, padding = 14.dp) {
        Button(
            onClick = { guarded(onGoogleSignIn) },
            enabled = !busy,
            colors = ButtonDefaults.buttonColors(
                containerColor = Color(0xFFF3F6F8),
                contentColor = Color(0xFF0A0F14),
            ),
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier.fillMaxWidth().height(42.dp),
        ) {
            GoogleGIcon()
            Spacer(Modifier.width(8.dp))
            Text(stringResource(R.string.auth_google), fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
        }

        Spacer(Modifier.height(8.dp))
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            HorizontalDivider(modifier = Modifier.weight(1f), color = FreedomColors.Border)
            Text("  " + stringResource(R.string.auth_or_email) + "  ", color = FreedomColors.TextMuted, fontSize = 10.5.sp)
            HorizontalDivider(modifier = Modifier.weight(1f), color = FreedomColors.Border)
        }
        Spacer(Modifier.height(8.dp))

        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val tabs = listOf(
                Triple(AndroidAuthStep.LOGIN, stringResource(R.string.auth_tab_login), FreedomColors.Emerald),
                Triple(AndroidAuthStep.REGISTER, stringResource(R.string.auth_tab_register), VioletAccent),
            )
            for ((m, lbl, tint) in tabs) {
                val active = step == m
                val iconRes = if (m == AndroidAuthStep.LOGIN) R.drawable.icon_3d_login else R.drawable.icon_3d_register
                Row(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(11.dp))
                        .background(if (active) tint.copy(alpha = 0.22f) else Color.Transparent)
                        .border(1.dp, if (active) tint else FreedomColors.Border, RoundedCornerShape(11.dp))
                        .clickable { step = m }
                        .padding(vertical = 7.dp, horizontal = 6.dp),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Image(
                        painter = painterResource(id = iconRes),
                        contentDescription = null,
                        contentScale = ContentScale.Fit,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = lbl,
                        color = if (active) tint else FreedomColors.TextSecondary,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }

        Spacer(Modifier.height(8.dp))
        val fieldColors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = FreedomColors.Emerald,
            unfocusedBorderColor = FreedomColors.Border,
            focusedTextColor = FreedomColors.TextPrimary,
            unfocusedTextColor = FreedomColors.TextPrimary,
        )
        OutlinedTextField(
            value = email,
            onValueChange = { email = it },
            label = { Text(stringResource(R.string.auth_email), fontSize = 12.sp) },
            leadingIcon = {
                Image(
                    painter = painterResource(id = R.drawable.icon_3d_email),
                    contentDescription = null,
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.size(22.dp),
                )
            },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
            colors = fieldColors,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(6.dp))
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text(stringResource(R.string.auth_password), fontSize = 12.sp) },
            leadingIcon = {
                Image(
                    painter = painterResource(id = R.drawable.icon_3d_lock),
                    contentDescription = null,
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.size(22.dp),
                )
            },
            trailingIcon = {
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .clip(CircleShape)
                        .clickable { passwordVisible = !passwordVisible },
                    contentAlignment = Alignment.Center,
                ) {
                    Image(
                        painter = painterResource(id = R.drawable.icon_3d_eye),
                        contentDescription = null,
                        contentScale = ContentScale.Fit,
                        alpha = if (passwordVisible) 1f else 0.45f,
                        modifier = Modifier.size(22.dp),
                    )
                }
            },
            singleLine = true,
            visualTransformation = if (passwordVisible) VisualTransformation.None else PasswordVisualTransformation(),
            colors = fieldColors,
            modifier = Modifier.fillMaxWidth(),
        )
        if (step == AndroidAuthStep.REGISTER) {
            PasswordStrengthPanel(password)
        }

        Spacer(Modifier.height(10.dp))
        val isRegister = step == AndroidAuthStep.REGISTER
        Button(
            onClick = {
                guarded {
                    if (isRegister) onRegisterEmail(email, password) else onLoginEmail(email, password)
                }
            },
            enabled = !busy && email.contains("@") && password.length >= 8,
            colors = ButtonDefaults.buttonColors(
                containerColor = if (isRegister) VioletAccent else FreedomColors.Emerald,
                contentColor = if (isRegister) Color.White else Color(0xFF06090C),
            ),
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier.fillMaxWidth().height(42.dp),
        ) {
            Text(
                text = stringResource(if (isRegister) R.string.auth_register_btn else R.string.auth_login_btn),
                fontWeight = FontWeight.Bold,
                fontSize = 13.5.sp,
            )
        }
        if (statusMessage.isNotBlank()) {
            Spacer(Modifier.height(4.dp))
            Text(statusMessage, color = FreedomColors.Warning, fontSize = 11.5.sp)
        }
        if (onContinueAsGuest != null) {
            Spacer(Modifier.height(7.dp))
            OutlinedButton(
                onClick = { guarded(onContinueAsGuest) },
                enabled = !busy,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth().height(38.dp),
            ) {
                Text(
                    text = stringResource(R.string.auth_guest),
                    color = FreedomColors.TextPrimary,
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.Medium,
                )
            }
        }
    }

    // Terms & Privacy pinned at the VERY BOTTOM — animated glow around checkbox if unticked!
    Spacer(Modifier.height(8.dp))
    val glowActive = termsGlow && !termsAccepted
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(
                if (glowActive) FreedomColors.Emerald.copy(alpha = 0.14f * glowPulse) else Color.Transparent,
            )
            .border(
                width = if (glowActive) 1.5.dp else 0.dp,
                color = if (glowActive) FreedomColors.Emerald.copy(alpha = glowPulse) else Color.Transparent,
                shape = RoundedCornerShape(12.dp),
            )
            .padding(horizontal = 6.dp, vertical = 2.dp),
    ) {
        Box(
            modifier = Modifier
                .size(36.dp)
                .clip(CircleShape)
                .background(
                    if (glowActive) FreedomColors.Emerald.copy(alpha = 0.32f * glowPulse) else Color.Transparent,
                )
                .border(
                    width = if (glowActive) 2.dp else 0.dp,
                    color = if (glowActive) FreedomColors.Emerald.copy(alpha = glowPulse) else Color.Transparent,
                    shape = CircleShape,
                )
                .semantics { contentDescription = termsA11y },
            contentAlignment = Alignment.Center,
        ) {
            Checkbox(
                checked = termsAccepted,
                onCheckedChange = {
                    termsAccepted = it
                    if (it) termsGlow = false
                },
                colors = CheckboxDefaults.colors(
                    checkedColor = FreedomColors.Emerald,
                    uncheckedColor = if (glowActive) FreedomColors.Emerald else FreedomColors.TextMuted,
                    checkmarkColor = Color(0xFF06090C),
                ),
            )
        }
        Spacer(Modifier.width(4.dp))
        Column {
            Text(
                text = stringResource(R.string.auth_terms_label),
                color = if (glowActive) FreedomColors.Emerald else FreedomColors.TextSecondary,
                fontSize = 11.sp,
                fontWeight = if (glowActive) FontWeight.SemiBold else FontWeight.Normal,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = stringResource(R.string.auth_terms_link),
                    color = FreedomColors.Emerald,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.clickable { showTermsDialog = true },
                )
                Text(
                    text = stringResource(R.string.auth_privacy_link),
                    color = FreedomColors.Emerald,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.clickable { showPrivacyDialog = true },
                )
            }
        }
    }

    if (showTermsDialog) {
        AlertDialog(
            onDismissRequest = { showTermsDialog = false },
            containerColor = FreedomColors.CardBg,
            title = { Text(stringResource(R.string.auth_terms_link), color = FreedomColors.TextPrimary) },
            text = { Text(stringResource(R.string.auth_terms_body), color = FreedomColors.TextSecondary, fontSize = 13.sp) },
            confirmButton = {
                TextButton(onClick = { showTermsDialog = false }) {
                    Text(stringResource(R.string.auth_ok), color = FreedomColors.Emerald)
                }
            },
        )
    }
    if (showPrivacyDialog) {
        AlertDialog(
            onDismissRequest = { showPrivacyDialog = false },
            containerColor = FreedomColors.CardBg,
            title = { Text(stringResource(R.string.auth_privacy_link), color = FreedomColors.TextPrimary) },
            text = { Text(stringResource(R.string.auth_privacy_body), color = FreedomColors.TextSecondary, fontSize = 13.sp) },
            confirmButton = {
                TextButton(onClick = { showPrivacyDialog = false }) {
                    Text(stringResource(R.string.auth_ok), color = FreedomColors.Emerald)
                }
            },
        )
    }
}

@Composable
fun AdminPanelScreen(
    stats: AdminStatsInfo?,
    users: List<CloudProfile>,
    busy: Boolean,
    statusMessage: String,
    onRefresh: (String) -> Unit,
    onToggleAdmin: (String, Boolean) -> Unit,
    onToggleBan: (String, Boolean, String) -> Unit,
    onGrantPlan: (String, String, Int) -> Unit,
    onSaveMaintenance: (Boolean, String) -> Unit,
    onSaveAnnouncement: (Boolean, String, String, String) -> Unit,
) {
    var search by remember { mutableStateOf("") }
    var banReason by remember { mutableStateOf("Kullanım koşulları ihlali") }
    var maintEnabled by remember(stats?.maintenanceEnabled) { mutableStateOf(stats?.maintenanceEnabled ?: false) }
    var maintMsg by remember(stats?.maintenanceMessage) {
        mutableStateOf(
            stats?.maintenanceMessage?.ifBlank { "Sunucu planlı bakımdadır. Kısa süre sonra yeniden açılacaktır." }
                ?: "Sunucu planlı bakımdadır. Kısa süre sonra yeniden açılacaktır.",
        )
    }
    var annEnabled by remember(stats?.announcementEnabled) { mutableStateOf(stats?.announcementEnabled ?: false) }
    var annTitle by remember(stats?.announcementTitle) { mutableStateOf(stats?.announcementTitle.orEmpty()) }
    var annBody by remember(stats?.announcementBody) { mutableStateOf(stats?.announcementBody.orEmpty()) }
    var annLevel by remember(stats?.announcementLevel) { mutableStateOf(stats?.announcementLevel?.ifBlank { "info" } ?: "info") }

    val scroll = rememberScrollState()
    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        Column(
            modifier = Modifier
                .widthIn(max = 580.dp)
                .fillMaxSize()
                .verticalScroll(scroll)
                .padding(horizontal = 18.dp, vertical = 16.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column {
                    Text(
                        text = "Yönetici Paneli",
                        color = VioletAccent,
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = "Canlı Sunucu Kontrolü · Freedom Cloud",
                        color = FreedomColors.TextSecondary,
                        fontSize = 12.sp,
                    )
                }
                Button(
                    onClick = { onRefresh(search) },
                    enabled = !busy,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = FreedomColors.Emerald,
                        contentColor = Color(0xFF06090C),
                    ),
                    shape = RoundedCornerShape(10.dp),
                ) {
                    Text("Yenile", fontWeight = FontWeight.Bold, fontSize = 12.5.sp)
                }
            }

            if (statusMessage.isNotBlank()) {
                Spacer(Modifier.height(8.dp))
                Text(statusMessage, color = FreedomColors.Emerald, fontSize = 12.5.sp)
            }

            Spacer(Modifier.height(14.dp))
            if (stats != null) {
                LiquidGlassCard(accentBorder = VioletAccent.copy(alpha = 0.55f)) {
                    Text("CANLI SUNUCU İSTATİSTİKLERİ", color = VioletAccent, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(8.dp))
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        AdminStatPill("Üye", "${stats.totalUsers}", FreedomColors.TextPrimary)
                        AdminStatPill("Pro / Max", "${stats.proUsers} / ${stats.maxUsers}", FreedomColors.Emerald)
                        AdminStatPill("Aktif", "${stats.activeSessions}", VioletAccent)
                        AdminStatPill("RAM", "${stats.memoryRssMb} MB", FreedomColors.Warning)
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "Trojan-Stealth: ${stats.trojanStealthSessions} oturum · ${stats.trojanDecoyServed} decoy · Admin: ${stats.adminUsers} · Banlı: ${stats.bannedUsers}",
                        color = FreedomColors.TextSecondary,
                        fontSize = 11.5.sp,
                    )
                }
                Spacer(Modifier.height(12.dp))
            }

            // Maintenance Mode Card
            LiquidGlassCard(accentBorder = FreedomColors.Warning.copy(alpha = 0.5f)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Sunucu Bakım Modu", color = FreedomColors.Warning, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                    Switch(
                        checked = maintEnabled,
                        onCheckedChange = { maintEnabled = it },
                        colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = FreedomColors.Warning),
                    )
                }
                OutlinedTextField(
                    value = maintMsg,
                    onValueChange = { maintMsg = it },
                    label = { Text("Bakım mesajı") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = { onSaveMaintenance(maintEnabled, maintMsg) },
                    enabled = !busy,
                    colors = ButtonDefaults.buttonColors(containerColor = FreedomColors.Warning, contentColor = Color(0xFF06090C)),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Bakım Durumunu Kaydet", fontWeight = FontWeight.Bold)
                }
            }

            Spacer(Modifier.height(12.dp))

            // Live Announcement Card
            LiquidGlassCard(accentBorder = FreedomColors.Emerald.copy(alpha = 0.5f)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Canlı Duyuru Yayını", color = FreedomColors.Emerald, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                    Switch(
                        checked = annEnabled,
                        onCheckedChange = { annEnabled = it },
                        colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = FreedomColors.Emerald),
                    )
                }
                OutlinedTextField(
                    value = annTitle,
                    onValueChange = { annTitle = it },
                    label = { Text("Duyuru başlığı") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(6.dp))
                OutlinedTextField(
                    value = annBody,
                    onValueChange = { annBody = it },
                    label = { Text("Duyuru metni") },
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                    for (lvl in listOf("info", "warning", "critical")) {
                        val active = annLevel == lvl
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (active) FreedomColors.Emerald.copy(alpha = 0.22f) else Color.Transparent)
                                .border(1.dp, if (active) FreedomColors.Emerald else FreedomColors.Border, RoundedCornerShape(8.dp))
                                .clickable { annLevel = lvl }
                                .padding(vertical = 6.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(lvl, color = if (active) FreedomColors.Emerald else FreedomColors.TextSecondary, fontSize = 12.sp)
                        }
                    }
                }
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = { onSaveAnnouncement(annEnabled, annTitle, annBody, annLevel) },
                    enabled = !busy,
                    colors = ButtonDefaults.buttonColors(containerColor = FreedomColors.Emerald, contentColor = Color(0xFF06090C)),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Duyuruyu Yayınla", fontWeight = FontWeight.Bold)
                }
            }

            Spacer(Modifier.height(12.dp))

            // User Management Card
            LiquidGlassCard {
                Text("KULLANICI YÖNETİMİ", color = FreedomColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedTextField(
                        value = search,
                        onValueChange = { search = it },
                        label = { Text("E-posta ara") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        onClick = { onRefresh(search) },
                        colors = ButtonDefaults.buttonColors(containerColor = FreedomColors.Emerald, contentColor = Color(0xFF06090C)),
                    ) { Text("Ara", fontWeight = FontWeight.Bold) }
                }
                Spacer(Modifier.height(6.dp))
                OutlinedTextField(
                    value = banReason,
                    onValueChange = { banReason = it },
                    label = { Text("Ban nedeni") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                for (u in users) {
                    HorizontalDivider(color = FreedomColors.Border)
                    Spacer(Modifier.height(8.dp))
                    val tag = when {
                        u.isSuperadmin -> "SUPERADMIN"
                        u.isAdmin -> "ADMIN"
                        else -> u.tier.uppercase()
                    }
                    Text(
                        text = "${u.email}  [$tag]${if (u.banned) " · BANLI" else ""}",
                        color = if (u.banned) FreedomColors.Danger else if (u.isAdmin) VioletAccent else FreedomColors.TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 13.sp,
                    )
                    if (!u.isSuperadmin) {
                        Spacer(Modifier.height(6.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            TextButton(onClick = { onGrantPlan(u.email, "pro", 30) }) {
                                Text("+Pro", color = FreedomColors.Emerald, fontSize = 11.5.sp)
                            }
                            TextButton(onClick = { onGrantPlan(u.email, "max", 30) }) {
                                Text("+Max", color = VioletAccent, fontSize = 11.5.sp)
                            }
                            TextButton(onClick = { onToggleAdmin(u.email, !u.isAdmin) }) {
                                Text(if (u.isAdmin) "Admin Al" else "Admin Yap", color = FreedomColors.Warning, fontSize = 11.5.sp)
                            }
                            TextButton(onClick = { onToggleBan(u.email, !u.banned, banReason) }) {
                                Text(
                                    if (u.banned) "Affet" else "Banla",
                                    color = if (u.banned) FreedomColors.Emerald else FreedomColors.Danger,
                                    fontSize = 11.5.sp,
                                )
                            }
                        }
                    }
                }
            }
            Spacer(Modifier.height(28.dp))
        }
    }
}

@Composable
private fun AdminStatPill(label: String, value: String, color: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, color = color, fontWeight = FontWeight.Bold, fontSize = 16.sp)
        Text(label, color = FreedomColors.TextMuted, fontSize = 11.sp)
    }
}
