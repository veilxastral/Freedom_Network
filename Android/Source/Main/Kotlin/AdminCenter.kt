// Freedom Network — owner's admin centre (Android).
//
// Visible only to the panel owner. Every call goes through AccountBridge.cloudGet/cloudPost,
// which adds the signed-in session and refreshes it once when it has expired. The texts are
// Turkish only on purpose: the one person who sees this screen reads Turkish.

package com.freedom.network

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLEncoder

private enum class AdminSection(val label: String) {
    OVERVIEW("Genel bakış"),
    USERS("Kullanıcılar"),
    APP("Uygulama"),
    ADS("Reklamlar"),
    NOTICE("Duyuru ve bakım"),
}

@Composable
private fun adminFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedTextColor = FreedomUi.palette.text,
    unfocusedTextColor = FreedomUi.palette.text,
    focusedBorderColor = FreedomUi.palette.text2,
    unfocusedBorderColor = FreedomUi.palette.line,
    focusedLabelColor = FreedomUi.palette.text2,
    unfocusedLabelColor = FreedomUi.palette.text3,
    cursorColor = FreedomUi.palette.text,
)

@Composable
private fun AdminField(
    label: String,
    value: String,
    onChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    singleLine: Boolean = true,
    number: Boolean = false,
    minLines: Int = 1,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = singleLine,
        minLines = minLines,
        keyboardOptions = if (number) KeyboardOptions(keyboardType = KeyboardType.Number) else KeyboardOptions.Default,
        colors = adminFieldColors(),
        shape = RoundedCornerShape(14.dp),
        modifier = modifier.fillMaxWidth(),
    )
}

private fun JSONObject.str(name: String): String = if (isNull(name)) "" else optString(name, "")

private fun adminDate(secs: Long): String =
    if (secs <= 0L) "—" else java.text.DateFormat.getDateTimeInstance(
        java.text.DateFormat.MEDIUM,
        java.text.DateFormat.SHORT,
    ).format(java.util.Date(secs * 1000L))

private fun uptimeText(secs: Long): String {
    val d = secs / 86_400
    val h = (secs % 86_400) / 3600
    val m = (secs % 3600) / 60
    return when {
        d > 0 -> "$d gün $h sa"
        h > 0 -> "$h sa $m dk"
        else -> "$m dk"
    }
}

private fun tierLabel(u: JSONObject): String = when {
    u.optBoolean("is_superadmin") -> "Sahip"
    u.str("tier") == "max" -> "Max"
    u.str("tier") == "pro" -> "Pro"
    else -> "Ücretsiz"
}

/** The owner's admin centre: dashboard, users, app rules, ads, announcement and maintenance. */
@Composable
internal fun AdminCenterScreen(
    account: AccountBridge?,
    selfEmail: String,
    onNotice: (String) -> Unit,
) {
    val p = FreedomUi.palette
    var section by rememberSaveable { mutableStateOf(AdminSection.OVERVIEW) }
    var overview by remember { mutableStateOf<JSONObject?>(null) }
    var loadError by remember { mutableStateOf<String?>(null) }
    var reload by remember { mutableIntStateOf(0) }
    var openUserId by rememberSaveable { mutableStateOf(0L) }

    LaunchedEffect(account, reload) {
        if (account == null) return@LaunchedEffect
        account.cloudGet("/v1/admin/overview")
            .onSuccess {
                overview = it
                loadError = null
            }
            .onFailure { loadError = it.message ?: "Sunucuya ulaşılamadı" }
    }
    // The dashboard keeps itself fresh while it is open.
    LaunchedEffect(account, section) {
        if (account == null || section != AdminSection.OVERVIEW) return@LaunchedEffect
        while (true) {
            delay(30_000)
            account.cloudGet("/v1/admin/overview").onSuccess { overview = it }
        }
    }

    Column(Modifier.fillMaxSize()) {
        FPageTitle(
            title = "Yönetim merkezi",
            subtitle = if (account == null) "Önce hesabına giriş yap" else "Freedom Network sunucusu",
        )
        Spacer(Modifier.height(14.dp))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 20.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            AdminSection.entries.forEach { s ->
                FChip(
                    label = s.label,
                    color = if (s == section) p.accent else p.text2,
                    outlined = s != section,
                    onClick = {
                        section = s
                        if (s != AdminSection.USERS) openUserId = 0L
                    },
                )
            }
        }
        Spacer(Modifier.height(6.dp))

        if (account == null) return@Column
        val err = loadError
        if (overview == null && err != null) {
            Spacer(Modifier.height(10.dp))
            FGroup {
                FRow(title = err, icon = "alert", value = "Tekrar dene", onClick = { reload++ })
            }
            return@Column
        }

        AnimatedContent(
            targetState = section,
            transitionSpec = { fadeIn(tween(180)) togetherWith fadeOut(tween(120)) },
            label = "adminSection",
            modifier = Modifier.fillMaxSize(),
        ) { s ->
            Column(
                Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState()),
            ) {
                when (s) {
                    AdminSection.OVERVIEW -> OverviewSection(overview, onRefresh = { reload++ })
                    AdminSection.USERS -> if (openUserId != 0L) {
                        UserDetailSection(
                            account = account,
                            userId = openUserId,
                            selfEmail = selfEmail,
                            onNotice = onNotice,
                            onBack = { openUserId = 0L },
                        )
                    } else {
                        UsersSection(account = account, onNotice = onNotice, onOpen = { openUserId = it })
                    }
                    AdminSection.APP -> AppSection(account, overview?.optJSONObject("app"), onNotice) { reload++ }
                    AdminSection.ADS -> AdsSection(account, overview?.optJSONObject("ads"), onNotice) { reload++ }
                    AdminSection.NOTICE -> NoticeSection(account, overview?.optJSONObject("system"), onNotice) { reload++ }
                }
                Spacer(Modifier.height(120.dp))
            }
        }
    }
}

// ----------------------------------------------------------------------------------
// Overview
// ----------------------------------------------------------------------------------

@Composable
private fun StatTile(label: String, value: String, modifier: Modifier = Modifier, tint: Color = FreedomUi.palette.text) {
    val p = FreedomUi.palette
    val shape = RoundedCornerShape(18.dp)
    Column(
        modifier = modifier
            .fGlass(shape)
            .padding(horizontal = 14.dp, vertical = 12.dp),
    ) {
        Text(label, color = p.text3, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Spacer(Modifier.height(4.dp))
        FRollingText(text = value, color = tint, fontSize = 24f, weight = FontWeight.SemiBold)
    }
}

@Composable
private fun StatGrid(items: List<Triple<String, String, Color?>>) {
    Column(
        Modifier.padding(horizontal = 20.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        items.chunked(2).forEachIndexed { i, pair ->
            FEnterItem(i) {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    pair.forEach { (label, value, tint) ->
                        StatTile(label, value, Modifier.weight(1f), tint ?: FreedomUi.palette.text)
                    }
                    if (pair.size == 1) Spacer(Modifier.weight(1f))
                }
            }
        }
    }
}

@Composable
private fun SignupChart(days: List<Int>) {
    val p = FreedomUi.palette
    val grow = remember { Animatable(0f) }
    LaunchedEffect(days) {
        grow.snapTo(0f)
        grow.animateTo(1f, tween(700, easing = FEase))
    }
    val max = (days.maxOrNull() ?: 0).coerceAtLeast(1)
    val shape = RoundedCornerShape(20.dp)
    Column(
        Modifier
            .padding(horizontal = 20.dp)
            .fillMaxWidth()
            .fGlass(shape)
            .padding(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Son 14 gün kayıt", color = p.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.weight(1f))
            Text("toplam ${days.sum()}", color = p.text3, fontSize = 12.sp)
        }
        Spacer(Modifier.height(14.dp))
        Canvas(
            Modifier
                .fillMaxWidth()
                .height(120.dp),
        ) {
            val n = days.size.coerceAtLeast(1)
            val gap = 6.dp.toPx()
            val barW = (size.width - gap * (n - 1)) / n
            val brush = Brush.verticalGradient(listOf(FStudio.Teal, FStudio.Green))
            days.forEachIndexed { i, v ->
                val h = (size.height * v / max * grow.value).coerceAtLeast(3.dp.toPx())
                drawRoundRect(
                    brush = if (v > 0) brush else Brush.linearGradient(listOf(p.line, p.line)),
                    topLeft = Offset(i * (barW + gap), size.height - h),
                    size = Size(barW, h),
                    cornerRadius = CornerRadius(6.dp.toPx()),
                )
            }
        }
        Spacer(Modifier.height(6.dp))
        Row {
            Text("14 gün önce", color = p.text3, fontSize = 11.sp)
            Spacer(Modifier.weight(1f))
            Text("bugün", color = p.text3, fontSize = 11.sp)
        }
    }
}

@Composable
private fun OverviewSection(o: JSONObject?, onRefresh: () -> Unit) {
    val p = FreedomUi.palette
    if (o == null) {
        Spacer(Modifier.height(10.dp))
        FGroup { FRow(title = "Yükleniyor…", icon = "pulse", chevron = false) }
        return
    }
    val u = o.optJSONObject("users") ?: JSONObject()
    val srv = o.optJSONObject("server") ?: JSONObject()
    val paid = u.optInt("pro_users") + u.optInt("max_users")
    FSectionLabel("Kullanıcılar")
    StatGrid(
        listOf(
            Triple("Toplam kullanıcı", u.optInt("total_users").toString(), null),
            Triple("Pro ve Max", paid.toString(), p.accent),
            Triple("Yeni (24 saat)", u.optInt("new_24h").toString(), null),
            Triple("Yeni (7 gün)", u.optInt("new_7d").toString(), null),
            Triple("Yasaklı", u.optInt("banned_users").toString(), if (u.optInt("banned_users") > 0) p.danger else null),
            Triple("İki adımlı açık", u.optInt("totp_users").toString(), null),
        ),
    )
    Spacer(Modifier.height(14.dp))
    val chart = u.optJSONArray("signups_14d")
    if (chart != null && chart.length() > 0) {
        SignupChart(List(chart.length()) { chart.optInt(it) })
    }
    FSectionLabel("Cihazlar ve kullanım")
    StatGrid(
        listOf(
            Triple("Oturum açık cihaz", u.optInt("signed_in_devices").toString(), null),
            Triple("Son 24 saat aktif", u.optInt("active_24h_devices").toString(), p.accent),
            Triple("Android", u.optInt("android_devices").toString(), null),
            Triple("Windows", u.optInt("windows_devices").toString(), null),
            Triple("Bugün izlenen reklam", u.optInt("ads_claims_today").toString(), null),
            Triple("Şu an bağlı", srv.optInt("active_sessions").toString(), null),
        ),
    )
    FSectionLabel("Sunucu")
    FGroup {
        FRow(title = "Çalışma süresi", icon = "timer", value = uptimeText(srv.optLong("uptime_secs")), chevron = false)
        FDivider(60.dp)
        FRow(title = "Bellek", icon = "cpu", value = "${srv.optLong("memory_rss_mb")} MB", chevron = false)
        FDivider(60.dp)
        FRow(
            title = "Xray (VLESS Reality)",
            icon = "shield",
            value = if (srv.optBoolean("xray")) "Açık" else "Kapalı",
            valueColor = if (srv.optBoolean("xray")) p.accent else p.text3,
            chevron = false,
        )
        FDivider(60.dp)
        FRow(title = "Kayıt dağılımı", icon = "user", value = "Google ${u.optInt("google_users")} · E-posta ${u.optInt("email_users")}", chevron = false)
        FDivider(60.dp)
        FRow(title = "Yenile", icon = "refresh", onClick = onRefresh)
    }
}

// ----------------------------------------------------------------------------------
// Users
// ----------------------------------------------------------------------------------

@Composable
private fun UsersSection(account: AccountBridge, onNotice: (String) -> Unit, onOpen: (Long) -> Unit) {
    val p = FreedomUi.palette
    var query by rememberSaveable { mutableStateOf("") }
    var filter by rememberSaveable { mutableStateOf("all") }
    var users by remember { mutableStateOf<List<JSONObject>?>(null) }
    LaunchedEffect(query) {
        delay(if (query.isEmpty()) 0 else 350)
        val q = URLEncoder.encode(query.trim(), "UTF-8")
        account.cloudGet("/v1/admin/users?q=$q")
            .onSuccess { o ->
                val arr = o.optJSONArray("users") ?: JSONArray()
                users = List(arr.length()) { arr.getJSONObject(it) }
            }
            .onFailure { onNotice(it.message.orEmpty()) }
    }
    Spacer(Modifier.height(8.dp))
    AdminField(
        label = "E-posta, kullanıcı adı veya numara ara",
        value = query,
        onChange = { query = it.take(80) },
        modifier = Modifier.padding(horizontal = 20.dp),
    )
    Spacer(Modifier.height(10.dp))
    Row(
        Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 20.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        listOf("all" to "Hepsi", "paid" to "Pro ve Max", "free" to "Ücretsiz", "banned" to "Yasaklı", "admin" to "Yönetici")
            .forEach { (id, label) ->
                FChip(label = label, color = if (filter == id) p.accent else p.text2, outlined = filter != id, onClick = { filter = id })
            }
    }
    val list = users?.filter { u ->
        when (filter) {
            "paid" -> u.str("tier") == "pro" || u.str("tier") == "max"
            "free" -> u.str("tier") != "pro" && u.str("tier") != "max" && !u.optBoolean("is_superadmin")
            "banned" -> u.optBoolean("banned")
            "admin" -> u.optBoolean("is_admin") || u.optBoolean("is_superadmin")
            else -> true
        }
    }
    FSectionLabel(if (list == null) "Kullanıcılar" else "${list.size} kullanıcı")
    FGroup {
        when {
            list == null -> FRow(title = "Yükleniyor…", icon = "user", chevron = false)
            list.isEmpty() -> FRow(title = "Kimse bulunamadı", icon = "search", chevron = false)
            else -> list.take(200).forEachIndexed { i, u ->
                key(u.optLong("id")) {
                    if (i > 0) FDivider(60.dp)
                    val name = u.str("username")
                    val bits = buildList {
                        add(tierLabel(u))
                        add("${u.optInt("devices")} cihaz")
                        if (u.optBoolean("totp_enabled")) add("2FA")
                        if (u.optBoolean("google")) add("Google")
                    }
                    FRow(
                        title = u.str("email"),
                        subtitle = (if (name.isNotEmpty()) "@$name · " else "") + bits.joinToString(" · "),
                        icon = "user",
                        value = if (u.optBoolean("banned")) "Yasaklı" else null,
                        valueColor = p.danger,
                        onClick = { onOpen(u.optLong("id")) },
                    )
                }
            }
        }
    }
}

@Composable
private fun UserDetailSection(
    account: AccountBridge,
    userId: Long,
    selfEmail: String,
    onNotice: (String) -> Unit,
    onBack: () -> Unit,
) {
    val p = FreedomUi.palette
    val scope = rememberCoroutineScope()
    var detail by remember { mutableStateOf<JSONObject?>(null) }
    var reload by remember { mutableIntStateOf(0) }
    var working by remember { mutableStateOf(false) }
    var planTier by remember { mutableStateOf("pro") }
    var planDays by remember { mutableStateOf("30") }
    var lifetime by remember { mutableStateOf(false) }
    var banReason by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf<String?>(null) }
    var deleteEmail by remember { mutableStateOf("") }

    LaunchedEffect(userId, reload) {
        account.cloudGet("/v1/admin/user?id=$userId")
            .onSuccess { detail = it }
            .onFailure { onNotice(it.message.orEmpty()) }
    }

    fun run(path: String, body: JSONObject, done: String, after: () -> Unit = { reload++ }) {
        working = true
        scope.launch {
            account.cloudPost(path, body)
                .onSuccess {
                    onNotice(done)
                    after()
                }
                .onFailure { onNotice(it.message.orEmpty()) }
            working = false
        }
    }

    Spacer(Modifier.height(8.dp))
    FGroup { FRow(title = "Kullanıcı listesine dön", icon = "back", chevron = false, onClick = onBack) }
    val d = detail
    if (d == null) {
        Spacer(Modifier.height(10.dp))
        FGroup { FRow(title = "Yükleniyor…", icon = "user", chevron = false) }
        return
    }
    val u = d.optJSONObject("user") ?: JSONObject()
    val email = u.str("email")
    val isOwner = u.optBoolean("is_superadmin")
    val isSelf = email.equals(selfEmail, ignoreCase = true)

    FSectionLabel("Hesap")
    FGroup(featured = u.str("tier") != "free") {
        FRow(title = email, subtitle = u.str("username").let { if (it.isNotEmpty()) "@$it" else "Kullanıcı adı yok" }, icon = "user", chevron = false)
        FDivider(60.dp)
        FRow(title = "Plan", icon = "shieldcheck", value = tierLabel(u), valueColor = p.accent, chevron = false)
        FDivider(60.dp)
        FRow(
            title = "Plan bitişi",
            icon = "clock",
            value = if (u.optLong("expires_at") > 0L) adminDate(u.optLong("expires_at")) else "Süresiz",
            chevron = false,
        )
        FDivider(60.dp)
        FRow(title = "Kayıt", icon = "calendar", value = adminDate(u.optLong("created_at")), chevron = false)
        FDivider(60.dp)
        FRow(
            title = "Giriş yolu",
            icon = "key",
            value = buildList {
                if (u.optBoolean("google")) add("Google")
                if (u.optBoolean("has_password")) add("Şifre")
                if (u.optInt("passkeys") > 0) add("Geçiş anahtarı ${u.optInt("passkeys")}")
                if (u.optBoolean("totp_enabled")) add("2FA")
            }.joinToString(" · ").ifEmpty { "—" },
            chevron = false,
        )
        FDivider(60.dp)
        FRow(title = "Bugün izlenen reklam", icon = "play", value = u.optInt("ads_today").toString(), chevron = false)
        if (u.optBoolean("banned")) {
            FDivider(60.dp)
            FRow(
                title = "Yasaklı",
                subtitle = u.str("ban_reason").ifEmpty { null },
                icon = "ban",
                titleColor = p.danger,
                value = adminDate(u.optLong("banned_at")),
                chevron = false,
            )
        }
    }

    if (!isOwner) {
        FSectionLabel("Plan ver")
        FGroup {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("free" to "Ücretsiz", "pro" to "Pro", "max" to "Max").forEach { (id, label) ->
                        FChip(label = label, color = if (planTier == id) p.accent else p.text2, outlined = planTier != id, onClick = { planTier = id })
                    }
                }
                if (planTier != "free") {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .toggleable(value = lifetime, role = Role.Switch, onValueChange = { lifetime = it }),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Süresiz", color = p.text, fontSize = 15.sp, modifier = Modifier.weight(1f))
                        FToggle(checked = lifetime)
                    }
                    if (!lifetime) {
                        AdminField("Gün", planDays, { planDays = it.filter(Char::isDigit).take(4) }, number = true)
                    }
                }
                FButton(
                    label = "Planı uygula",
                    enabled = !working,
                    onClick = {
                        val days = planDays.toLongOrNull()?.coerceIn(1, 3650) ?: 30
                        run(
                            "/v1/admin/user/plan",
                            JSONObject().put("id", userId).put("tier", planTier).put("days", days).put("lifetime", lifetime),
                            "Plan güncellendi",
                        )
                    },
                )
            }
        }
    }

    val sessions = d.optJSONArray("sessions") ?: JSONArray()
    FSectionLabel("Cihazlar (${sessions.length()})")
    FGroup {
        if (sessions.length() == 0) {
            FRow(title = "Oturum açık cihaz yok", icon = "phone", chevron = false)
        }
        for (i in 0 until sessions.length()) {
            val s = sessions.getJSONObject(i)
            key(s.str("id")) {
                if (i > 0) FDivider(60.dp)
                FRow(
                    title = s.str("name").ifBlank { "Cihaz" },
                    subtitle = "Son görülme ${adminDate(s.optLong("last_seen"))}",
                    icon = if (s.str("name").contains("windows", ignoreCase = true)) "apps" else "phone",
                    value = "Çıkar",
                    valueColor = p.danger,
                    chevron = false,
                    enabled = !working,
                    onClick = {
                        run("/v1/admin/user/revoke", JSONObject().put("id", userId).put("device", s.str("id")), "Cihazın oturumu kapatıldı")
                    },
                )
            }
        }
    }

    FSectionLabel("Güvenlik")
    FGroup {
        if (!isSelf && sessions.length() > 0) {
            FRow(title = "Tüm cihazlardan çıkar", icon = "out", enabled = !working, onClick = { confirm = "revoke_all" })
            FDivider(60.dp)
        }
        if (u.optBoolean("totp_enabled")) {
            FRow(title = "İki adımlı doğrulamayı sıfırla", subtitle = "Telefonunu kaybeden kullanıcı için", icon = "key", enabled = !working, onClick = { confirm = "reset_2fa" })
            FDivider(60.dp)
        }
        FRow(title = "Tünel anahtarını yenile", subtitle = "Eski bağlantı bilgileri çalışmaz olur", icon = "refresh", enabled = !working, onClick = { confirm = "rotate" })
        if (!isOwner) {
            FDivider(60.dp)
            val admin = u.optBoolean("is_admin")
            FRow(
                title = if (admin) "Yönetici yetkisini al" else "Yönetici yap",
                icon = "admin",
                enabled = !working,
                onClick = {
                    run("/v1/admin/users/role", JSONObject().put("email", email).put("is_admin", !admin), if (admin) "Yetki alındı" else "Yönetici yapıldı")
                },
            )
        }
    }

    if (!isOwner) {
        FSectionLabel("Yasak")
        FGroup {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                if (!u.optBoolean("banned")) {
                    AdminField("Neden (kullanıcı görür)", banReason, { banReason = it.take(200) })
                    FButton(label = "Yasakla", primary = false, enabled = !working, onClick = { confirm = "ban" })
                } else {
                    FButton(
                        label = "Yasağı kaldır",
                        enabled = !working,
                        onClick = { run("/v1/admin/user/ban", JSONObject().put("id", userId).put("banned", false), "Yasak kaldırıldı") },
                    )
                }
            }
        }
        Spacer(Modifier.height(14.dp))
        FGroup {
            FRow(title = "Hesabı sil", icon = "trash", titleColor = p.danger, chevron = false, enabled = !working, onClick = { confirm = "delete" })
        }
    }

    val close = { confirm = null }
    when (confirm) {
        "revoke_all" -> ConfirmDialog(
            title = "Tüm cihazlardan çıkarılsın mı?",
            body = "$email hesabı açık olan her cihazda kapanır. Tekrar giriş yapması gerekir.",
            confirmLabel = "Çıkar",
            danger = true,
            onConfirm = {
                close()
                run("/v1/admin/user/revoke", JSONObject().put("id", userId), "Bütün oturumlar kapatıldı")
            },
            onDismiss = close,
        )
        "reset_2fa" -> ConfirmDialog(
            title = "İki adımlı doğrulama sıfırlansın mı?",
            body = "$email bir sonraki girişte kod istenmeden girer ve isterse yeniden kurar.",
            confirmLabel = "Sıfırla",
            danger = true,
            onConfirm = {
                close()
                run("/v1/admin/user/reset-2fa", JSONObject().put("id", userId), "İki adımlı doğrulama sıfırlandı")
            },
            onDismiss = close,
        )
        "rotate" -> ConfirmDialog(
            title = "Tünel anahtarı yenilensin mi?",
            body = "Uygulama yeni anahtarı kendisi alır. Elle kopyalanmış eski bağlantılar çalışmaz.",
            confirmLabel = "Yenile",
            danger = false,
            onConfirm = {
                close()
                run("/v1/admin/user/rotate-key", JSONObject().put("id", userId), "Anahtar yenilendi")
            },
            onDismiss = close,
        )
        "ban" -> ConfirmDialog(
            title = "$email yasaklansın mı?",
            body = "Bütün cihazlarda oturumu kapanır ve tekrar giremez.",
            confirmLabel = "Yasakla",
            danger = true,
            onConfirm = {
                close()
                run("/v1/admin/user/ban", JSONObject().put("id", userId).put("banned", true).put("reason", banReason.trim()), "Kullanıcı yasaklandı")
            },
            onDismiss = close,
        )
        "delete" -> AlertDialog(
            onDismissRequest = close,
            containerColor = p.surface,
            titleContentColor = p.text,
            textContentColor = p.text2,
            title = { Text("Hesap kalıcı olarak silinsin mi?", fontWeight = FontWeight.SemiBold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Bu geri alınamaz. Onaylamak için e-postayı aynen yaz: $email", fontSize = 14.sp)
                    AdminField("E-posta", deleteEmail, { deleteEmail = it.take(254) })
                }
            },
            confirmButton = {
                TextButton(
                    enabled = deleteEmail.trim().equals(email, ignoreCase = true) && !working,
                    onClick = {
                        close()
                        run(
                            "/v1/admin/user/delete",
                            JSONObject().put("id", userId).put("confirm_email", deleteEmail.trim()),
                            "Hesap silindi",
                            after = onBack,
                        )
                    },
                ) { Text("Sil", color = p.danger, fontWeight = FontWeight.SemiBold) }
            },
            dismissButton = { TextButton(onClick = close) { Text("Vazgeç", color = p.text2) } },
        )
        else -> Unit
    }
}

// ----------------------------------------------------------------------------------
// App rules
// ----------------------------------------------------------------------------------

@Composable
private fun AppSection(account: AccountBridge, app: JSONObject?, onNotice: (String) -> Unit, onSaved: () -> Unit) {
    val p = FreedomUi.palette
    val scope = rememberCoroutineScope()
    val a = app ?: JSONObject()
    var aMin by remember(app) { mutableStateOf(a.str("android_min_version")) }
    var aLatest by remember(app) { mutableStateOf(a.str("android_latest_version")) }
    var wMin by remember(app) { mutableStateOf(a.str("windows_min_version")) }
    var wLatest by remember(app) { mutableStateOf(a.str("windows_latest_version")) }
    var message by remember(app) { mutableStateOf(a.str("update_message")) }
    var aUrl by remember(app) { mutableStateOf(a.str("android_update_url")) }
    var wUrl by remember(app) { mutableStateOf(a.str("windows_update_url")) }
    var closed by remember(app) { mutableStateOf(a.optBoolean("signups_disabled")) }
    var working by remember { mutableStateOf(false) }

    fun save(body: JSONObject) {
        working = true
        scope.launch {
            account.cloudPost("/v1/admin/app", body)
                .onSuccess {
                    onNotice("Uygulama ayarları kaydedildi")
                    onSaved()
                }
                .onFailure { onNotice(it.message.orEmpty()) }
            working = false
        }
    }

    FSectionLabel("Kayıtlar")
    FGroup {
        FRow(
            title = "Yeni hesap açılışı",
            subtitle = if (closed) "Kapalı: yalnızca mevcut hesaplar girebilir" else "Açık: herkes hesap açabilir",
            icon = "user",
            toggle = !closed,
            enabled = !working,
            onClick = {
                closed = !closed
                save(JSONObject().put("signups_disabled", closed))
            },
        )
    }

    FSectionLabel("Sürümler")
    FGroup {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Android", color = p.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                AdminField("En düşük", aMin, { aMin = it.take(20) }, Modifier.weight(1f))
                AdminField("En yeni", aLatest, { aLatest = it.take(20) }, Modifier.weight(1f))
            }
            AdminField("Güncelleme bağlantısı (https)", aUrl, { aUrl = it.take(300) })
            Spacer(Modifier.height(4.dp))
            Text("Windows", color = p.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                AdminField("En düşük", wMin, { wMin = it.take(20) }, Modifier.weight(1f))
                AdminField("En yeni", wLatest, { wLatest = it.take(20) }, Modifier.weight(1f))
            }
            AdminField("Güncelleme bağlantısı (https)", wUrl, { wUrl = it.take(300) })
            Spacer(Modifier.height(4.dp))
            AdminField("Güncelleme mesajı", message, { message = it.take(300) }, singleLine = false, minLines = 2)
            Text(
                "En düşükten eski sürümler güncellemeye zorlanır. En yeni sürümden eskiler yalnızca bir uyarı görür. Boş bırakılan alan kontrol edilmez.",
                color = p.text3,
                fontSize = 12.sp,
                lineHeight = 17.sp,
            )
            FButton(
                label = "Kaydet",
                enabled = !working,
                onClick = {
                    save(
                        JSONObject()
                            .put("android_min_version", aMin.trim())
                            .put("android_latest_version", aLatest.trim())
                            .put("windows_min_version", wMin.trim())
                            .put("windows_latest_version", wLatest.trim())
                            .put("update_message", message.trim())
                            .put("android_update_url", aUrl.trim())
                            .put("windows_update_url", wUrl.trim()),
                    )
                },
            )
        }
    }
}

// ----------------------------------------------------------------------------------
// Ads
// ----------------------------------------------------------------------------------

@Composable
private fun AdsSection(account: AccountBridge, ads: JSONObject?, onNotice: (String) -> Unit, onSaved: () -> Unit) {
    val p = FreedomUi.palette
    val scope = rememberCoroutineScope()
    val a = ads ?: JSONObject()
    var enabled by remember(ads) { mutableStateOf(a.optBoolean("enabled")) }
    var minutes by remember(ads) { mutableStateOf(a.optLong("reward_minutes", 60).toString()) }
    var cap by remember(ads) { mutableStateOf(a.optInt("daily_cap", 5).toString()) }
    var watch by remember(ads) { mutableStateOf(a.optLong("min_watch_secs", 30).toString()) }
    var click by remember(ads) { mutableStateOf(a.str("promo_click_url")) }
    var videos by remember(ads) {
        val arr = a.optJSONArray("promo_videos") ?: JSONArray()
        mutableStateOf(List(arr.length()) { arr.optString(it) }.joinToString("\n"))
    }
    var working by remember { mutableStateOf(false) }

    fun save(body: JSONObject, done: String = "Reklam ayarları kaydedildi") {
        working = true
        scope.launch {
            account.cloudPost("/v1/admin/ads", body)
                .onSuccess {
                    onNotice(done)
                    onSaved()
                }
                .onFailure { onNotice(it.message.orEmpty()) }
            working = false
        }
    }

    FSectionLabel("Ödüllü video")
    FGroup {
        FRow(
            title = "Video izle ve kazan",
            subtitle = if (enabled) "Uygulamada görünüyor" else "Gizli",
            icon = "play",
            toggle = enabled,
            enabled = !working,
            onClick = {
                enabled = !enabled
                save(JSONObject().put("enabled", enabled))
            },
        )
    }
    FSectionLabel("Kurallar")
    FGroup {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                AdminField("Ödül (dakika)", minutes, { minutes = it.filter(Char::isDigit).take(4) }, Modifier.weight(1f), number = true)
                AdminField("Günlük sınır", cap, { cap = it.filter(Char::isDigit).take(3) }, Modifier.weight(1f), number = true)
            }
            AdminField("En az izleme (saniye)", watch, { watch = it.filter(Char::isDigit).take(3) }, number = true)
            AdminField("Tıklanınca açılacak adres (https)", click, { click = it.take(300) })
        }
    }
    val list = videos.lines().map { it.trim() }.filter { it.isNotEmpty() }
    FSectionLabel("Videolar (${list.size}) · sırayla gösterilir")
    FGroup {
        list.forEachIndexed { i, v ->
            if (i > 0) FDivider(60.dp)
            FRow(title = "Reklam ${i + 1}", subtitle = v.substringAfterLast('/'), icon = "play", chevron = false)
        }
        if (list.isNotEmpty()) FDivider(16.dp)
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            AdminField("Video adresleri (her satıra bir https adresi)", videos, { videos = it.take(4000) }, singleLine = false, minLines = 3)
            Text("Boş bırakırsan sunucudaki 5 reklam kullanılır.", color = p.text3, fontSize = 12.sp)
        }
    }
    Spacer(Modifier.height(14.dp))
    Box(Modifier.padding(horizontal = 20.dp)) {
        FButton(
            label = "Kaydet",
            enabled = !working,
            onClick = {
                save(
                    JSONObject()
                        .put("reward_minutes", minutes.toLongOrNull() ?: 60)
                        .put("daily_cap", cap.toIntOrNull() ?: 5)
                        .put("min_watch_secs", watch.toLongOrNull() ?: 30)
                        .put("promo_click_url", click.trim())
                        .put("promo_videos", JSONArray(list)),
                )
            },
        )
    }
}

// ----------------------------------------------------------------------------------
// Announcement and maintenance
// ----------------------------------------------------------------------------------

@Composable
private fun NoticeSection(account: AccountBridge, sys: JSONObject?, onNotice: (String) -> Unit, onSaved: () -> Unit) {
    val p = FreedomUi.palette
    val scope = rememberCoroutineScope()
    val s = sys ?: JSONObject()
    var mOn by remember(sys) { mutableStateOf(s.optBoolean("maintenance_enabled")) }
    var mText by remember(sys) { mutableStateOf(s.str("maintenance_message")) }
    var aOn by remember(sys) { mutableStateOf(s.optBoolean("announcement_enabled")) }
    var aTitle by remember(sys) { mutableStateOf(s.str("announcement_title")) }
    var aBody by remember(sys) { mutableStateOf(s.str("announcement_body")) }
    var aLevel by remember(sys) { mutableStateOf(s.str("announcement_level").ifEmpty { "info" }) }
    var working by remember { mutableStateOf(false) }

    fun post(path: String, body: JSONObject, done: String) {
        working = true
        scope.launch {
            account.cloudPost(path, body)
                .onSuccess {
                    onNotice(done)
                    onSaved()
                }
                .onFailure { onNotice(it.message.orEmpty()) }
            working = false
        }
    }

    FSectionLabel("Duyuru")
    FGroup {
        FRow(title = "Duyuruyu göster", icon = "bell", toggle = aOn, enabled = !working, onClick = { aOn = !aOn })
        FDivider(16.dp)
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("info" to "Bilgi", "warning" to "Uyarı", "critical" to "Önemli").forEach { (id, label) ->
                    FChip(
                        label = label,
                        color = if (aLevel == id) (if (id == "info") p.accent else if (id == "warning") p.warn else p.danger) else p.text2,
                        outlined = aLevel != id,
                        onClick = { aLevel = id },
                    )
                }
            }
            AdminField("Başlık", aTitle, { aTitle = it.take(120) })
            AdminField("Metin", aBody, { aBody = it.take(1000) }, singleLine = false, minLines = 3)
            FButton(
                label = "Duyuruyu kaydet",
                enabled = !working,
                onClick = {
                    post(
                        "/v1/admin/announcement",
                        JSONObject().put("enabled", aOn).put("title", aTitle.trim()).put("body", aBody.trim()).put("level", aLevel),
                        "Duyuru kaydedildi",
                    )
                },
            )
        }
    }

    FSectionLabel("Bakım modu")
    FGroup {
        FRow(
            title = "Bakım modu",
            subtitle = if (mOn) "Yeni bağlantılar duruyor" else "Kapalı",
            icon = "server",
            toggle = mOn,
            enabled = !working,
            onClick = { mOn = !mOn },
        )
        FDivider(16.dp)
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            AdminField("Kullanıcıya gösterilecek mesaj", mText, { mText = it.take(300) }, singleLine = false, minLines = 2)
            FButton(
                label = "Bakım ayarını kaydet",
                primary = !mOn,
                enabled = !working,
                onClick = {
                    post(
                        "/v1/admin/maintenance",
                        JSONObject().put("enabled", mOn).put("message", mText.trim()),
                        if (mOn) "Bakım modu açıldı" else "Bakım modu kapatıldı",
                    )
                },
            )
        }
    }
}
