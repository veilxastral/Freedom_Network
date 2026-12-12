// Freedom Network: "watch and earn Pro" slot.
//
// Today the slot plays the team's own promo video (served by our own server). The server
// decides what plays through GET /v1/ads/config, so the admin panel can change the video,
// the reward length and the daily cap without a new build. The provider value "admob" is
// reserved for real AdMob rewarded ads: that needs the AdMob SDK and App ID in the build,
// which this build does not ship yet, so "admob" falls back to the promo video here.

package com.freedom.network

import android.content.Intent
import android.media.MediaPlayer
import android.net.Uri
import android.widget.VideoView
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.json.JSONObject

data class AdSlotConfig(
    val enabled: Boolean = false,
    val provider: String = "promo",
    val promoVideoUrl: String = "",
    val promoClickUrl: String = "",
    val admobUnitId: String = "",
    val rewardMinutes: Int = 180,
    val dailyCap: Int = 3,
    val minWatchSecs: Int = 28,
)

data class AdWatchSession(
    val session: String,
    val minWatchSecs: Int,
    val remainingToday: Int,
    val config: AdSlotConfig,
)

data class AdRewardResult(
    val profile: CloudProfile,
    val remainingToday: Int,
)

/** What the account screen needs from the activity; the activity owns tokens and refresh. */
interface RewardedAdBridge {
    suspend fun config(): Result<AdSlotConfig>
    suspend fun start(): Result<AdWatchSession>
    suspend fun claim(session: String): Result<AdRewardResult>
}

object RewardedAdsApi {
    private fun parseConfig(o: JSONObject?): AdSlotConfig {
        if (o == null) return AdSlotConfig()
        return AdSlotConfig(
            enabled = o.optBoolean("enabled", false),
            provider = o.optString("provider", "promo"),
            promoVideoUrl = o.optString("promo_video_url", ""),
            promoClickUrl = o.optString("promo_click_url", ""),
            admobUnitId = o.optString("admob_unit_id", ""),
            rewardMinutes = o.optInt("reward_minutes", 180),
            dailyCap = o.optInt("daily_cap", 3),
            minWatchSecs = o.optInt("min_watch_secs", 28),
        )
    }

    suspend fun fetchConfig(apiBase: String): Result<AdSlotConfig> =
        FreedomCloudApi.requestJson("GET", "${FreedomCloudApi.cleanBase(apiBase)}/v1/ads/config")
            .map { parseConfig(it) }

    suspend fun start(apiBase: String, token: String): Result<AdWatchSession> =
        FreedomCloudApi.requestJson(
            "POST",
            "${FreedomCloudApi.cleanBase(apiBase)}/v1/ads/start",
            JSONObject(),
            token,
        ).map { o ->
            AdWatchSession(
                session = o.getString("session"),
                minWatchSecs = o.optInt("min_watch_secs", 28),
                remainingToday = o.optInt("remaining_today", 0),
                config = parseConfig(o.optJSONObject("config")),
            )
        }

    suspend fun claim(apiBase: String, token: String, session: String): Result<AdRewardResult> =
        FreedomCloudApi.requestJson(
            "POST",
            "${FreedomCloudApi.cleanBase(apiBase)}/v1/ads/reward",
            JSONObject().put("session", session),
            token,
        ).map { o ->
            AdRewardResult(
                profile = FreedomCloudApi.parseProfile(o.getJSONObject("user")),
                remainingToday = o.optInt("remaining_today", 0),
            )
        }
}

private fun rewardLabel(minutes: Int): String =
    if (minutes % 60 == 0) "${minutes / 60} saat" else "$minutes dakika"

/**
 * Card on the account screen. Hidden when the slot is off or the user already has paid
 * Pro/Max with no end date; shown to Free users and to users on time-limited Pro.
 */
@Composable
fun RewardedAdCard(
    bridge: RewardedAdBridge,
    profile: CloudProfile?,
    busy: Boolean,
    startRequest: Int = 0,
) {
    val scope = rememberCoroutineScope()
    var cfg by remember { mutableStateOf<AdSlotConfig?>(null) }
    var message by remember { mutableStateOf("") }
    var working by remember { mutableStateOf(false) }
    var watching by remember { mutableStateOf<AdWatchSession?>(null) }

    LaunchedEffect(bridge) {
        cfg = bridge.config().getOrNull()
    }

    // The buy buttons send users here while payments are off (see PAYMENTS_ENABLED).
    LaunchedEffect(startRequest) {
        if (startRequest > 0 && watching == null && !working) {
            working = true
            message = ""
            bridge.start()
                .onSuccess { watching = it }
                .onFailure { message = it.message ?: "Video başlatılamadı" }
            working = false
        }
    }

    val c = cfg ?: return
    if (!c.enabled) return
    val tier = profile?.tier ?: "free"
    if (tier == "max" || (tier == "pro" && (profile?.expiresAt ?: 0L) == 0L && profile != null)) return

    val accent = FreedomColors.Emerald
    Spacer(Modifier.height(12.dp))
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(FreedomColors.CardBg)
            .border(1.dp, accent.copy(alpha = 0.45f), RoundedCornerShape(16.dp))
            .padding(16.dp),
    ) {
        Text(
            text = "Video izle, ${rewardLabel(c.rewardMinutes)} Pro kazan",
            color = FreedomColors.TextPrimary,
            fontSize = 15.sp,
            fontWeight = FontWeight.SemiBold,
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = "Kısa bir tanıtım videosunu sonuna kadar izle, Pro hemen açılsın. Günde en fazla ${c.dailyCap} kez.",
            color = FreedomColors.TextSecondary,
            fontSize = 12.5.sp,
        )
        if (message.isNotBlank()) {
            Spacer(Modifier.height(8.dp))
            Text(text = message, color = FreedomColors.Warning, fontSize = 12.sp)
        }
        Spacer(Modifier.height(12.dp))
        Button(
            onClick = {
                working = true
                message = ""
                scope.launch {
                    bridge.start()
                        .onSuccess { watching = it }
                        .onFailure { message = it.message ?: "Video başlatılamadı" }
                    working = false
                }
            },
            enabled = !busy && !working && watching == null,
            colors = ButtonDefaults.buttonColors(
                containerColor = accent,
                contentColor = FreedomColors.Bg,
            ),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(if (working) "Hazırlanıyor…" else "İzle ve kazan", fontWeight = FontWeight.SemiBold)
        }
    }

    val w = watching
    if (w != null) {
        PromoVideoDialog(
            videoUrl = w.config.promoVideoUrl.ifBlank { c.promoVideoUrl },
            clickUrl = w.config.promoClickUrl.ifBlank { c.promoClickUrl },
            minWatchSecs = w.minWatchSecs,
            onFinished = { completed ->
                watching = null
                if (!completed) {
                    message = "Ödül için videoyu sonuna kadar izlemelisin."
                    return@PromoVideoDialog
                }
                working = true
                scope.launch {
                    bridge.claim(w.session)
                        .onSuccess { r ->
                            message = "Pro ${rewardLabel(c.rewardMinutes)} boyunca açık. Bugün ${r.remainingToday} hakkın kaldı."
                        }
                        .onFailure { message = it.message ?: "Ödül alınamadı" }
                    working = false
                }
            },
        )
    }
}

/**
 * Full-screen promo player. Close is hidden until [minWatchSecs] of real playback; the
 * server separately checks that at least that much time passed between start and claim.
 */
@Composable
fun PromoVideoDialog(
    videoUrl: String,
    clickUrl: String,
    minWatchSecs: Int,
    onFinished: (completed: Boolean) -> Unit,
) {
    val context = LocalContext.current
    var watched by remember { mutableIntStateOf(0) }
    var playing by remember { mutableStateOf(false) }
    var ended by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf(false) }
    val canClose = ended || failed || watched >= minWatchSecs

    LaunchedEffect(Unit) {
        while (!ended && !failed) {
            delay(1000)
            if (playing) watched += 1
        }
    }
    LaunchedEffect(ended) {
        if (ended) onFinished(watched >= minWatchSecs)
    }

    Dialog(
        onDismissRequest = { if (canClose) onFinished(watched >= minWatchSecs) },
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = canClose,
            dismissOnClickOutside = false,
        ),
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black),
        ) {
            var player by remember { mutableStateOf<VideoView?>(null) }
            AndroidView(
                modifier = Modifier.fillMaxSize(),
                factory = { ctx ->
                    VideoView(ctx).apply {
                        setOnPreparedListener { mp: MediaPlayer ->
                            mp.isLooping = false
                            playing = true
                            start()
                        }
                        setOnInfoListener { _, what, _ ->
                            when (what) {
                                MediaPlayer.MEDIA_INFO_BUFFERING_START -> playing = false
                                MediaPlayer.MEDIA_INFO_BUFFERING_END -> playing = true
                            }
                            false
                        }
                        setOnCompletionListener {
                            playing = false
                            ended = true
                        }
                        setOnErrorListener { _, _, _ ->
                            playing = false
                            failed = true
                            true
                        }
                        if (videoUrl.startsWith("https://")) {
                            setVideoURI(Uri.parse(videoUrl))
                        } else {
                            failed = true
                        }
                        player = this
                    }
                },
            )
            DisposableEffect(Unit) {
                onDispose { player?.stopPlayback() }
            }

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .align(Alignment.TopCenter)
                    .padding(16.dp),
            ) {
                LinearProgressIndicator(
                    progress = { (watched.toFloat() / minWatchSecs.coerceAtLeast(1)).coerceIn(0f, 1f) },
                    color = FreedomColors.Emerald,
                    trackColor = Color.White.copy(alpha = 0.2f),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    val left = (minWatchSecs - watched).coerceAtLeast(0)
                    Text(
                        text = when {
                            failed -> "Video açılamadı"
                            left > 0 -> "Ödüle $left sn"
                            else -> "Ödül hazır"
                        },
                        color = Color.White,
                        fontSize = 13.sp,
                    )
                    if (canClose) {
                        TextButton(onClick = { onFinished(!failed && watched >= minWatchSecs) }) {
                            Text("Kapat", color = Color.White, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }

            if (clickUrl.startsWith("https://")) {
                Button(
                    onClick = {
                        runCatching {
                            context.startActivity(
                                Intent(Intent.ACTION_VIEW, Uri.parse(clickUrl))
                                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                            )
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = Color.White,
                        contentColor = Color.Black,
                    ),
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(24.dp),
                ) {
                    Text("Daha fazla bilgi", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}
