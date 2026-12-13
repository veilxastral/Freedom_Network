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
import android.graphics.drawable.ColorDrawable
import android.view.WindowManager
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner

data class AdSlotConfig(
    val enabled: Boolean = false,
    val provider: String = "promo",
    val promoVideoUrl: String = "",
    val promoClickUrl: String = "",
    val admobUnitId: String = "",
    val rewardMinutes: Int = 180,
    val dailyCap: Int = 3,
    val minWatchSecs: Int = 28,
    /** Every promo video the server rotates through; [promoVideoUrl] is where this watch starts. */
    val promoVideos: List<String> = emptyList(),
    /** How many ads play back to back for one reward ("Ad 1/2", "Ad 2/2"). */
    val videosPerWatch: Int = DEFAULT_VIDEOS_PER_WATCH,
) {
    /**
     * The videos of one watch: [promoVideoUrl] first, then the next ones of [promoVideos] in
     * turn, without repeats. Only https addresses are played.
     */
    fun playlist(fallbackFirst: String = ""): List<String> {
        val all = promoVideos.filter { it.startsWith("https://") }.distinct()
        val first = promoVideoUrl.ifBlank { fallbackFirst }.takeIf { it.startsWith("https://") }
            ?: all.firstOrNull()
            ?: return emptyList()
        val want = videosPerWatch.coerceIn(1, 5)
        val out = mutableListOf(first)
        val start = all.indexOf(first)
        if (all.isNotEmpty()) {
            for (k in 1..all.size) {
                if (out.size >= want) break
                val next = all[((if (start < 0) -1 else start) + k).mod(all.size)]
                if (next !in out) out += next
            }
        }
        return out
    }
}

const val DEFAULT_VIDEOS_PER_WATCH = 2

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
            promoVideos = o.optJSONArray("promo_videos")?.let { arr ->
                (0 until arr.length()).map { arr.optString(it) }.filter { it.isNotBlank() }
            }.orEmpty(),
            videosPerWatch = o.optInt("videos_per_watch", DEFAULT_VIDEOS_PER_WATCH),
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
            videoUrls = w.config.playlist(c.promoVideoUrl).ifEmpty { c.playlist() },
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
 * Full-screen ad player for one reward. Plays [videoUrls] back to back ("Ad 1/2", "Ad 2/2"),
 * cropped to fill the whole screen with the system bars hidden. Back or the close icon pauses
 * the ad and asks before leaving; leaving early gives no reward. The server separately checks
 * that at least [minWatchSecs] passed between start and claim.
 */
@Composable
fun PromoVideoDialog(
    videoUrls: List<String>,
    clickUrl: String,
    minWatchSecs: Int,
    onFinished: (completed: Boolean) -> Unit,
) {
    val context = LocalContext.current
    val urls = remember(videoUrls) { videoUrls.filter { it.startsWith("https://") }.distinct() }
    val total = urls.size.coerceAtLeast(1)

    var index by remember { mutableIntStateOf(0) }
    var endedCount by remember { mutableIntStateOf(0) }
    var failedCount by remember { mutableIntStateOf(0) }
    var watched by remember { mutableIntStateOf(0) }
    var playing by remember { mutableStateOf(false) }
    var paused by remember { mutableStateOf(false) }
    var askLeave by remember { mutableStateOf(false) }
    var posMs by remember { mutableIntStateOf(0) }
    var durMs by remember { mutableIntStateOf(0) }
    var aspect by remember { mutableFloatStateOf(9f / 16f) }
    var player by remember { mutableStateOf<VideoView?>(null) }
    var reported by remember { mutableStateOf(false) }

    val done = urls.isEmpty() || endedCount + failedCount >= urls.size
    val allFailed = done && endedCount == 0
    val completed = done && endedCount > 0 && watched >= minWatchSecs

    fun finish(result: Boolean) {
        if (reported) return
        reported = true
        onFinished(result)
    }

    fun advance(vv: VideoView) {
        posMs = 0
        durMs = 0
        if (index + 1 < urls.size) {
            index += 1
            vv.setVideoURI(Uri.parse(urls[index]))
        }
    }

    fun pause() {
        player?.pause()
        playing = false
        paused = true
    }

    fun resume() {
        paused = false
        askLeave = false
        if (!done) {
            player?.start()
            playing = true
        }
    }

    fun requestLeave() {
        if (done) {
            finish(completed)
        } else if (askLeave) {
            resume()
        } else {
            pause()
            askLeave = true
        }
    }

    // Seconds of real playback, and where the current ad is, for the progress segments.
    LaunchedEffect(Unit) {
        var tick = 0
        while (true) {
            delay(250)
            val vv = player
            if (vv != null && playing) {
                posMs = vv.currentPosition
                durMs = vv.duration.coerceAtLeast(0)
                tick += 1
                if (tick % 4 == 0) watched += 1
            }
        }
    }
    LaunchedEffect(done) {
        if (done && !allFailed) finish(completed)
    }

    // Leaving the app pauses the ad; coming back carries on unless the leave question is open.
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_PAUSE -> if (!done) {
                    player?.pause()
                    playing = false
                }
                Lifecycle.Event.ON_RESUME -> if (!done && !paused && !askLeave) {
                    player?.start()
                    playing = player != null
                }
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    Dialog(
        onDismissRequest = { requestLeave() },
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = true,
            dismissOnClickOutside = false,
            decorFitsSystemWindows = false,
        ),
    ) {
        val view = LocalView.current
        DisposableEffect(view) {
            val window = ((view as? DialogWindowProvider) ?: (view.parent as? DialogWindowProvider))?.window
            if (window != null) {
                window.setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT)
                window.setBackgroundDrawable(ColorDrawable(android.graphics.Color.BLACK))
                window.attributes = window.attributes.apply {
                    layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS
                }
                window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                WindowCompat.setDecorFitsSystemWindows(window, false)
                WindowCompat.getInsetsController(window, window.decorView).apply {
                    systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
                    hide(WindowInsetsCompat.Type.systemBars())
                }
            }
            onDispose { }
        }

        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black)
                .clipToBounds(),
        ) {
            // Crop to fill: the video keeps its shape and covers the whole screen.
            val boxRatio = maxWidth / maxHeight
            val videoW = if (boxRatio > aspect) maxWidth else maxHeight * aspect
            val videoH = if (boxRatio > aspect) maxWidth / aspect else maxHeight
            AndroidView(
                modifier = Modifier
                    .align(Alignment.Center)
                    .requiredSize(videoW, videoH),
                factory = { ctx ->
                    VideoView(ctx).apply {
                        setOnPreparedListener { mp: MediaPlayer ->
                            mp.isLooping = false
                            if (mp.videoWidth > 0 && mp.videoHeight > 0) {
                                aspect = mp.videoWidth.toFloat() / mp.videoHeight
                            }
                            durMs = mp.duration.coerceAtLeast(0)
                            if (!paused && !askLeave) {
                                start()
                                playing = true
                            }
                        }
                        setOnInfoListener { _, what, _ ->
                            when (what) {
                                MediaPlayer.MEDIA_INFO_BUFFERING_START -> playing = false
                                MediaPlayer.MEDIA_INFO_BUFFERING_END -> playing = !paused && !askLeave
                            }
                            false
                        }
                        setOnCompletionListener {
                            playing = false
                            endedCount += 1
                            advance(this)
                        }
                        setOnErrorListener { _, _, _ ->
                            playing = false
                            failedCount += 1
                            advance(this)
                            true
                        }
                        urls.firstOrNull()?.let { setVideoURI(Uri.parse(it)) }
                        player = this
                    }
                },
            )
            DisposableEffect(Unit) {
                onDispose { player?.stopPlayback() }
            }

            // Top: one segment per ad, the ad count, the time left and the close icon.
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .align(Alignment.TopCenter)
                    .windowInsetsPadding(WindowInsets.displayCutout)
                    .padding(horizontal = 16.dp, vertical = 14.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    for (i in 0 until total) {
                        val fill = when {
                            i < index -> 1f
                            i > index -> 0f
                            done -> 1f
                            durMs > 0 -> (posMs.toFloat() / durMs).coerceIn(0f, 1f)
                            else -> 0f
                        }
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .height(3.dp)
                                .clip(RoundedCornerShape(2.dp))
                                .background(Color.White.copy(alpha = 0.28f)),
                        ) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth(fill)
                                    .height(3.dp)
                                    .background(FreedomColors.Emerald),
                            )
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    val counter = stringResource(R.string.ui_ad_counter, (index + 1).coerceAtMost(total), total)
                    val leftSecs = if (durMs > 0) {
                        ((durMs - posMs).coerceAtLeast(0) + (total - index - 1) * durMs) / 1000
                    } else {
                        -1
                    }
                    val reward = when {
                        allFailed -> stringResource(R.string.ui_video_unavailable)
                        done -> stringResource(R.string.ui_ad_reward_ready)
                        leftSecs > 0 -> stringResource(R.string.ui_ad_reward_in, leftSecs)
                        else -> ""
                    }
                    Box(
                        modifier = Modifier
                            .weight(1f, fill = false)
                            .clip(RoundedCornerShape(10.dp))
                            .background(Color.Black.copy(alpha = 0.45f))
                            .padding(horizontal = 10.dp, vertical = 6.dp),
                    ) {
                        Text(
                            text = if (reward.isBlank()) counter else "$counter  ·  $reward",
                            color = Color.White,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                    Spacer(Modifier.weight(1f))
                    val closeLabel = stringResource(R.string.ui_ad_close)
                    Box(
                        modifier = Modifier
                            .size(38.dp)
                            .clip(CircleShape)
                            .background(Color.Black.copy(alpha = 0.45f))
                            .clickable(onClickLabel = closeLabel) { requestLeave() }
                            .semantics { contentDescription = closeLabel },
                        contentAlignment = Alignment.Center,
                    ) {
                        FIcon("x", Color.White, size = 18.dp, stroke = 2.2f)
                    }
                }
            }

            if (clickUrl.startsWith("https://") && !askLeave) {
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
                        .windowInsetsPadding(WindowInsets.displayCutout)
                        .padding(bottom = 32.dp),
                ) {
                    Text(stringResource(R.string.ui_ad_more_info), fontWeight = FontWeight.SemiBold)
                }
            }

            // Leaving early: the ad stays paused until the user picks.
            if (askLeave) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color.Black.copy(alpha = 0.62f))
                        .clickable(
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                        ) { },
                    contentAlignment = Alignment.Center,
                ) {
                    Column(
                        modifier = Modifier
                            .padding(horizontal = 28.dp)
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(22.dp))
                            .background(Color(0xFF15181D))
                            .border(1.dp, Color.White.copy(alpha = 0.08f), RoundedCornerShape(22.dp))
                            .padding(22.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.ui_ad_leave_title),
                            color = Color.White,
                            fontSize = 18.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = stringResource(R.string.ui_ad_leave_body),
                            color = Color.White.copy(alpha = 0.72f),
                            fontSize = 14.sp,
                            lineHeight = 20.sp,
                        )
                        Spacer(Modifier.height(20.dp))
                        Button(
                            onClick = { resume() },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = FreedomColors.Emerald,
                                contentColor = Color.Black,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.ui_ad_keep_watching), fontWeight = FontWeight.SemiBold)
                        }
                        Spacer(Modifier.height(6.dp))
                        TextButton(
                            onClick = { finish(false) },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.ui_ad_leave), color = Color.White.copy(alpha = 0.8f))
                        }
                    }
                }
            }
        }
    }
}
