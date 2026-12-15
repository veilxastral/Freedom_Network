// Freedom Network — v2 interface (Dec 2026 redesign).
//
// Tokens, primitives and every screen of the new flow: splash, welcome, VPN permission, the three
// tabs (Connection, Shield, Account) and their subpages. The VPN service, settings codec and cloud
// API are untouched; this file only reads [FreedomSettings] / [VpnSnapshot] and calls back into
// MainActivity through the callbacks of [FreedomNetworkApp].
//
// Motion rules: short (120–320 ms), eased, no bounce beyond a soft spring on press; every
// animation collapses to an instant change when LocalReduceMotion is set.

package com.freedom.network

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.TrafficStats
import android.os.Build
import android.os.Process
import android.view.HapticFeedbackConstants
import androidx.activity.BackEventCompat
import androidx.activity.compose.PredictiveBackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.runtime.key
import androidx.compose.runtime.SideEffect
import androidx.compose.animation.slideOutVertically
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.animation.core.VisibilityThreshold
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.TweenSpec
import androidx.compose.animation.core.SpringSpec
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.Typography
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.edit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale
import kotlin.coroutines.cancellation.CancellationException

// ==================================================================================
// TOKENS
// ==================================================================================

@Immutable
data class FreedomPalette(
    val isDark: Boolean,
    val bg: Color,
    val surface: Color,
    val surface2: Color,
    val line: Color,
    val text: Color,
    val text2: Color,
    val text3: Color,
    val accent: Color,
    val accentInk: Color,
    val accentSoft: Color,
    val warn: Color,
    val gold: Color,
    val inverse: Color,
    val inverseInk: Color,
    val danger: Color,
)

val FreedomDarkPalette = FreedomPalette(
    isDark = true,
    bg = Color(0xFF0E0F11),
    surface = Color(0xFF16181B),
    surface2 = Color(0xFF1D2024),
    line = Color(0xFF25282D),
    text = Color(0xFFF3F3F1),
    text2 = Color(0xFFA1A5AD),
    text3 = Color(0xFF6C717A),
    accent = Color(0xFF3DD68C),
    accentInk = Color(0xFF06140D),
    accentSoft = Color(0x1F3DD68C),
    warn = Color(0xFFF2B84B),
    gold = Color(0xFFE9C77B),
    inverse = Color(0xFFF3F3F1),
    inverseInk = Color(0xFF0E0F11),
    danger = Color(0xFFE5484D),
)

val FreedomLightPalette = FreedomPalette(
    isDark = false,
    bg = Color(0xFFF5F5F2),
    surface = Color(0xFFFFFFFF),
    surface2 = Color(0xFFEFEFEB),
    line = Color(0xFFE3E3DE),
    text = Color(0xFF111213),
    text2 = Color(0xFF5B5F67),
    text3 = Color(0xFF8B8F96),
    accent = Color(0xFF11905A),
    accentInk = Color(0xFFFFFFFF),
    accentSoft = Color(0x1A11905A),
    warn = Color(0xFFB7791F),
    gold = Color(0xFF9A7322),
    inverse = Color(0xFF111213),
    inverseInk = Color(0xFFFFFFFF),
    danger = Color(0xFFD93A3F),
)

/** Holds the active palette. FreedomTheme sets it; [FreedomColors] and the new screens read it. */
object FreedomUi {
    var palette by mutableStateOf(FreedomDarkPalette)
}

val InterFamily = FontFamily(
    Font(R.font.inter_regular, FontWeight.Normal),
    Font(R.font.inter_medium, FontWeight.Medium),
    Font(R.font.inter_semibold, FontWeight.SemiBold),
    Font(R.font.inter_semibold, FontWeight.Bold),
)

val FreedomTypography: Typography = Typography().let { t ->
    Typography(
        displayLarge = t.displayLarge.copy(fontFamily = InterFamily),
        displayMedium = t.displayMedium.copy(fontFamily = InterFamily),
        displaySmall = t.displaySmall.copy(fontFamily = InterFamily),
        headlineLarge = t.headlineLarge.copy(fontFamily = InterFamily),
        headlineMedium = t.headlineMedium.copy(fontFamily = InterFamily),
        headlineSmall = t.headlineSmall.copy(fontFamily = InterFamily),
        titleLarge = t.titleLarge.copy(fontFamily = InterFamily),
        titleMedium = t.titleMedium.copy(fontFamily = InterFamily),
        titleSmall = t.titleSmall.copy(fontFamily = InterFamily),
        bodyLarge = t.bodyLarge.copy(fontFamily = InterFamily),
        bodyMedium = t.bodyMedium.copy(fontFamily = InterFamily),
        bodySmall = t.bodySmall.copy(fontFamily = InterFamily),
        labelLarge = t.labelLarge.copy(fontFamily = InterFamily),
        labelMedium = t.labelMedium.copy(fontFamily = InterFamily),
        labelSmall = t.labelSmall.copy(fontFamily = InterFamily),
    )
}

/** Standard ease for state changes (fast out, gentle settle). */
internal val FEase = CubicBezierEasing(0.2f, 0f, 0f, 1f)

/** Ease for content that leaves: moves off quickly, then settles. */
internal val FExitEase = CubicBezierEasing(0.05f, 0.7f, 0.1f, 1f)

/**
 * The app's motion values in one place, so every screen moves with the same rhythm.
 * Position, size and scale use springs (they can be interrupted and retargeted mid-flight);
 * colour and alpha use short tweens. Every helper below collapses to an instant change when
 * reduce motion is on (the in-app setting or the system animator scale set to off).
 */
internal object FMotion {
    /** Press feedback, colour and icon changes. */
    const val FAST_MS = 140
    /** Content that leaves the screen. */
    const val EXIT_MS = 180
    /** Delay between items when a list first appears, and how many items get one. */
    const val STAGGER_MS = 35
    const val STAGGER_MAX_ITEMS = 6
    /** Distance content travels when the tab changes. */
    val TAB_SHIFT = 8.dp

    fun <T> standard(visibilityThreshold: T? = null): SpringSpec<T> =
        spring(dampingRatio = 0.85f, stiffness = 380f, visibilityThreshold = visibilityThreshold)

    fun <T> emphasis(visibilityThreshold: T? = null): SpringSpec<T> =
        spring(dampingRatio = 0.72f, stiffness = 300f, visibilityThreshold = visibilityThreshold)

    fun <T> fast(delayMillis: Int = 0): TweenSpec<T> = tween(FAST_MS, delayMillis, FEase)

    fun <T> exit(): TweenSpec<T> = tween(EXIT_MS, easing = FExitEase)
}

/** Standard spring, or an instant change under reduce motion. */
@Composable
internal fun <T> fSpring(visibilityThreshold: T? = null): FiniteAnimationSpec<T> =
    if (LocalReduceMotion.current) snap() else FMotion.standard(visibilityThreshold)

/** Emphasised spring (connect button, moments of success), or instant under reduce motion. */
@Composable
internal fun <T> fSpringEmphasis(visibilityThreshold: T? = null): FiniteAnimationSpec<T> =
    if (LocalReduceMotion.current) snap() else FMotion.emphasis(visibilityThreshold)

internal const val PRO_PRICE_LABEL = "$2.99"
internal const val BRAND_PRO = "Pro"

// ==================================================================================
// UI PREFERENCES (kept outside the encrypted settings codec on purpose: purely cosmetic)
// ==================================================================================

class FreedomUiPrefs(context: Context) {
    private val sp = context.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    private val _themeMode = MutableStateFlow(sp.getInt(K_THEME, THEME_SYSTEM))
    private val _autoConnect = MutableStateFlow(sp.getBoolean(K_AUTO_CONNECT, false))
    private val _permissionIntroDone = MutableStateFlow(sp.getBoolean(K_PERMISSION_INTRO, false))

    val themeMode: StateFlow<Int> = _themeMode
    val autoConnect: StateFlow<Boolean> = _autoConnect
    val permissionIntroDone: StateFlow<Boolean> = _permissionIntroDone

    fun setThemeMode(mode: Int) {
        _themeMode.value = mode
        sp.edit { putInt(K_THEME, mode) }
    }

    fun setAutoConnect(enabled: Boolean) {
        _autoConnect.value = enabled
        sp.edit { putBoolean(K_AUTO_CONNECT, enabled) }
    }

    fun setPermissionIntroDone() {
        _permissionIntroDone.value = true
        sp.edit { putBoolean(K_PERMISSION_INTRO, true) }
    }

    companion object {
        const val THEME_SYSTEM = 0
        const val THEME_DARK = 1
        const val THEME_LIGHT = 2
        private const val FILE = "freedom_ui"
        private const val K_THEME = "theme_mode"
        private const val K_AUTO_CONNECT = "auto_connect_on_open"
        private const val K_PERMISSION_INTRO = "permission_intro_done"
    }
}

// ==================================================================================
// PRIMITIVES
// ==================================================================================

// Line icons: Lucide 1.92.0 (ISC licence, lucide.dev), one path each on a 24-unit grid.
private val IconPaths: Map<String, String> = mapOf(
    "power" to "M12 2v10 M18.4 6.6a9 9 0 1 1-12.77.04",
    "shield" to "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z",
    "shieldcheck" to "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z m9 12 2 2 4-4",
    "pulse" to "M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2",
    "user" to "M7 8a5 5 0 1 0 10 0a5 5 0 1 0 -10 0 M20 21a8 8 0 0 0-16 0",
    "chev" to "m9 18 6-6-6-6",
    "back" to "m15 18-6-6 6-6",
    "lock" to "M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-7a2 2 0 0 1 2 -2Z M7 11V7a5 5 0 0 1 10 0v4",
    "play" to "M5 5a2 2 0 0 1 3.008-1.728l11.997 6.998a2 2 0 0 1 .003 3.458l-12 7A2 2 0 0 1 5 19z",
    "check" to "M20 6 9 17l-5-5",
    "doc" to "M6 22a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h8a2.4 2.4 0 0 1 1.704.706l3.588 3.588A2.4 2.4 0 0 1 20 8v12a2 2 0 0 1-2 2z M14 2v5a1 1 0 0 0 1 1h5 M10 9H8 M16 13H8 M16 17H8",
    "apps" to "M4 3h5a1 1 0 0 1 1 1v5a1 1 0 0 1 -1 1h-5a1 1 0 0 1 -1 -1v-5a1 1 0 0 1 1 -1Z M15 3h5a1 1 0 0 1 1 1v5a1 1 0 0 1 -1 1h-5a1 1 0 0 1 -1 -1v-5a1 1 0 0 1 1 -1Z M15 14h5a1 1 0 0 1 1 1v5a1 1 0 0 1 -1 1h-5a1 1 0 0 1 -1 -1v-5a1 1 0 0 1 1 -1Z M4 14h5a1 1 0 0 1 1 1v5a1 1 0 0 1 -1 1h-5a1 1 0 0 1 -1 -1v-5a1 1 0 0 1 1 -1Z",
    "phone" to "M8 2h8a2 2 0 0 1 2 2v16a2 2 0 0 1 -2 2h-8a2 2 0 0 1 -2 -2v-16a2 2 0 0 1 2 -2Z M12 18h.01",
    "key" to "M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z M16 7.5a0.5 0.5 0 1 0 1 0a0.5 0.5 0 1 0 -1 0",
    "down" to "M12 5v14 m19 12-7 7-7-7",
    "up" to "m5 12 7-7 7 7 M12 19V5",
    "search" to "m21 21-4.34-4.34 M3 11a8 8 0 1 0 16 0a8 8 0 1 0 -16 0",
    "sliders" to "M10 5H3 M12 19H3 M14 3v4 M16 17v4 M21 12h-9 M21 19h-5 M21 5h-7 M8 10v4 M8 12H3",
    "x" to "M18 6 6 18 m6 6 12 12",
    "bell" to "M10.268 21a2 2 0 0 0 3.464 0 M3.262 15.326A1 1 0 0 0 4 17h16a1 1 0 0 0 .74-1.673C19.41 13.956 18 12.499 18 8A6 6 0 0 0 6 8c0 4.499-1.411 5.956-2.738 7.326",
    "route" to "M9 5h8.5a1 1 0 0 1 0 7h-11a1 1 0 0 0 0 7H15 M15 19a3 3 0 1 0 6 0a3 3 0 1 0 -6 0 M3 5a3 3 0 1 0 6 0a3 3 0 1 0 -6 0",
    "globe" to "M2 12a10 10 0 1 0 20 0a10 10 0 1 0 -20 0 M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20 M2 12h20",
    "gear" to "M9.671 4.136a2.34 2.34 0 0 1 4.659 0 2.34 2.34 0 0 0 3.319 1.915 2.34 2.34 0 0 1 2.33 4.033 2.34 2.34 0 0 0 0 3.831 2.34 2.34 0 0 1-2.33 4.033 2.34 2.34 0 0 0-3.319 1.915 2.34 2.34 0 0 1-4.659 0 2.34 2.34 0 0 0-3.32-1.915 2.34 2.34 0 0 1-2.33-4.033 2.34 2.34 0 0 0 0-3.831A2.34 2.34 0 0 1 6.35 6.051a2.34 2.34 0 0 0 3.319-1.915 M9 12a3 3 0 1 0 6 0a3 3 0 1 0 -6 0",
    "out" to "m16 17 5-5-5-5 M21 12H9 M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4",
    "game" to "M6 11h4 M8 9v4 M15 12h.01 M18 10h.01 M17.32 5H6.68a4 4 0 0 0-3.978 3.59l-.017.152C2.604 9.416 2 14.456 2 16a3 3 0 0 0 3 3c1 0 1.5-.5 2-1l1.414-1.414A2 2 0 0 1 9.828 16h4.344a2 2 0 0 1 1.414.586L17 18c.5.5 1 1 2 1a3 3 0 0 0 3-3c0-1.545-.604-6.584-.685-7.258q-.01-.075-.017-.151A4 4 0 0 0 17.32 5",
    "gift" to "M12 7v14 M20 11v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-8 M7.5 7a1 1 0 0 1 0-5A4.8 8 0 0 1 12 7a4.8 8 0 0 1 4.5-5 1 1 0 0 1 0 5 M4 7h16a1 1 0 0 1 1 1v2a1 1 0 0 1 -1 1h-16a1 1 0 0 1 -1 -1v-2a1 1 0 0 1 1 -1Z",
    "ban" to "M2 12a10 10 0 1 0 20 0a10 10 0 1 0 -20 0 M4.929 4.929 19.07 19.071",
    "sparkle" to "M11.017 2.814a1 1 0 0 1 1.966 0l1.051 5.558a2 2 0 0 0 1.594 1.594l5.558 1.051a1 1 0 0 1 0 1.966l-5.558 1.051a2 2 0 0 0-1.594 1.594l-1.051 5.558a1 1 0 0 1-1.966 0l-1.051-5.558a2 2 0 0 0-1.594-1.594l-5.558-1.051a1 1 0 0 1 0-1.966l5.558-1.051a2 2 0 0 0 1.594-1.594z M20 2v4 M22 4h-4 M2 20a2 2 0 1 0 4 0a2 2 0 1 0 -4 0",
)

/** Line icon drawn from the design's 24-unit paths; [stroke] is in dp at the drawn size. */
@Composable
internal fun FIcon(
    name: String,
    tint: Color,
    modifier: Modifier = Modifier,
    size: Dp = 20.dp,
    stroke: Float = 1.7f,
) {
    val path = remember(name) {
        PathParser().parsePathString(IconPaths[name] ?: IconPaths.getValue("x")).toPath()
    }
    Canvas(modifier.size(size)) {
        val k = this.size.minDimension / 24f
        val width = stroke.dp.toPx() / k
        scale(k, k, pivot = Offset.Zero) {
            drawPath(
                path = path,
                color = tint,
                style = Stroke(width = width, cap = StrokeCap.Round, join = StrokeJoin.Round),
            )
        }
    }
}

/** The Freedom mark: an open ring with one dot leaving through the gap. */
@Composable
internal fun FreedomMark(
    tint: Color,
    modifier: Modifier = Modifier,
    size: Dp = 24.dp,
    sweepFraction: Float = 1f,
) {
    Canvas(modifier.size(size)) {
        val r = this.size.minDimension / 2f * 0.86f
        val sw = r * 0.28f
        val c = Offset(this.size.width / 2f, this.size.height / 2f)
        drawArc(
            color = tint,
            startAngle = -15f,
            sweepAngle = 300f * sweepFraction.coerceIn(0f, 1f),
            useCenter = false,
            topLeft = Offset(c.x - r, c.y - r),
            size = Size(r * 2, r * 2),
            style = Stroke(width = sw, cap = StrokeCap.Round),
        )
        if (sweepFraction >= 0.999f) {
            val a = Math.toRadians(-45.0)
            drawCircle(
                color = tint,
                radius = sw * 0.5f,
                center = Offset(c.x + r * kotlin.math.cos(a).toFloat(), c.y + r * kotlin.math.sin(a).toFloat()),
            )
        }
    }
}

/** Google "G" in the brand's four colours, drawn as arcs so no image asset is needed. */
@Composable
internal fun GoogleMark(modifier: Modifier = Modifier, size: Dp = 18.dp) {
    Canvas(modifier.size(size)) {
        val sw = this.size.minDimension * 0.19f
        val r = this.size.minDimension / 2f - sw / 2f
        val tl = Offset(this.size.width / 2f - r, this.size.height / 2f - r)
        val sz = Size(r * 2, r * 2)
        val st = Stroke(width = sw, cap = StrokeCap.Butt)
        drawArc(Color(0xFFEA4335), -150f, 105f, false, tl, sz, style = st)
        drawArc(Color(0xFFFBBC05), 150f, 60f, false, tl, sz, style = st)
        drawArc(Color(0xFF34A853), 45f, 105f, false, tl, sz, style = st)
        drawArc(Color(0xFF4285F4), -45f, 90f, false, tl, sz, style = st)
        drawLine(
            color = Color(0xFF4285F4),
            start = Offset(this.size.width / 2f, this.size.height / 2f),
            end = Offset(this.size.width / 2f + r + sw / 2f, this.size.height / 2f),
            strokeWidth = sw,
        )
    }
}

/** Scale that follows the press state of [source] with a soft spring (none with reduced motion). */
@Composable
internal fun rememberPressScale(source: MutableInteractionSource, pressedScale: Float = 0.97f): Float {
    val reduceMotion = LocalReduceMotion.current
    val pressed by source.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed && !reduceMotion) pressedScale else 1f,
        animationSpec = if (reduceMotion) snap() else spring(dampingRatio = 0.7f, stiffness = 900f),
        label = "pressScale",
    )
    return scale
}

@Composable
internal fun fTween(durationMillis: Int = 220): androidx.compose.animation.core.FiniteAnimationSpec<Float> =
    if (LocalReduceMotion.current) snap() else tween(durationMillis, easing = FEase)

@Composable
internal fun FButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    primary: Boolean = true,
    enabled: Boolean = true,
    height: Dp = 52.dp,
    leadingIcon: String? = null,
    googleMark: Boolean = false,
) {
    val p = FreedomUi.palette
    val source = remember { MutableInteractionSource() }
    val scale = rememberPressScale(source)
    val alpha by animateFloatAsState(if (enabled) 1f else 0.45f, fTween(160), label = "btnAlpha")
    val shape = RoundedCornerShape(16.dp)
    val ink = when {
        primary && googleMark -> p.inverseInk
        primary -> FStudio.GradientInk
        else -> p.text
    }
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(height)
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
                this.alpha = alpha
            }
            .clip(shape)
            .then(
                when {
                    // Google's own button stays neutral, as its brand rules ask.
                    primary && googleMark -> Modifier.background(p.inverse)
                    primary -> Modifier.background(FStudio.accent())
                    else -> Modifier.fGlass(shape)
                },
            )
            .clickable(
                interactionSource = source,
                indication = null,
                enabled = enabled,
                role = Role.Button,
                onClick = onClick,
            ),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (googleMark) {
            GoogleMark()
            Spacer(Modifier.width(10.dp))
        } else if (leadingIcon != null) {
            FIcon(leadingIcon, ink, size = 16.dp, stroke = 1.8f)
            Spacer(Modifier.width(8.dp))
        }
        Text(
            text = label,
            color = ink,
            fontSize = 15.5.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
internal fun FTextLink(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    color: Color = FreedomUi.palette.text2,
    fontSize: Float = 15f,
) {
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val a by animateFloatAsState(if (pressed) 0.55f else 1f, fTween(120), label = "linkAlpha")
    Text(
        text = label,
        color = color,
        fontSize = fontSize.sp,
        fontWeight = FontWeight.SemiBold,
        textAlign = TextAlign.Center,
        modifier = modifier
            .graphicsLayer { alpha = a }
            .clip(RoundedCornerShape(8.dp))
            .clickable(interactionSource = source, indication = null, role = Role.Button, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp),
    )
}

@Composable
internal fun FChip(
    label: String,
    color: Color,
    modifier: Modifier = Modifier,
    outlined: Boolean = false,
    onClick: (() -> Unit)? = null,
) {
    val p = FreedomUi.palette
    val shape = RoundedCornerShape(12.dp)
    val source = remember { MutableInteractionSource() }
    val scale = rememberPressScale(source, 0.95f)
    Box(
        modifier = modifier
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
            }
            .clip(shape)
            .fGlass(shape, strong = !outlined)
            .then(
                if (onClick != null) {
                    Modifier.clickable(interactionSource = source, indication = null, role = Role.Button, onClick = onClick)
                } else {
                    Modifier
                },
            )
            .padding(horizontal = 11.dp, vertical = 5.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(text = label, color = color, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}

/** Pill switch, 46×28, accent when on. Animated thumb and track. */
@Composable
internal fun FToggle(
    checked: Boolean,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val p = FreedomUi.palette
    val reduceMotion = LocalReduceMotion.current
    val x by animateDpAsState(
        targetValue = if (checked) 20.dp else 2.dp,
        animationSpec = if (reduceMotion) snap() else spring(dampingRatio = 0.82f, stiffness = 700f),
        label = "toggleThumb",
    )
    val track by animateColorAsState(
        targetValue = if (checked) Color.Transparent else p.surface2,
        animationSpec = if (reduceMotion) snap() else FMotion.fast(),
        label = "toggleTrack",
    )
    val lit by animateFloatAsState(if (checked) 1f else 0f, if (reduceMotion) snap() else FMotion.fast(), label = "toggleLit")
    val thumb by animateColorAsState(
        targetValue = if (checked) Color.White else p.text2,
        animationSpec = if (reduceMotion) snap() else FMotion.fast(),
        label = "toggleThumbColor",
    )
    val shape = RoundedCornerShape(14.dp)
    Box(
        modifier = modifier
            .size(46.dp, 28.dp)
            .graphicsLayer { alpha = if (enabled) 1f else 0.45f }
            .clip(shape)
            .background(track)
            .drawBehind { if (lit > 0.01f) drawRect(brush = FStudio.accent(), alpha = lit) }
            .then(if (!checked) Modifier.border(1.dp, p.line, shape) else Modifier),
    ) {
        Box(
            modifier = Modifier
                .offset(x = x, y = 2.dp)
                .size(24.dp)
                .clip(CircleShape)
                .background(thumb),
        )
    }
}

@Composable
internal fun FSectionLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text.uppercase(Locale.getDefault()),
        color = FreedomUi.palette.text3,
        fontSize = 11.5.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = 0.8.sp,
        modifier = modifier.padding(start = 28.dp, end = 28.dp, top = 26.dp, bottom = 10.dp),
    )
}

@Composable
internal fun FGroup(
    modifier: Modifier = Modifier,
    featured: Boolean = false,
    content: @Composable ColumnScope.() -> Unit,
) {
    val p = FreedomUi.palette
    val shape = RoundedCornerShape(20.dp)
    Column(
        modifier = modifier
            .padding(horizontal = 20.dp)
            .fillMaxWidth()
            .clip(shape)
            .then(if (featured) Modifier.fGradientEdge(shape, pro = true, width = 1.dp, tint = 0.08f) else Modifier.fGlass(shape))
            // Rows added or removed (devices, passkeys) grow and shrink the card on a spring.
            .animateContentSize(fSpring(IntSize.VisibilityThreshold)),
        content = content,
    )
}

/**
 * Wraps one list row so it slides up into place the first time it is shown. Rows further down
 * wait a little longer (35 ms each, for the first six), so a list reads top to bottom.
 */
@Composable
internal fun FEnterItem(index: Int, content: @Composable () -> Unit) {
    val reduceMotion = LocalReduceMotion.current
    val shown = remember { Animatable(if (reduceMotion) 1f else 0f) }
    LaunchedEffect(Unit) {
        if (!reduceMotion) {
            val delay = FMotion.STAGGER_MS * index.coerceIn(0, FMotion.STAGGER_MAX_ITEMS)
            shown.animateTo(1f, tween(280, delayMillis = delay, easing = FEase))
        }
    }
    val shift = with(LocalDensity.current) { 12.dp.toPx() }
    Column(
        Modifier.graphicsLayer {
            alpha = shown.value
            translationY = (1f - shown.value) * shift
        },
    ) { content() }
}

/**
 * Numbers that roll digit by digit when they change (ping, traffic), instead of jumping.
 * Digits use tabular figures so the line keeps its width while it rolls.
 */
@Composable
internal fun FRollingText(
    text: String,
    color: Color,
    fontSize: Float,
    modifier: Modifier = Modifier,
    weight: FontWeight = FontWeight.Normal,
) {
    val reduceMotion = LocalReduceMotion.current
    var previous by remember { mutableStateOf(text) }
    val rising = remember(text) { leadingNumber(text) >= leadingNumber(previous) }
    SideEffect { previous = text }
    val style = TextStyle(
        color = color,
        fontSize = fontSize.sp,
        fontWeight = weight,
        fontFeatureSettings = "tnum",
    )
    Row(modifier) {
        text.forEachIndexed { i, ch ->
            key(i) {
                AnimatedContent(
                    targetState = ch,
                    transitionSpec = {
                        if (reduceMotion || !ch.isDigit()) {
                            EnterTransition.None togetherWith ExitTransition.None
                        } else {
                            val dir = if (rising) 1 else -1
                            (slideInVertically(FMotion.standard(IntOffset.VisibilityThreshold)) { dir * it } + fadeIn(FMotion.fast())) togetherWith
                                (slideOutVertically(FMotion.exit()) { -dir * it } + fadeOut(FMotion.fast()))
                        }
                    },
                    label = "rollDigit",
                ) { c -> Text(text = c.toString(), style = style, maxLines = 1) }
            }
        }
    }
}

private fun leadingNumber(s: String): Double =
    Regex("""[0-9]+(?:[.,][0-9]+)?""").find(s)?.value?.replace(',', '.')?.toDoubleOrNull() ?: 0.0

@Composable
internal fun FDivider(inset: Dp = 16.dp) {
    Box(
        Modifier
            .padding(start = inset)
            .fillMaxWidth()
            .height(1.dp)
            .background(FreedomUi.palette.line),
    )
}

/**
 * One row of a group: optional icon tile, title, optional subtitle, and at the end either a
 * value + chevron, a toggle, or nothing.
 */
@Composable
internal fun FRow(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    icon: String? = null,
    value: String? = null,
    valueColor: Color = FreedomUi.palette.text2,
    toggle: Boolean? = null,
    chevron: Boolean = toggle == null,
    enabled: Boolean = true,
    titleColor: Color = FreedomUi.palette.text,
    onClick: (() -> Unit)? = null,
) {
    val p = FreedomUi.palette
    val base = Modifier
        .fillMaxWidth()
        .heightIn(min = if (subtitle != null) 66.dp else 54.dp)
    val clickMod = when {
        onClick == null -> Modifier
        toggle != null -> Modifier.toggleable(
            value = toggle,
            enabled = enabled,
            role = Role.Switch,
            onValueChange = { onClick() },
        )
        else -> Modifier.clickable(enabled = enabled, role = Role.Button, onClick = onClick)
    }
    Row(
        modifier = modifier
            .then(base)
            .then(clickMod)
            .padding(start = 16.dp, end = 16.dp, top = 10.dp, bottom = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (icon != null) {
            Box(
                modifier = Modifier
                    .size(30.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(p.surface2),
                contentAlignment = Alignment.Center,
            ) {
                FIcon(icon, p.text, size = 18.dp)
            }
            Spacer(Modifier.width(14.dp))
        }
        Column(Modifier.weight(1f)) {
            Text(
                text = title,
                color = if (enabled) titleColor else p.text3,
                fontSize = 15.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            if (subtitle != null) {
                Spacer(Modifier.height(2.dp))
                Text(text = subtitle, color = p.text2, fontSize = 12.5.sp, lineHeight = 16.sp)
            }
        }
        if (value != null) {
            Spacer(Modifier.width(10.dp))
            Text(text = value, color = valueColor, fontSize = 14.sp, fontWeight = FontWeight.Medium, maxLines = 1)
        }
        if (toggle != null) {
            Spacer(Modifier.width(12.dp))
            FToggle(checked = toggle, enabled = enabled)
        } else if (chevron && onClick != null) {
            Spacer(Modifier.width(8.dp))
            FIcon("chev", p.text3, size = 18.dp, stroke = 1.8f)
        }
    }
}

/** Large page title with an optional subtitle; animated subtitle swap. */
@Composable
internal fun FPageTitle(title: String, subtitle: String?, modifier: Modifier = Modifier) {
    val p = FreedomUi.palette
    Column(modifier.padding(start = 24.dp, end = 24.dp, top = 20.dp)) {
        Text(
            text = title,
            color = p.text,
            fontSize = 30.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-0.6).sp,
        )
        if (subtitle != null) {
            Spacer(Modifier.height(4.dp))
            FCrossText(subtitle, color = p.text2, fontSize = 14.5f)
        }
    }
}

/** Text that cross-fades (with a 6dp lift) when its value changes. */
@Composable
internal fun FCrossText(
    text: String,
    color: Color,
    fontSize: Float,
    modifier: Modifier = Modifier,
    weight: FontWeight = FontWeight.Normal,
    letterSpacing: Float = 0f,
) {
    val reduceMotion = LocalReduceMotion.current
    AnimatedContent(
        targetState = text,
        transitionSpec = {
            if (reduceMotion) {
                EnterTransition.None togetherWith ExitTransition.None
            } else {
                (fadeIn(tween(220, delayMillis = 60, easing = FEase)) + slideInVertically(tween(260, easing = FEase)) { it / 5 }) togetherWith
                    fadeOut(tween(120))
            }
        },
        label = "crossText",
        modifier = modifier,
    ) { value ->
        Text(
            text = value,
            color = color,
            fontSize = fontSize.sp,
            fontWeight = weight,
            letterSpacing = letterSpacing.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** Subpage scaffold: back arrow, large title, optional subtitle, scrolling body. */
@Composable
internal fun FSubpage(
    title: String,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    scrollable: Boolean = true,
    content: @Composable ColumnScope.() -> Unit,
) {
    val p = FreedomUi.palette
    val backLabel = stringResource(R.string.ui_back)
    val reduceMotion = LocalReduceMotion.current
    // Predictive back (Android 14+): while the back gesture is held the page shrinks and leans
    // toward the edge it is being swiped from, so the user sees where back will take them.
    // Older versions and a cancelled gesture simply leave the page as it was.
    var backProgress by remember { mutableFloatStateOf(0f) }
    var fromLeftEdge by remember { mutableStateOf(true) }
    PredictiveBackHandler { events ->
        try {
            events.collect { e ->
                backProgress = e.progress
                fromLeftEdge = e.swipeEdge == BackEventCompat.EDGE_LEFT
            }
            onBack()
        } catch (e: CancellationException) {
            backProgress = 0f
            throw e
        }
    }
    Column(
        modifier = modifier
            .fillMaxSize()
            .graphicsLayer {
                val t = if (reduceMotion) 0f else backProgress
                if (t > 0f) {
                    val s = 1f - 0.08f * t
                    scaleX = s
                    scaleY = s
                    translationX = (if (fromLeftEdge) 1f else -1f) * 16.dp.toPx() * t
                    shape = RoundedCornerShape(28.dp * t)
                    clip = true
                }
            }
            .fAurora(),
    ) {
        Box(
            modifier = Modifier
                .padding(start = 6.dp, top = 4.dp)
                .size(44.dp)
                .clip(CircleShape)
                .clickable(role = Role.Button, onClick = onBack)
                .semantics { contentDescription = backLabel },
            contentAlignment = Alignment.Center,
        ) {
            FIcon("back", p.text, size = 24.dp, stroke = 1.9f)
        }
        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .then(if (scrollable) Modifier.verticalScroll(rememberScrollState()) else Modifier),
        ) {
            Column(Modifier.padding(start = 24.dp, end = 24.dp, top = 8.dp)) {
                Text(
                    text = title,
                    color = p.text,
                    fontSize = 28.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = (-0.6).sp,
                )
                if (subtitle != null) {
                    Spacer(Modifier.height(4.dp))
                    Text(text = subtitle, color = p.text2, fontSize = 14.sp, lineHeight = 19.sp)
                }
            }
            content()
            Spacer(Modifier.height(28.dp))
        }
    }
}

/** Haptic tick via the view, so it works on every API level we support (30+). */
@Composable
internal fun rememberHaptic(): (Int) -> Unit {
    val view = LocalView.current
    return remember(view) { { constant: Int -> view.performHapticFeedback(constant) } }
}
