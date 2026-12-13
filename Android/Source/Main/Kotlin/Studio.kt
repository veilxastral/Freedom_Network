// Freedom Network: studio layer (Dec 2026).
//
// The visual engine shared by every screen. It has three parts:
//  - an animated background: slow drifting colour fields that follow the connection state, a
//    vignette and a fine film grain so the gradients never band;
//  - glass surfaces: translucent fills with a lit top edge, so cards sit on the background
//    instead of being flat grey boxes;
//  - the brand gradients (green to teal, and green to teal to violet for Pro).
//
// Everything here only draws. Under reduce motion the background stops moving and stays as a
// still image. The engine caps itself at about 30 frames a second and stops when the app is
// not on screen, because the frame clock stops then.

package com.freedom.network

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.runtime.withFrameMillis
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.ImageShader
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.ShaderBrush
import androidx.compose.ui.graphics.TileMode
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.sin
import kotlin.random.Random

// ==================================================================================
// BRAND GRADIENTS
// ==================================================================================

internal object FStudio {
    val Green = Color(0xFF46E08F)
    val Teal = Color(0xFF2EC5D3)
    val Violet = Color(0xFF8B7BFF)
    val Amber = Color(0xFFF2B84B)
    val Coral = Color(0xFFFF6B6B)

    /** Ink that reads on the brand gradient in both themes. */
    val GradientInk = Color(0xFF04150D)

    val accentColors = listOf(Green, Teal)
    val proColors = listOf(Green, Teal, Violet)

    fun accent(): Brush = Brush.linearGradient(accentColors)
    fun pro(): Brush = Brush.linearGradient(proColors)
    fun accentSweep(): Brush = Brush.sweepGradient(listOf(Green, Teal, Violet, Green))
}

/** Glass tones for the active palette. */
@Stable
internal class FGlass(val fill: Color, val fillStrong: Color, val edgeTop: Color, val edgeBottom: Color)

internal fun glassFor(p: FreedomPalette): FGlass = if (p.isDark) {
    FGlass(
        fill = Color(0x9E16181B),
        fillStrong = Color(0xD11A1D21),
        edgeTop = Color(0x2EFFFFFF),
        edgeBottom = Color(0x0FFFFFFF),
    )
} else {
    FGlass(
        fill = Color(0xB8FFFFFF),
        fillStrong = Color(0xE6FFFFFF),
        edgeTop = Color(0xF2FFFFFF),
        edgeBottom = Color(0x14000000),
    )
}

/** A translucent card surface with a lit top edge. */
internal fun Modifier.fGlass(shape: Shape, strong: Boolean = false, borderWidth: Dp = 1.dp): Modifier {
    val g = glassFor(FreedomUi.palette)
    return this
        .background(if (strong) g.fillStrong else g.fill, shape)
        .border(borderWidth, Brush.verticalGradient(listOf(g.edgeTop, g.edgeBottom)), shape)
}

/** A surface whose border is the brand gradient, for the selected or featured item. */
internal fun Modifier.fGradientEdge(shape: Shape, pro: Boolean = false, width: Dp = 1.5.dp, tint: Float = 0.10f): Modifier {
    val colors = if (pro) FStudio.proColors else FStudio.accentColors
    return this
        .background(glassFor(FreedomUi.palette).fillStrong, shape)
        .background(Brush.linearGradient(colors.map { it.copy(alpha = tint) }), shape)
        .border(width, Brush.linearGradient(colors), shape)
}

// ==================================================================================
// BACKGROUND ENGINE
// ==================================================================================

/** What the background should express: how lit it is, and in which colour. */
internal enum class AuroraMood { IDLE, WORKING, PROTECTED, ALERT }

@Stable
internal class AuroraState {
    /** Seconds of drift. */
    var time by mutableFloatStateOf(0f)
    /** 0 = calm and neutral, 1 = fully lit in the mood colour. */
    var energy by mutableFloatStateOf(0f)
    var mood by mutableStateOf(FStudio.Teal)
}

internal val LocalAurora = staticCompositionLocalOf<AuroraState?> { null }

/** Drives one shared [AuroraState] and provides it to [content]. */
@Composable
internal fun AuroraHost(mood: AuroraMood, content: @Composable () -> Unit) {
    val reduceMotion = LocalReduceMotion.current
    val state = remember { AuroraState() }
    val targetColor = when (mood) {
        AuroraMood.IDLE -> FStudio.Teal
        AuroraMood.WORKING -> FStudio.Amber
        AuroraMood.PROTECTED -> FStudio.Green
        AuroraMood.ALERT -> FStudio.Coral
    }
    val color by animateColorAsState(targetColor, if (reduceMotion) snap() else tween(1400), label = "auroraMood")
    val energy by animateFloatAsState(
        targetValue = when (mood) {
            AuroraMood.IDLE -> 0.35f
            AuroraMood.WORKING -> 0.7f
            AuroraMood.PROTECTED -> 1f
            AuroraMood.ALERT -> 0.8f
        },
        animationSpec = if (reduceMotion) snap() else tween(1600),
        label = "auroraEnergy",
    )
    SideEffect {
        state.mood = color
        state.energy = energy
    }
    LaunchedEffect(reduceMotion) {
        if (reduceMotion) return@LaunchedEffect
        var last = 0L
        var start = -1L
        while (true) {
            withFrameMillis { now ->
                if (start < 0) start = now
                // About 30 frames a second is plenty for something this slow.
                if (now - last >= 33L) {
                    last = now
                    state.time = (now - start) / 1000f
                }
            }
        }
    }
    CompositionLocalProvider(LocalAurora provides state) {
        content()
    }
}

private var grainBitmap: ImageBitmap? = null
private var grainBrushCache: ShaderBrush? = null

private fun grainBrush(): ShaderBrush =
    grainBrushCache ?: ShaderBrush(ImageShader(grain(), TileMode.Repeated, TileMode.Repeated)).also { grainBrushCache = it }

/** A small tile of soft random noise, made once. Laid over gradients it removes banding. */
private fun grain(): ImageBitmap {
    grainBitmap?.let { return it }
    val size = 96
    val rnd = Random(7)
    val px = IntArray(size * size) {
        val v = rnd.nextInt(256)
        val a = rnd.nextInt(18, 46)
        (a shl 24) or (v shl 16) or (v shl 8) or v
    }
    val bmp = android.graphics.Bitmap.createBitmap(px, size, size, android.graphics.Bitmap.Config.ARGB_8888)
    return bmp.asImageBitmap().also { grainBitmap = it }
}

/**
 * Paints the animated background behind the content: base colour, drifting colour fields,
 * a vignette and grain. With no [AuroraHost] above it, it paints a still version.
 */
@Composable
internal fun Modifier.fAurora(): Modifier {
    val state = LocalAurora.current
    val p = FreedomUi.palette
    return this.drawBehind { drawAurora(p, state) }
}

private fun DrawScope.drawAurora(p: FreedomPalette, state: AuroraState?) {
    val t = state?.time ?: 0f
    val energy = state?.energy ?: 0.35f
    val mood = state?.mood ?: FStudio.Teal
    val w = size.width
    val h = size.height
    val big = max(w, h)
    drawRect(p.bg)

    val dark = p.isDark
    // Strength of the fields. Light mode uses softer, pastel fields.
    val base = if (dark) 0.20f else 0.16f
    val lit = base + (if (dark) 0.22f else 0.14f) * energy

    fun field(color: Color, alpha: Float, cx: Float, cy: Float, radius: Float) {
        val c = Offset(cx * w, cy * h)
        drawRect(
            brush = Brush.radialGradient(
                colors = listOf(color.copy(alpha = alpha), color.copy(alpha = alpha * 0.35f), Color.Transparent),
                center = c,
                radius = radius,
            ),
        )
    }

    val tau = (2 * PI).toFloat()
    // Each field moves on its own slow loop (periods of 34 to 58 seconds), so the pattern
    // never visibly repeats.
    val a = t * tau / 46f
    val b = t * tau / 58f
    val c = t * tau / 34f
    // The mood field: the colour of the current state, high on the screen behind the orb.
    field(mood, lit, 0.5f + 0.10f * sin(a), 0.30f + 0.05f * cos(b), big * (0.55f + 0.08f * energy))
    // Cool companion fields that keep the background alive even when idle.
    field(FStudio.Teal, base * 0.9f, 0.10f + 0.10f * cos(b), 0.08f + 0.06f * sin(c), big * 0.50f)
    field(FStudio.Violet, base * (if (dark) 0.85f else 0.6f), 0.92f + 0.08f * sin(c), 0.62f + 0.10f * cos(a), big * 0.55f)
    field(FStudio.Green, base * 0.55f * (0.4f + energy), 0.20f + 0.08f * sin(b + 1f), 0.95f + 0.04f * cos(c), big * 0.45f)

    // Vignette: pulls the eye to the middle and keeps the edges calm under the system bars.
    drawRect(
        brush = Brush.radialGradient(
            colors = listOf(Color.Transparent, p.bg.copy(alpha = if (dark) 0.55f else 0.35f)),
            center = Offset(w / 2f, h * 0.42f),
            radius = big * 0.85f,
        ),
    )
    // Film grain.
    drawRect(
        brush = grainBrush(),
        alpha = if (dark) 0.55f else 0.35f,
    )
}
