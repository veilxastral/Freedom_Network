// Freedom Network: studio layer (Dec 2026).
//
// The visual engine shared by every screen. It has three parts:
//  - an animated background: slow drifting colour fields that follow the connection state, a
//    vignette and a fine film grain so the gradients never band. On Android 13 and later one AGSL
//    shader draws it on the GPU, with the fields softly bent by flowing noise and dithered so
//    they never band; older versions (and any device whose shader fails) draw the same fields
//    with plain gradients;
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
import androidx.compose.ui.graphics.toArgb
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
    val dark = p.isDark
    // Strength of the fields. Light mode uses softer, pastel fields.
    val base = if (dark) 0.20f else 0.16f
    val lit = base + (if (dark) 0.22f else 0.14f) * energy

    val tau = (2 * PI).toFloat()
    // Each field moves on its own slow loop (periods of 34 to 58 seconds), so the pattern
    // never visibly repeats.
    val a = t * tau / 46f
    val b = t * tau / 58f
    val c = t * tau / 34f
    val fields = auroraFields
    // The mood field: the colour of the current state, high on the screen behind the orb.
    fields[0].set(mood, lit, 0.5f + 0.10f * sin(a), 0.30f + 0.05f * cos(b), 0.55f + 0.08f * energy)
    // Cool companion fields that keep the background alive even when idle.
    fields[1].set(FStudio.Teal, base * 0.9f, 0.10f + 0.10f * cos(b), 0.08f + 0.06f * sin(c), 0.50f)
    fields[2].set(FStudio.Violet, base * (if (dark) 0.85f else 0.6f), 0.92f + 0.08f * sin(c), 0.62f + 0.10f * cos(a), 0.55f)
    fields[3].set(FStudio.Green, base * 0.55f * (0.4f + energy), 0.20f + 0.08f * sin(b + 1f), 0.95f + 0.04f * cos(c), 0.45f)
    val vignette = if (dark) 0.55f else 0.35f

    val gpu = if (android.os.Build.VERSION.SDK_INT >= 33) {
        AuroraShader.brush(w, h, big, t, p.bg, fields, vignette)
    } else null
    if (gpu != null) {
        drawRect(gpu)
    } else {
        drawRect(p.bg)
        for (f in fields) {
            drawRect(
                brush = Brush.radialGradient(
                    colors = listOf(f.color.copy(alpha = f.alpha), f.color.copy(alpha = f.alpha * 0.35f), Color.Transparent),
                    center = Offset(f.x * w, f.y * h),
                    radius = big * f.radius,
                ),
            )
        }
        // Vignette: pulls the eye to the middle and keeps the edges calm under the system bars.
        drawRect(
            brush = Brush.radialGradient(
                colors = listOf(Color.Transparent, p.bg.copy(alpha = vignette)),
                center = Offset(w / 2f, h * 0.42f),
                radius = big * 0.85f,
            ),
        )
    }
    // Film grain.
    drawRect(
        brush = grainBrush(),
        alpha = if (dark) 0.55f else 0.35f,
    )
}

/** One colour field of the background: colour, strength, centre (fractions of the screen) and radius (of its long side). */
internal class AuroraField {
    var color: Color = Color.Transparent
    var alpha = 0f
    var x = 0f
    var y = 0f
    var radius = 0f

    fun set(color: Color, alpha: Float, x: Float, y: Float, radius: Float) {
        this.color = color
        this.alpha = alpha
        this.x = x
        this.y = y
        this.radius = radius
    }
}

// Reused every frame, so drawing the background allocates nothing.
private val auroraFields = Array(4) { AuroraField() }

/**
 * The background as one AGSL shader (Android 13+). Same four fields and vignette as the gradient version,
 * with two additions the gradients cannot do: the fields are bent by slow flowing noise, so their edges
 * drift like light instead of being perfect circles, and every pixel is dithered, so the soft gradients
 * never show steps on 8-bit screens. If the shader cannot be built on a device, it is not tried again and
 * the gradient version draws instead.
 */
internal object AuroraShader {
    private const val SOURCE = """
uniform float2 size;
uniform float big;
uniform float time;
uniform float4 f0;
uniform float4 f1;
uniform float4 f2;
uniform float4 f3;
layout(color) uniform half4 c0;
layout(color) uniform half4 c1;
layout(color) uniform half4 c2;
layout(color) uniform half4 c3;
layout(color) uniform half4 bg;
uniform float vignette;

// Hash without sine (stable on every GPU's float precision).
float hash12(float2 p) {
    float3 p3 = fract(float3(p.xyx) * 0.1031);
    p3 += dot(p3, p3.yzx + 33.33);
    return fract((p3.x + p3.y) * p3.z);
}

float noise(float2 p) {
    float2 i = floor(p);
    float2 f = fract(p);
    float2 u = f * f * (3.0 - 2.0 * f);
    return mix(mix(hash12(i), hash12(i + float2(1.0, 0.0)), u.x),
               mix(hash12(i + float2(0.0, 1.0)), hash12(i + float2(1.0, 1.0)), u.x), u.y);
}

float fbm(float2 p) {
    float v = 0.0;
    float a = 0.5;
    for (int i = 0; i < 3; i++) {
        v += a * noise(p);
        p = p * 2.02 + float2(11.3, 7.7);
        a *= 0.5;
    }
    return v;
}

// A soft round field: full strength in the middle, gone at its radius, no visible edge.
half3 lay(half3 base, float2 q, float4 f, half4 c) {
    float d = length(q - f.xy) / f.z;
    float k = (exp(-3.5 * d * d) - 0.0302) / 0.9698;
    return mix(base, c.rgb, half(clamp(k, 0.0, 1.0) * f.w));
}

half4 main(float2 xy) {
    float2 p = xy / big;
    float2 warp = float2(fbm(p * 2.4 + float2(time * 0.021, 0.0)),
                         fbm(p * 2.4 + float2(4.7, time * 0.017))) - 0.5;
    float2 q = xy + warp * big * 0.10;
    half3 col = bg.rgb;
    col = lay(col, q, f0, c0);
    col = lay(col, q, f1, c1);
    col = lay(col, q, f2, c2);
    col = lay(col, q, f3, c3);
    float vd = clamp(length(xy - float2(size.x * 0.5, size.y * 0.42)) / (big * 0.85), 0.0, 1.0);
    col = mix(col, bg.rgb, half(vd * vignette));
    col += half((hash12(xy) - 0.5) / 255.0);
    return half4(col, 1.0);
}
"""

    private val fieldNames = arrayOf("f0", "f1", "f2", "f3")
    private val colorNames = arrayOf("c0", "c1", "c2", "c3")

    @Volatile
    private var failed = false
    private var shader: Any? = null
    private var brush: ShaderBrush? = null

    @androidx.annotation.RequiresApi(33)
    fun brush(w: Float, h: Float, big: Float, time: Float, bg: Color, fields: Array<AuroraField>, vignette: Float): ShaderBrush? {
        if (failed) return null
        return try {
            val s = (shader as? android.graphics.RuntimeShader) ?: android.graphics.RuntimeShader(SOURCE).also {
                shader = it
                brush = ShaderBrush(it)
                android.util.Log.i("FreedomUI", "aurora: AGSL shader on")
            }
            s.setFloatUniform("size", w, h)
            s.setFloatUniform("big", big)
            s.setFloatUniform("time", time)
            s.setFloatUniform("vignette", vignette)
            s.setColorUniform("bg", bg.copy(alpha = 1f).toArgb())
            for (i in fields.indices) {
                val f = fields[i]
                s.setFloatUniform(fieldNames[i], f.x * w, f.y * h, f.radius * big, f.alpha)
                s.setColorUniform(colorNames[i], f.color.copy(alpha = 1f).toArgb())
            }
            brush
        } catch (e: Throwable) {
            failed = true
            android.util.Log.w("FreedomUI", "aurora: AGSL shader off, using gradients", e)
            null
        }
    }
}
