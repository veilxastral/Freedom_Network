package com.freedom.network

import android.content.Context
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.cos
import kotlin.math.sin

/**
 * A full-screen note when the admin gives this account a plan or bans it: shown once for each
 * gift, and for a ban until the person has read it. What the admin wrote as the reason is shown
 * as plain text.
 */
@Composable
internal fun AdminNoticeOverlay(profile: CloudProfile?) {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("freedom_notices", Context.MODE_PRIVATE) }
    var seenGift by remember { mutableStateOf(prefs.getLong("gift_at", 0L)) }
    var seenBan by remember { mutableStateOf(prefs.getLong("ban_at", 0L)) }

    val banKey = profile?.let { if (it.banned) it.bannedAt.coerceAtLeast(1L) else 0L } ?: 0L
    val showBan = banKey > 0L && banKey != seenBan
    val showGift = !showBan && profile != null && profile.giftTier.isNotEmpty() && !profile.banned && profile.giftAt > seenGift

    var visible by remember { mutableStateOf(false) }
    var isBan by remember { mutableStateOf(false) }
    LaunchedEffect(showBan, showGift) {
        if (showBan || showGift) isBan = showBan
        visible = showBan || showGift
    }

    AnimatedVisibility(visible = visible, enter = fadeIn(tween(260)), exit = fadeOut(tween(220))) {
        val p = FreedomUi.palette
        val close: () -> Unit = {
            visible = false
            if (isBan) {
                seenBan = banKey
                prefs.edit().putLong("ban_at", banKey).apply()
            } else if (profile != null) {
                seenGift = profile.giftAt
                prefs.edit().putLong("gift_at", profile.giftAt).apply()
            }
        }
        Box(
            Modifier
                .fillMaxSize()
                .background(Color.Black.copy(alpha = 0.72f))
                .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) { }
                .systemBarsPadding(),
            contentAlignment = Alignment.Center,
        ) {
            if (!isBan) Sparks(p.gold)
            var shown by remember { mutableStateOf(false) }
            LaunchedEffect(Unit) { shown = true }
            AnimatedVisibility(
                visible = shown,
                enter = scaleIn(spring(dampingRatio = 0.62f, stiffness = Spring.StiffnessLow), initialScale = 0.82f) +
                    slideInVertically(spring(stiffness = Spring.StiffnessLow)) { it / 6 } + fadeIn(tween(200)),
                exit = scaleOut() + fadeOut(),
            ) {
                Column(
                    modifier = Modifier
                        .padding(28.dp)
                        .widthIn(max = 420.dp)
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(28.dp))
                        .background(p.surface)
                        .padding(horizontal = 24.dp, vertical = 28.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    Badge(if (isBan) p.danger else p.gold, if (isBan) "ban" else "gift")
                    Text(
                        text = if (isBan) "Hesabın yasaklandı" else "Yöneticiden bir hediye",
                        color = p.text,
                        fontSize = 22.sp,
                        fontWeight = FontWeight.SemiBold,
                        textAlign = TextAlign.Center,
                    )
                    val body = when {
                        isBan -> "Yönetici bu hesabı yasakladı. Bağlantı ve hesap özellikleri kapalı."
                        profile == null -> ""
                        profile.giftLifetime -> "${planName(profile.giftTier)} artık süresiz olarak senin."
                        else -> "${planName(profile.giftTier)} ${profile.giftDays} gün boyunca senin."
                    }
                    Text(body, color = p.text2, fontSize = 15.sp, textAlign = TextAlign.Center)
                    val reason = profile?.banReason?.trim().orEmpty()
                    if (isBan && reason.isNotEmpty()) {
                        Column(
                            Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(16.dp))
                                .background(p.surface2)
                                .padding(14.dp),
                        ) {
                            Text("Sebep", color = p.text3, fontSize = 12.sp)
                            Spacer(Modifier.height(4.dp))
                            Text(reason, color = p.text, fontSize = 15.sp)
                        }
                    }
                    Spacer(Modifier.height(4.dp))
                    FButton(label = if (isBan) "Anladım" else "Harika", onClick = close, modifier = Modifier.fillMaxWidth())
                }
            }
        }
    }
}

private fun planName(tier: String) = when (tier.lowercase()) {
    "max" -> "Freedom Max"
    "pro" -> "Freedom Pro"
    else -> tier
}

/** The icon in a soft disc with a ring that breathes outward. */
@Composable
private fun Badge(tint: Color, icon: String) {
    val reduce = LocalReduceMotion.current
    val t = rememberInfiniteTransition(label = "badge")
    val pulse by t.animateFloat(
        initialValue = 0f,
        targetValue = if (reduce) 0f else 1f,
        animationSpec = infiniteRepeatable(tween(1800, easing = FastOutSlowInEasing), RepeatMode.Restart),
        label = "pulse",
    )
    Box(Modifier.size(96.dp), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val r = size.minDimension / 2f
            drawCircle(tint.copy(alpha = 0.35f * (1f - pulse)), radius = r * (0.62f + 0.38f * pulse), style = Stroke(width = 2.dp.toPx()))
        }
        Box(
            Modifier
                .size(64.dp)
                .clip(CircleShape)
                .background(tint.copy(alpha = 0.16f)),
            contentAlignment = Alignment.Center,
        ) {
            FIcon(icon, tint, size = 30.dp, stroke = 1.9f, modifier = Modifier.scale(1f))
        }
    }
}

/** Small gold sparks drifting out from the middle, behind the card (off with reduced motion). */
@Composable
private fun Sparks(tint: Color) {
    if (LocalReduceMotion.current) return
    val t = rememberInfiniteTransition(label = "sparks")
    val k by t.animateFloat(0f, 1f, infiniteRepeatable(tween(2600, easing = LinearEasing)), label = "k")
    Canvas(Modifier.fillMaxSize()) {
        val c = Offset(size.width / 2f, size.height / 2f)
        val reach = size.minDimension * 0.55f
        for (i in 0 until 18) {
            val phase = (k + i / 18f) % 1f
            val a = i * 2.39996f
            val d = reach * (0.25f + 0.75f * phase)
            drawCircle(
                color = tint.copy(alpha = (1f - phase) * 0.7f),
                radius = (2.5f + (i % 3)) * density * (1f - phase * 0.5f),
                center = Offset(c.x + cos(a) * d, c.y + sin(a) * d),
            )
        }
    }
}
