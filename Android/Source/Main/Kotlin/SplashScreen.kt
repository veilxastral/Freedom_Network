// Freedom Network: launch screen (v2).
//
// Quiet and short: the mark's ring draws itself, the dot settles into the gap, the wordmark
// rises a few dp into place, and a thin line under it shows that the app is starting.
// With reduced motion everything is shown at once and only the fade-out remains.

package com.freedom.network

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Full-screen launch screen drawn over the app. Calls [onFinished] after [minShowMillis]
 * and a short fade-out.
 */
@Composable
fun FreedomSplash(
    reduceMotion: Boolean,
    onFinished: () -> Unit,
    minShowMillis: Long = 1300L,
) {
    val p = FreedomUi.palette
    val fade = remember { Animatable(1f) }
    val ring = remember { Animatable(if (reduceMotion) 1f else 0f) }
    val word = remember { Animatable(if (reduceMotion) 1f else 0f) }

    LaunchedEffect(Unit) {
        coroutineScope {
            if (!reduceMotion) {
                launch { ring.animateTo(1f, tween(620, easing = FEase)) }
                launch {
                    delay(260)
                    word.animateTo(1f, tween(420, easing = FEase))
                }
            }
            delay(minShowMillis)
        }
        fade.animateTo(0f, tween(if (reduceMotion) 120 else 280, easing = FEase))
        onFinished()
    }

    val line = rememberInfiniteTransition(label = "splashLine")
    val pos by line.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(1100, easing = LinearEasing), RepeatMode.Restart),
        label = "splashLinePos",
    )
    val starting = stringResource(R.string.splash_starting)
    val tagline = stringResource(R.string.splash_tagline)

    Box(
        modifier = Modifier
            .fillMaxSize()
            .graphicsLayer { alpha = fade.value }
            // Swallow touches so nothing underneath reacts while the splash is up.
            .pointerInput(Unit) {
                awaitPointerEventScope {
                    while (true) awaitPointerEvent().changes.forEach { it.consume() }
                }
            }
            .background(p.bg)
            .semantics { contentDescription = starting },
    ) {
        Column(
            modifier = Modifier
                .align(Alignment.Center)
                .offset(y = (-24).dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            FreedomMark(
                tint = p.text,
                size = 68.dp,
                sweepFraction = ring.value,
                modifier = Modifier.semantics { contentDescription = tagline },
            )
            Spacer(Modifier.height(22.dp))
            Text(
                text = stringResource(R.string.app_name),
                color = p.text,
                fontSize = 22.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = (-0.3).sp,
                modifier = Modifier.graphicsLayer {
                    alpha = word.value
                    translationY = (1f - word.value) * 8.dp.toPx()
                },
            )
        }
        // Thin indeterminate line: a short bar sliding inside a hairline track.
        Box(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .navigationBarsPadding()
                .padding(bottom = 96.dp)
                .width(120.dp)
                .height(2.dp)
                .clip(RoundedCornerShape(1.dp))
                .background(p.line),
        ) {
            Box(
                modifier = Modifier
                    .width(46.dp)
                    .fillMaxHeight()
                    .graphicsLayer {
                        val travel = (120.dp - 46.dp).toPx()
                        translationX = if (reduceMotion) travel / 2f else travel * pos
                    }
                    .background(p.text),
            )
        }
    }
}
