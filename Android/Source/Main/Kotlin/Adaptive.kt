// Freedom Network — screen-size and fold awareness for phones, foldables, tablets and
// desktop windows (Android 11-17).

package com.freedom.network

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.graphics.Rect
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.window.layout.FoldingFeature
import androidx.window.layout.WindowInfoTracker
import androidx.window.layout.WindowLayoutInfo
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow

/** Width breakpoints from the Material window size classes. */
internal val WIDTH_MEDIUM: Dp = 600.dp
internal val WIDTH_EXPANDED: Dp = 840.dp

/** A physical fold or hinge, in window pixels. */
@Immutable
internal data class FoldInfo(
    /** True when the hinge runs top to bottom (book posture), false when it runs side to side. */
    val vertical: Boolean,
    /** True when the fold splits the screen into two areas (half open, or a hinge with a gap). */
    val separating: Boolean,
    /** True in half-opened posture (laptop/tabletop or book). */
    val halfOpened: Boolean,
    val bounds: Rect,
)

/** A fold expressed in dp, relative to the composable that measured [origin]. */
@Immutable
internal data class LocalFold(
    val vertical: Boolean,
    val separating: Boolean,
    val halfOpened: Boolean,
    val start: Dp,
    val end: Dp,
)

internal fun Context.findActivity(): Activity? {
    var c: Context? = this
    while (c is ContextWrapper) {
        if (c is Activity) return c
        c = c.baseContext
    }
    return null
}

/** The first fold the system reports for this window, or null on a plain slab or tablet. */
@Composable
internal fun rememberFold(): FoldInfo? {
    val activity = LocalContext.current.findActivity()
    val flow: Flow<WindowLayoutInfo?> = remember(activity) {
        if (activity == null) emptyFlow() else WindowInfoTracker.getOrCreate(activity).windowLayoutInfo(activity)
    }
    val info by flow.collectAsStateWithLifecycle(initialValue = null)
    val f = info?.displayFeatures?.filterIsInstance<FoldingFeature>()?.firstOrNull() ?: return null
    return FoldInfo(
        vertical = f.orientation == FoldingFeature.Orientation.VERTICAL,
        separating = f.isSeparating,
        halfOpened = f.state == FoldingFeature.State.HALF_OPENED,
        bounds = f.bounds,
    )
}

/** Converts a window-pixel fold into dp along the axis that crosses it, relative to [origin]. */
internal fun FoldInfo.toLocal(origin: Offset, density: Density): LocalFold = with(density) {
    val start = if (vertical) bounds.left - origin.x else bounds.top - origin.y
    val end = if (vertical) bounds.right - origin.x else bounds.bottom - origin.y
    LocalFold(vertical, separating, halfOpened, start.toDp(), end.toDp())
}

/** How the main shell arranges itself for the current window. */
internal enum class ShellLayout {
    /** Phone: bottom tab bar, subpages cover the screen. */
    COMPACT,

    /** Small tablet, foldable cover or landscape phone: side rail, subpages cover the content. */
    RAIL,

    /** Tablet, open foldable or desktop window: side rail, list on the left, details on the right. */
    TWO_PANE,

    /** Foldable half-open on a table: content above the hinge, controls below it. */
    TABLETOP,
}

internal fun shellLayoutFor(width: Dp, height: Dp, fold: LocalFold?): ShellLayout {
    val tabletop = fold != null && !fold.vertical && fold.halfOpened &&
        fold.start > 160.dp && (height - fold.end) > 96.dp
    if (tabletop) return ShellLayout.TABLETOP
    if (width < WIDTH_MEDIUM) return ShellLayout.COMPACT
    val bookFold = fold != null && fold.vertical && fold.separating
    return if (width >= WIDTH_EXPANDED || bookFold) ShellLayout.TWO_PANE else ShellLayout.RAIL
}
