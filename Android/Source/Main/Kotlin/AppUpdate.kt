// Freedom Network — update offer and required update, driven by the admin's app rules.

package com.freedom.network

import android.content.Intent
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import androidx.core.net.toUri

/** Compares dotted versions ("1.2.10" > "1.2.9"). Missing parts count as 0. */
internal fun compareVersions(a: String, b: String): Int {
    val x = a.trim().split('.').map { it.takeWhile(Char::isDigit).toIntOrNull() ?: 0 }
    val y = b.trim().split('.').map { it.takeWhile(Char::isDigit).toIntOrNull() ?: 0 }
    for (i in 0 until maxOf(x.size, y.size)) {
        val c = (x.getOrElse(i) { 0 }).compareTo(y.getOrElse(i) { 0 })
        if (c != 0) return c
    }
    return 0
}

/**
 * Shows the admin's update rule: a version older than the minimum cannot be dismissed, one
 * older than the latest gets a one-time offer. The owner is never blocked, so a wrong rule
 * can always be fixed from the phone.
 */
@Composable
internal fun AppUpdateGate(status: SystemStatusInfo, isOwner: Boolean) {
    val p = FreedomUi.palette
    val context = LocalContext.current
    val current = remember {
        runCatching { context.packageManager.getPackageInfo(context.packageName, 0).versionName }.getOrNull().orEmpty()
    }
    var dismissed by rememberSaveable { mutableStateOf(false) }
    if (current.isEmpty()) return
    val required = !isOwner && status.androidMinVersion.isNotBlank() &&
        compareVersions(current, status.androidMinVersion) < 0
    val offered = status.androidLatestVersion.isNotBlank() &&
        compareVersions(current, status.androidLatestVersion) < 0
    if (!required && (!offered || dismissed)) return

    val open = {
        val url = status.androidUpdateUrl.ifBlank { "https://play.google.com/store/apps/details?id=${context.packageName}" }
        runCatching {
            context.startActivity(Intent(Intent.ACTION_VIEW, url.toUri()).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }
        Unit
    }
    AlertDialog(
        onDismissRequest = { if (!required) dismissed = true },
        containerColor = p.surface,
        titleContentColor = p.text,
        textContentColor = p.text2,
        title = {
            Text(
                stringResource(if (required) R.string.ui_update_required else R.string.ui_update_available),
                fontWeight = FontWeight.SemiBold,
            )
        },
        text = {
            Text(
                status.updateMessage.ifBlank {
                    stringResource(if (required) R.string.ui_update_required_body else R.string.ui_update_available_body)
                },
                fontSize = 14.sp,
                lineHeight = 20.sp,
            )
        },
        confirmButton = {
            TextButton(onClick = open) {
                Text(stringResource(R.string.ui_update_now), color = p.accent, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = if (required) {
            null
        } else {
            { TextButton(onClick = { dismissed = true }) { Text(stringResource(R.string.ui_later), color = p.text2) } }
        },
    )
}
