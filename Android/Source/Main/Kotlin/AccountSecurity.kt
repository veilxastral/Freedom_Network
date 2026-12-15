// Freedom Network — account security: two-step verification, username and signed-in devices.
//
// The screen talks to the server through [AccountBridge], which MainActivity implements with the
// signed-in session, so this file holds only UI and its small amount of state.

package com.freedom.network

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.key
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.net.toUri
import kotlinx.coroutines.launch

/** Shown while a sign-in waits for the two-step code. */
internal data class SignInCodeRequest(val invalid: Boolean = false, val busy: Boolean = false)

/** Server calls for the account security screen, made with the signed-in session. */
internal interface AccountBridge {
    val signInCode: State<SignInCodeRequest?>
    fun submitSignInCode(code: String)
    fun cancelSignInCode()
    suspend fun devices(): Result<List<CloudDevice>>
    suspend fun revokeDevice(id: String): Result<Unit>
    suspend fun revokeOtherDevices(): Result<Int>
    suspend fun setUsername(name: String): Result<CloudProfile>
    suspend fun totpSetup(): Result<TotpSetupInfo>
    suspend fun totpEnable(code: String): Result<CloudProfile>
    suspend fun totpDisable(code: String): Result<CloudProfile>
    /** Signs in with a passkey this phone holds (welcome screen). */
    fun passkeySignIn()
    suspend fun passkeys(): Result<CloudPasskeys>
    suspend fun addPasskey(): Result<List<CloudPasskey>>
    suspend fun removePasskey(id: String): Result<List<CloudPasskey>>
    /** GET on the Freedom server with this session (path starts with /v1/). */
    suspend fun cloudGet(path: String): Result<org.json.JSONObject>
    /** POST on the Freedom server with this session (path starts with /v1/). */
    suspend fun cloudPost(path: String, body: org.json.JSONObject): Result<org.json.JSONObject>
}

@Composable
private fun securityFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedTextColor = FreedomUi.palette.text,
    unfocusedTextColor = FreedomUi.palette.text,
    focusedBorderColor = FreedomUi.palette.text2,
    unfocusedBorderColor = FreedomUi.palette.line,
    focusedLabelColor = FreedomUi.palette.text2,
    unfocusedLabelColor = FreedomUi.palette.text3,
    cursorColor = FreedomUi.palette.text,
)

private fun digitsOnly(raw: String): String = raw.filter { it.isDigit() }.take(6)

@Composable
private fun CodeField(
    code: String,
    onChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    error: String? = null,
) {
    OutlinedTextField(
        value = code,
        onValueChange = { onChange(digitsOnly(it)) },
        label = { Text(stringResource(R.string.ui_2fa_code_label)) },
        singleLine = true,
        isError = error != null,
        supportingText = if (error != null) {
            { Text(error) }
        } else {
            null
        },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
        textStyle = androidx.compose.ui.text.TextStyle(
            fontFamily = FontFamily.Monospace,
            fontSize = 20.sp,
            letterSpacing = 4.sp,
        ),
        colors = securityFieldColors(),
        modifier = modifier.fillMaxWidth(),
    )
}

/** Asks for the authenticator code during Google or email sign-in. */
@Composable
internal fun SignInCodeDialog(request: SignInCodeRequest, onSubmit: (String) -> Unit, onCancel: () -> Unit) {
    val p = FreedomUi.palette
    var code by remember { mutableStateOf("") }
    LaunchedEffect(request.invalid) { if (request.invalid) code = "" }
    AlertDialog(
        onDismissRequest = { if (!request.busy) onCancel() },
        containerColor = p.surface,
        titleContentColor = p.text,
        textContentColor = p.text2,
        title = { Text(stringResource(R.string.ui_signin_code_title), fontWeight = FontWeight.SemiBold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(stringResource(R.string.ui_signin_code_body), fontSize = 14.sp, lineHeight = 20.sp)
                CodeField(
                    code = code,
                    onChange = { code = it },
                    error = if (request.invalid) stringResource(R.string.ui_signin_code_wrong) else null,
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { onSubmit(code) }, enabled = code.length == 6 && !request.busy) {
                Text(stringResource(R.string.ui_verify), color = p.text, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onCancel, enabled = !request.busy) {
                Text(stringResource(R.string.ui_cancel), color = p.text2)
            }
        },
    )
}

private enum class SecurityDialog { NONE, TOTP_SETUP, TOTP_DISABLE, USERNAME, SIGN_OUT_OTHERS, DELETE, LINK_COMPUTER }

@Composable
internal fun SecurityDevicesPage(
    profile: CloudProfile?,
    signedIn: Boolean,
    account: AccountBridge?,
    onNotice: (String) -> Unit,
    onDeleteAccount: () -> Unit,
    onBack: () -> Unit,
) {
    val p = FreedomUi.palette
    val scope = rememberCoroutineScope()
    var dialog by remember { mutableStateOf(SecurityDialog.NONE) }
    var devices by remember { mutableStateOf<List<CloudDevice>?>(null) }
    var devicesFailed by remember { mutableStateOf(false) }
    var reload by remember { mutableIntStateOf(0) }
    var working by remember { mutableStateOf(false) }
    val usable = signedIn && account != null

    LaunchedEffect(usable, reload) {
        if (!usable || account == null) return@LaunchedEffect
        account.devices()
            .onSuccess {
                devices = it
                devicesFailed = false
            }
            .onFailure { devicesFailed = true }
    }

    val signedOutText = stringResource(R.string.ui_device_signed_out)
    val othersOutText = stringResource(R.string.ui_others_signed_out)
    val usernameSavedText = stringResource(R.string.ui_username_saved)
    val on2faText = stringResource(R.string.ui_2fa_enabled_notice)
    val off2faText = stringResource(R.string.ui_2fa_disabled_notice)
    val passkeyAddedText = stringResource(R.string.ui_passkey_added)
    val passkeyRemovedText = stringResource(R.string.ui_passkey_removed)
    val linkDoneText = stringResource(R.string.ui_link_done)
    var passkeys by remember { mutableStateOf<CloudPasskeys?>(null) }

    LaunchedEffect(usable, reload) {
        if (!usable || account == null) return@LaunchedEffect
        account.passkeys().onSuccess { passkeys = it }
    }

    FSubpage(title = stringResource(R.string.ui_security_devices), onBack = onBack) {
        FSectionLabel(stringResource(R.string.ui_section_signin))
        FGroup {
            val totpOn = profile?.totpEnabled == true
            FRow(
                title = stringResource(R.string.ui_2fa),
                subtitle = stringResource(R.string.ui_2fa_sub),
                icon = "key",
                value = stringResource(if (totpOn) R.string.ui_on else R.string.ui_off),
                valueColor = if (totpOn) p.accent else p.text3,
                enabled = usable,
                onClick = if (usable) {
                    { dialog = if (totpOn) SecurityDialog.TOTP_DISABLE else SecurityDialog.TOTP_SETUP }
                } else {
                    null
                },
            )
            FDivider(60.dp)
            val name = profile?.username.orEmpty()
            FRow(
                title = stringResource(R.string.ui_username),
                icon = "user",
                value = if (name.isNotEmpty()) "@$name" else stringResource(R.string.ui_username_none),
                valueColor = if (name.isNotEmpty()) p.text2 else p.text3,
                enabled = usable,
                onClick = if (usable) {
                    { dialog = SecurityDialog.USERNAME }
                } else {
                    null
                },
            )
            // Only the admin account signs computers in with a code (the server checks it too).
            if (profile?.isSuperadmin == true) {
                FDivider(60.dp)
                FRow(
                    title = stringResource(R.string.ui_link_computer),
                    subtitle = stringResource(R.string.ui_link_computer_sub),
                    icon = "apps",
                    enabled = usable,
                    onClick = if (usable) {
                        { dialog = SecurityDialog.LINK_COMPUTER }
                    } else {
                        null
                    },
                )
            }
        }

        val keys = passkeys
        if (usable && account != null && keys != null && keys.available) {
            FSectionLabel(stringResource(R.string.ui_passkeys))
            FGroup {
                keys.list.forEachIndexed { i, k -> key(k.id) { FEnterItem(i) {
                    FRow(
                        title = k.name.ifBlank { FreedomCloudApi.deviceName() },
                        subtitle = if (k.lastUsedAt > 0L) {
                            stringResource(R.string.ui_passkey_last_used, formatDateTime(k.lastUsedAt * 1000L))
                        } else {
                            stringResource(R.string.ui_passkey_never_used)
                        },
                        icon = "key",
                        value = stringResource(R.string.btn_remove),
                        valueColor = p.danger,
                        chevron = false,
                        enabled = !working,
                        onClick = {
                            working = true
                            scope.launch {
                                account.removePasskey(k.id)
                                    .onSuccess {
                                        passkeys = keys.copy(list = it)
                                        onNotice(passkeyRemovedText)
                                    }
                                    .onFailure { onNotice(it.message.orEmpty()) }
                                working = false
                            }
                        },
                    )
                    FDivider(60.dp)
                } } }
                FRow(
                    title = stringResource(R.string.ui_passkey_add),
                    subtitle = stringResource(R.string.ui_passkey_add_sub),
                    icon = "key",
                    enabled = !working,
                    onClick = {
                        working = true
                        scope.launch {
                            account.addPasskey()
                                .onSuccess {
                                    passkeys = keys.copy(list = it)
                                    onNotice(passkeyAddedText)
                                }
                                .onFailure { onNotice(it.message.orEmpty()) }
                            working = false
                        }
                    },
                )
            }
        }

        FSectionLabel(stringResource(R.string.ui_section_devices))
        FGroup {
            val list = devices
            when {
                !usable -> FRow(
                    title = FreedomCloudApi.deviceName(),
                    subtitle = stringResource(R.string.ui_this_device),
                    icon = "phone",
                    chevron = false,
                )
                list == null && devicesFailed -> FRow(
                    title = stringResource(R.string.ui_devices_error),
                    icon = "phone",
                    value = stringResource(R.string.ui_check_again),
                    onClick = { reload++ },
                )
                list == null -> FRow(
                    title = FreedomCloudApi.deviceName(),
                    subtitle = stringResource(R.string.ui_this_device),
                    icon = "phone",
                    chevron = false,
                )
                else -> list.forEachIndexed { i, d -> key(d.id) { FEnterItem(i) {
                    if (i > 0) FDivider(60.dp)
                    val seen = if (d.lastSeen > 0L) formatDateTime(d.lastSeen * 1000L) else ""
                    FRow(
                        title = d.name.ifBlank { FreedomCloudApi.deviceName() },
                        subtitle = if (d.current) {
                            stringResource(R.string.ui_this_device)
                        } else {
                            stringResource(R.string.ui_device_last_active, seen)
                        },
                        icon = "phone",
                        value = if (d.current) null else stringResource(R.string.ui_sign_out),
                        valueColor = p.danger,
                        chevron = false,
                        enabled = !working,
                        onClick = if (d.current || account == null) {
                            null
                        } else {
                            {
                                working = true
                                scope.launch {
                                    account.revokeDevice(d.id)
                                        .onSuccess {
                                            devices = devices?.filterNot { it.id == d.id }
                                            onNotice(signedOutText)
                                        }
                                        .onFailure { onNotice(it.message.orEmpty()) }
                                    working = false
                                }
                            }
                        },
                    )
                } } }
            }
            if (profile != null && profile.maxDevices > 0) {
                FDivider(60.dp)
                FRow(
                    title = stringResource(R.string.ui_devices_count, profile.activeDevices, profile.maxDevices),
                    icon = "apps",
                    chevron = false,
                )
            }
        }
        val others = devices?.count { !it.current } ?: 0
        AnimatedVisibility(visible = usable && others > 0, enter = fadeIn(), exit = fadeOut()) {
            Column {
                Spacer(Modifier.height(12.dp))
                FGroup {
                    FRow(
                        title = stringResource(R.string.ui_signout_others),
                        icon = "out",
                        titleColor = p.danger,
                        chevron = false,
                        enabled = !working,
                        onClick = { dialog = SecurityDialog.SIGN_OUT_OTHERS },
                    )
                }
            }
        }

        if (signedIn) {
            Spacer(Modifier.height(18.dp))
            FGroup {
                FRow(
                    title = stringResource(R.string.ui_delete_account),
                    titleColor = p.danger,
                    chevron = false,
                    onClick = { dialog = SecurityDialog.DELETE },
                )
            }
        }
    }

    val close = { dialog = SecurityDialog.NONE }
    when (dialog) {
        SecurityDialog.NONE -> Unit
        SecurityDialog.TOTP_SETUP -> if (account != null) {
            TotpSetupDialog(
                account = account,
                onDone = {
                    close()
                    onNotice(on2faText)
                },
                onDismiss = close,
            )
        }
        SecurityDialog.TOTP_DISABLE -> if (account != null) {
            CodeActionDialog(
                title = stringResource(R.string.ui_2fa_turn_off),
                body = stringResource(R.string.ui_2fa_disable_body),
                confirmLabel = stringResource(R.string.ui_2fa_turn_off),
                danger = true,
                run = { code -> account.totpDisable(code).map { } },
                onDone = {
                    close()
                    onNotice(off2faText)
                },
                onDismiss = close,
            )
        }
        SecurityDialog.USERNAME -> if (account != null) {
            UsernameDialog(
                current = profile?.username.orEmpty(),
                account = account,
                onDone = {
                    close()
                    onNotice(usernameSavedText)
                },
                onDismiss = close,
            )
        }
        SecurityDialog.LINK_COMPUTER -> if (account != null) {
            LinkComputerDialog(
                account = account,
                onDone = {
                    close()
                    reload++
                    onNotice(linkDoneText)
                },
                onDismiss = close,
            )
        }
        SecurityDialog.SIGN_OUT_OTHERS -> ConfirmDialog(
            title = stringResource(R.string.ui_signout_others),
            body = stringResource(R.string.ui_signout_others_body),
            confirmLabel = stringResource(R.string.ui_sign_out),
            danger = true,
            onConfirm = {
                close()
                if (account != null) {
                    working = true
                    scope.launch {
                        account.revokeOtherDevices()
                            .onSuccess {
                                devices = devices?.filter { it.current }
                                onNotice(othersOutText)
                            }
                            .onFailure { onNotice(it.message.orEmpty()) }
                        working = false
                    }
                }
            },
            onDismiss = close,
        )
        SecurityDialog.DELETE -> ConfirmDialog(
            title = stringResource(R.string.ui_delete_confirm_title),
            body = stringResource(R.string.ui_delete_confirm_body),
            confirmLabel = stringResource(R.string.ui_delete),
            danger = true,
            onConfirm = {
                close()
                onDeleteAccount()
                onBack()
            },
            onDismiss = close,
        )
    }
}

/** Gets a new key from the server, lets the user add it to an authenticator app, then confirms a code. */
@Composable
private fun TotpSetupDialog(account: AccountBridge, onDone: () -> Unit, onDismiss: () -> Unit) {
    val p = FreedomUi.palette
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var setup by remember { mutableStateOf<TotpSetupInfo?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var code by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val copiedText = stringResource(R.string.ui_2fa_key_copied)
    var copied by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        account.totpSetup()
            .onSuccess { setup = it }
            .onFailure { error = it.message }
    }

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        containerColor = p.surface,
        titleContentColor = p.text,
        textContentColor = p.text2,
        title = { Text(stringResource(R.string.ui_2fa_setup_title), fontWeight = FontWeight.SemiBold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(stringResource(R.string.ui_2fa_setup_body), fontSize = 14.sp, lineHeight = 20.sp)
                val info = setup
                if (info != null) {
                    Text(
                        info.secret.chunked(4).joinToString(" "),
                        color = p.text,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 15.sp,
                        lineHeight = 22.sp,
                        modifier = Modifier.padding(vertical = 2.dp),
                    )
                    if (info.otpauthUri.isNotBlank()) {
                        FButton(
                            label = stringResource(R.string.ui_2fa_open_app),
                            onClick = {
                                try {
                                    context.startActivity(Intent(Intent.ACTION_VIEW, info.otpauthUri.toUri()))
                                } catch (_: ActivityNotFoundException) {
                                    error = context.getString(R.string.ui_2fa_no_app)
                                }
                            },
                            primary = false,
                            height = 44.dp,
                            leadingIcon = "key",
                        )
                    }
                    FButton(
                        label = if (copied) copiedText else stringResource(R.string.ui_2fa_copy_key),
                        onClick = {
                            context.getSystemService(ClipboardManager::class.java)
                                ?.setPrimaryClip(ClipData.newPlainText("Freedom Network", info.secret))
                            copied = true
                        },
                        primary = false,
                        height = 44.dp,
                        leadingIcon = "doc",
                    )
                    CodeField(code = code, onChange = { code = it; error = null }, error = error)
                } else if (error != null) {
                    Text(error.orEmpty(), color = p.danger, fontSize = 13.sp)
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    busy = true
                    scope.launch {
                        account.totpEnable(code)
                            .onSuccess { onDone() }
                            .onFailure {
                                error = it.message
                                code = ""
                            }
                        busy = false
                    }
                },
                enabled = setup != null && code.length == 6 && !busy,
            ) {
                Text(stringResource(R.string.ui_2fa_turn_on), color = p.text, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !busy) {
                Text(stringResource(R.string.ui_cancel), color = p.text2)
            }
        },
    )
}

/** A dialog that asks for one authenticator code and runs [run] with it. */
@Composable
private fun CodeActionDialog(
    title: String,
    body: String,
    confirmLabel: String,
    danger: Boolean,
    run: suspend (String) -> Result<Unit>,
    onDone: () -> Unit,
    onDismiss: () -> Unit,
) {
    val p = FreedomUi.palette
    val scope = rememberCoroutineScope()
    var code by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        containerColor = p.surface,
        titleContentColor = p.text,
        textContentColor = p.text2,
        title = { Text(title, fontWeight = FontWeight.SemiBold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(body, fontSize = 14.sp, lineHeight = 20.sp)
                CodeField(code = code, onChange = { code = it; error = null }, error = error)
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    busy = true
                    scope.launch {
                        run(code)
                            .onSuccess { onDone() }
                            .onFailure {
                                error = it.message
                                code = ""
                            }
                        busy = false
                    }
                },
                enabled = code.length == 6 && !busy,
            ) {
                Text(confirmLabel, color = if (danger) p.danger else p.text, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !busy) {
                Text(stringResource(R.string.ui_cancel), color = p.text2)
            }
        },
    )
}

private fun usernameProblem(v: String): Boolean {
    if (v.length !in 3..20) return true
    if (!v.all { it in 'a'..'z' || it in '0'..'9' || it == '_' || it == '.' }) return true
    return v.startsWith('.') || v.endsWith('.') || v.contains("..")
}

@Composable
private fun UsernameDialog(current: String, account: AccountBridge, onDone: () -> Unit, onDismiss: () -> Unit) {
    val p = FreedomUi.palette
    val scope = rememberCoroutineScope()
    var name by remember { mutableStateOf(current) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val clean = name.trim().removePrefix("@").lowercase(java.util.Locale.ROOT)
    val bad = usernameProblem(clean)
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        containerColor = p.surface,
        titleContentColor = p.text,
        textContentColor = p.text2,
        title = { Text(stringResource(R.string.ui_username), fontWeight = FontWeight.SemiBold) },
        text = {
            OutlinedTextField(
                value = name,
                onValueChange = {
                    name = it.take(21)
                    error = null
                },
                prefix = { Text("@", color = p.text3) },
                singleLine = true,
                isError = error != null,
                supportingText = { Text(error ?: stringResource(R.string.ui_username_hint)) },
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Ascii),
                colors = securityFieldColors(),
                modifier = Modifier.fillMaxWidth(),
            )
        },
        confirmButton = {
            TextButton(
                onClick = {
                    busy = true
                    scope.launch {
                        account.setUsername(clean)
                            .onSuccess { onDone() }
                            .onFailure { error = it.message }
                        busy = false
                    }
                },
                enabled = !bad && clean != current && !busy,
            ) {
                Text(stringResource(R.string.btn_save), color = p.text, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !busy) {
                Text(stringResource(R.string.ui_cancel), color = p.text2)
            }
        },
    )
}

/** Letters and digits of a computer's sign-in code, shown as XXXX-XXXX while typing. */
private fun linkCodeFormat(raw: String): String {
    val clean = raw.uppercase(java.util.Locale.ROOT).filter { it in 'A'..'Z' || it in '0'..'9' }.take(8)
    return if (clean.length > 4) clean.substring(0, 4) + "-" + clean.substring(4) else clean
}

/**
 * Signs a computer in with this phone: the user types the code the computer shows, sees which
 * computer asked, and approves it. Nothing is signed in until the second step.
 */
@Composable
private fun LinkComputerDialog(account: AccountBridge, onDone: () -> Unit, onDismiss: () -> Unit) {
    val p = FreedomUi.palette
    val scope = rememberCoroutineScope()
    var code by remember { mutableStateOf("") }
    var device by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    fun send(confirm: Boolean) {
        busy = true
        error = null
        scope.launch {
            account.cloudPost(
                "/v1/account/link/approve",
                org.json.JSONObject().put("code", code).put("confirm", confirm),
            )
                .onSuccess { o ->
                    if (confirm) onDone() else device = o.optString("device_name", "").ifBlank { "Windows" }
                }
                .onFailure { error = it.message }
            busy = false
        }
    }

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        containerColor = p.surface,
        titleContentColor = p.text,
        textContentColor = p.text2,
        title = { Text(stringResource(R.string.ui_link_computer), fontWeight = FontWeight.SemiBold) },
        text = {
            val name = device
            if (name == null) {
                OutlinedTextField(
                    value = code,
                    onValueChange = {
                        code = linkCodeFormat(it)
                        error = null
                    },
                    label = { Text(stringResource(R.string.ui_link_code)) },
                    singleLine = true,
                    isError = error != null,
                    supportingText = { Text(error ?: stringResource(R.string.ui_link_computer_sub)) },
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Ascii),
                    textStyle = androidx.compose.ui.text.TextStyle(
                        fontFamily = FontFamily.Monospace,
                        fontSize = 20.sp,
                        letterSpacing = 3.sp,
                    ),
                    colors = securityFieldColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
            } else {
                Column {
                    Text(stringResource(R.string.ui_link_confirm_body, name), fontSize = 14.sp, lineHeight = 20.sp)
                    if (error != null) {
                        Spacer(Modifier.height(8.dp))
                        Text(error.orEmpty(), color = p.danger, fontSize = 13.sp)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = { send(confirm = device != null) },
                enabled = !busy && code.length == 9,
            ) {
                Text(
                    stringResource(if (device == null) R.string.ui_link_next else R.string.ui_link_approve),
                    color = p.text,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !busy) {
                Text(stringResource(R.string.ui_cancel), color = p.text2)
            }
        },
    )
}
