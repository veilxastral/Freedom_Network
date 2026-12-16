// Freedom Network — v2 screens: root flow, onboarding, tabs and subpages.

package com.freedom.network

import android.content.Intent
import android.content.pm.PackageManager
import android.net.TrafficStats
import android.os.Build
import android.os.Process
import android.view.HapticFeedbackConstants
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.spring
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.gestures.rememberDraggableState
import androidx.compose.foundation.gestures.draggable
import kotlinx.coroutines.coroutineScope
import androidx.compose.foundation.layout.offset
import androidx.compose.ui.unit.IntOffset
import androidx.compose.animation.core.VisibilityThreshold
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.AnimationSpec
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.displayCutoutPadding
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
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
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInWindow
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

// ==================================================================================
// ROOT
// ==================================================================================

/** Everything the v2 screens can ask the activity to do. */
internal class FreedomActions(
    val selectTab: (FreedomTab) -> Unit,
    val toggleVpn: () -> Unit,
    val selectRoute: (TunnelMode) -> Unit,
    val setStrictDns: (Boolean) -> Unit,
    val setLowLatency: (Boolean) -> Unit,
    val setQuic: (Boolean) -> Unit,
    val setWebRtc: (Boolean) -> Unit,
    val selectLanguage: (String) -> Unit,
    val runLeakAudit: () -> Unit,
    val saveDiagnosticTargets: (List<String>, String) -> Unit,
    val runDiagnostics: () -> Unit,
    val copyDiagnosticReport: () -> Unit,
    val googleSignIn: () -> Unit,
    val continueAsGuest: () -> Unit,
    val signOut: () -> Unit,
    val deleteAccount: () -> Unit,
    val subscribe: (String) -> Unit,
    val updateServer: (String, String) -> Unit,
    val refreshSystemStatus: () -> Unit,
    val adminRefresh: (String) -> Unit,
    val adminToggleRole: (String, Boolean) -> Unit,
    val adminToggleBan: (String, Boolean, String) -> Unit,
    val adminGrantPlan: (String, String, Int) -> Unit,
    val adminSaveMaintenance: (Boolean, String) -> Unit,
    val adminSaveAnnouncement: (Boolean, String, String, String) -> Unit,
    val setThemeMode: (Int) -> Unit,
    val setAutoConnect: (Boolean) -> Unit,
    val permissionIntroResult: (Boolean) -> Unit,
    val setBypassApps: (List<String>) -> Unit,
    val setBypassGames: (Boolean) -> Unit,
    val openVpnSettings: () -> Unit,
    val openConnectionTest: () -> Unit,
    val setBlocker: (BlockerChoice) -> Unit,
)

internal enum class FreedomPage { NONE, EXCLUDE_APPS, SECURITY_CHECK, SECURITY_DEVICES, SETTINGS, PAYWALL, CONNECTION_TEST, BLOCKER, LEGAL }

private enum class FreedomStage { WELCOME, PERMISSION, MAIN }

/** Pro is active when the profile says so and its end time (unix seconds) has not passed. */
internal fun isProActive(profile: CloudProfile?, settings: FreedomSettings, nowMs: Long = System.currentTimeMillis()): Boolean {
    if (profile == null) return settings.cloudAccessToken.isNotBlank() && (settings.cloudTier == "pro" || settings.cloudTier == "max")
    if (!profile.isPaid) return false
    return profile.expiresAt == 0L || profile.expiresAt * 1000L > nowMs
}

@Composable
internal fun FreedomV2(
    activeTab: FreedomTab,
    vpn: VpnSnapshot,
    settings: FreedomSettings,
    currentLanguageTag: String,
    leakAudit: LeakAuditState,
    diagnostics: DiagnosticsUiState,
    toastMessage: String?,
    profile: CloudProfile?,
    cloudBusy: Boolean,
    cloudStatus: String,
    systemStatus: SystemStatusInfo,
    adminStats: AdminStatsInfo?,
    adminUsers: List<CloudProfile>,
    adminStatus: String,
    themeMode: Int,
    autoConnect: Boolean,
    permissionIntroDone: Boolean,
    rewardedAds: RewardedAdBridge?,
    account: AccountBridge?,
    actions: FreedomActions,
) {
    val p = FreedomUi.palette
    val reduceMotion = LocalReduceMotion.current
    val signedIn = settings.cloudAccessToken.isNotBlank()
    val stage = when {
        !signedIn && !settings.guestMode -> FreedomStage.WELCOME
        !permissionIntroDone -> FreedomStage.PERMISSION
        else -> FreedomStage.MAIN
    }

    val scope = rememberCoroutineScope()
    val reward = remember(rewardedAds) { RewardController(rewardedAds, scope) }
    LaunchedEffect(reward) { reward.load() }

    var notice by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(notice) {
        if (notice != null) {
            delay(2800)
            notice = null
        }
    }

    val auroraMood = when {
        stage != FreedomStage.MAIN -> AuroraMood.IDLE
        vpn.state == VpnState.CONNECTED && vpn.waitingForNetwork -> AuroraMood.WORKING
        vpn.state == VpnState.CONNECTED -> AuroraMood.PROTECTED
        vpn.state == VpnState.CONNECTING -> AuroraMood.WORKING
        vpn.state == VpnState.ERROR -> AuroraMood.ALERT
        else -> AuroraMood.IDLE
    }
    AuroraHost(auroraMood) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .fAurora(),
    ) {
        AnimatedContent(
            targetState = stage,
            transitionSpec = {
                if (reduceMotion) {
                    EnterTransition.None togetherWith ExitTransition.None
                } else {
                    (fadeIn(tween(320, delayMillis = 80, easing = FEase)) + slideInVertically(tween(380, easing = FEase)) { it / 24 }) togetherWith
                        fadeOut(tween(160))
                }
            },
            label = "stage",
        ) { st ->
            when (st) {
                FreedomStage.WELCOME -> WelcomeScreen(
                    busy = cloudBusy,
                    statusMessage = cloudStatus,
                    onGoogle = actions.googleSignIn,
                    onPasskey = { account?.passkeySignIn() },
                    onGuest = actions.continueAsGuest,
                )
                FreedomStage.PERMISSION -> VpnPermissionScreen(
                    onAllow = { actions.permissionIntroResult(true) },
                    onLater = { actions.permissionIntroResult(false) },
                )
                FreedomStage.MAIN -> {
                    if (systemStatus.maintenanceEnabled && !settings.cloudIsAdmin && settings.tunnelMode == TunnelMode.FREEDOM_CLOUD) {
                        MaintenanceOverlayScreen(
                            message = systemStatus.maintenanceMessage,
                            onRetry = actions.refreshSystemStatus,
                            onSwitchToDirectDpi = { actions.selectRoute(TunnelMode.DIRECT_DPI) },
                        )
                    } else {
                        MainShell(
                            activeTab = activeTab,
                            vpn = vpn,
                            settings = settings,
                            currentLanguageTag = currentLanguageTag,
                            leakAudit = leakAudit,
                            diagnostics = diagnostics,
                            profile = profile,
                            cloudBusy = cloudBusy,
                            systemStatus = systemStatus,
                            adminStats = adminStats,
                            adminUsers = adminUsers,
                            adminStatus = adminStatus,
                            themeMode = themeMode,
                            autoConnect = autoConnect,
                            reward = reward,
                            account = account,
                            actions = actions,
                            onNotice = { notice = it },
                        )
                    }
                    AppUpdateGate(status = systemStatus, isOwner = settings.showsAdmin)
                }
            }
        }

        val shown = notice ?: toastMessage
        AnimatedVisibility(
            visible = shown != null,
            enter = if (reduceMotion) EnterTransition.None else fadeIn(tween(180)) + slideInVertically(tween(240, easing = FEase)) { it / 2 },
            exit = if (reduceMotion) ExitTransition.None else fadeOut(tween(150)),
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .navigationBarsPadding()
                .padding(start = 20.dp, end = 20.dp, bottom = 92.dp),
        ) {
            NoticePill(text = shown.orEmpty())
        }

        // Video reward player and the sign-in prompt for guests live above everything.
        val session = reward.session
        if (session != null) {
            PromoVideoDialog(
                videoUrls = session.config.playlist(reward.config?.promoVideoUrl.orEmpty())
                    .ifEmpty { reward.config?.playlist().orEmpty() },
                clickUrl = session.config.promoClickUrl.ifBlank { reward.config?.promoClickUrl.orEmpty() },
                minWatchSecs = session.minWatchSecs,
                onFinished = { completed -> reward.finish(completed) },
            )
        }
        val doneText = stringResource(R.string.ui_reward_done)
        val needFullText = stringResource(R.string.ui_reward_need_full)
        val unavailableText = stringResource(R.string.ui_video_unavailable)
        LaunchedEffect(reward.event) {
            when (val e = reward.event) {
                RewardEvent.None -> Unit
                RewardEvent.Done -> notice = doneText
                RewardEvent.NeedFull -> notice = needFullText
                RewardEvent.Unavailable -> notice = unavailableText
                is RewardEvent.Failed -> notice = e.message.ifBlank { unavailableText }
            }
            reward.consumeEvent()
        }
        val codeRequest = account?.signInCode?.value
        if (account != null && codeRequest != null) {
            SignInCodeDialog(
                request = codeRequest,
                onSubmit = account::submitSignInCode,
                onCancel = account::cancelSignInCode,
            )
        }
        if (reward.askSignIn) {
            AlertDialog(
                onDismissRequest = { reward.askSignIn = false },
                containerColor = p.surface,
                titleContentColor = p.text,
                textContentColor = p.text2,
                title = { Text(stringResource(R.string.ui_watch_video), fontWeight = FontWeight.SemiBold) },
                text = { Text(stringResource(R.string.ui_sign_in_for_video)) },
                confirmButton = {
                    TextButton(onClick = {
                        reward.askSignIn = false
                        actions.googleSignIn()
                    }) {
                        Text(stringResource(R.string.auth_google), color = p.text, fontWeight = FontWeight.SemiBold)
                    }
                },
                dismissButton = {
                    TextButton(onClick = { reward.askSignIn = false }) {
                        Text(stringResource(R.string.ui_later), color = p.text2)
                    }
                },
            )
        }
    }
    }
}

@Composable
private fun NoticePill(text: String) {
    val p = FreedomUi.palette
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(14.dp))
            .background(p.inverse)
            .padding(horizontal = 16.dp, vertical = 12.dp),
    ) {
        Text(text = text, color = p.inverseInk, fontSize = 13.5.sp, fontWeight = FontWeight.Medium, lineHeight = 18.sp)
    }
}

// ==================================================================================
// VIDEO REWARD CONTROLLER
// ==================================================================================

internal sealed interface RewardEvent {
    data object None : RewardEvent
    data object Done : RewardEvent
    data object NeedFull : RewardEvent
    data object Unavailable : RewardEvent
    data class Failed(val message: String) : RewardEvent
}

@Stable
internal class RewardController(
    private val bridge: RewardedAdBridge?,
    private val scope: CoroutineScope,
) {
    var config by mutableStateOf<AdSlotConfig?>(null)
        private set
    var session by mutableStateOf<AdWatchSession?>(null)
        private set
    var working by mutableStateOf(false)
        private set
    var event by mutableStateOf<RewardEvent>(RewardEvent.None)
        private set
    var askSignIn by mutableStateOf(false)

    val available: Boolean get() = bridge != null && config?.enabled == true

    suspend fun load() {
        config = bridge?.config()?.getOrNull()
    }

    fun consumeEvent() {
        event = RewardEvent.None
    }

    /** Starts a reward video; guests are asked to sign in first because the reward goes on an account. */
    fun start(signedIn: Boolean) {
        if (working || session != null) return
        if (!signedIn) {
            askSignIn = true
            return
        }
        val b = bridge
        if (b == null) {
            event = RewardEvent.Unavailable
            return
        }
        working = true
        scope.launch {
            if (config == null) config = b.config().getOrNull()
            if (config?.enabled != true) {
                event = RewardEvent.Unavailable
            } else {
                b.start()
                    .onSuccess { session = it }
                    .onFailure { event = RewardEvent.Failed(it.message.orEmpty()) }
            }
            working = false
        }
    }

    fun finish(completed: Boolean) {
        val s = session ?: return
        session = null
        if (!completed) {
            event = RewardEvent.NeedFull
            return
        }
        val b = bridge ?: return
        working = true
        scope.launch {
            b.claim(s.session)
                .onSuccess { event = RewardEvent.Done }
                .onFailure { event = RewardEvent.Failed(it.message.orEmpty()) }
            working = false
        }
    }
}

// ==================================================================================
// MAIN SHELL: tabs + nav + subpages
// ==================================================================================

@Composable
private fun MainShell(
    activeTab: FreedomTab,
    vpn: VpnSnapshot,
    settings: FreedomSettings,
    currentLanguageTag: String,
    leakAudit: LeakAuditState,
    diagnostics: DiagnosticsUiState,
    profile: CloudProfile?,
    cloudBusy: Boolean,
    systemStatus: SystemStatusInfo,
    adminStats: AdminStatsInfo?,
    adminUsers: List<CloudProfile>,
    adminStatus: String,
    themeMode: Int,
    autoConnect: Boolean,
    reward: RewardController,
    account: AccountBridge?,
    actions: FreedomActions,
    onNotice: (String) -> Unit,
) {
    val p = FreedomUi.palette
    val reduceMotion = LocalReduceMotion.current
    val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    var page by rememberSaveable { mutableStateOf(FreedomPage.NONE) }
    val signedIn = settings.cloudAccessToken.isNotBlank()
    val proActive = isProActive(profile, settings)
    val paymentSoon = stringResource(R.string.ui_payment_not_ready)

    val openPaywall = { page = FreedomPage.PAYWALL }
    val goPro = {
        if (PAYMENTS_ENABLED) {
            actions.subscribe(PRODUCT_ID_PRO_MONTHLY)
        } else {
            // No payment system yet: say so and send the user to the free video reward instead.
            onNotice(paymentSoon)
            reward.start(signedIn)
        }
    }
    val watchVideo = { reward.start(signedIn) }

    val tabTarget = when {
        activeTab == FreedomTab.TESHIS -> FreedomTab.KONTROL
        activeTab == FreedomTab.ADMIN && !settings.showsAdmin -> FreedomTab.KONTROL
        else -> activeTab
    }
    val selectTab: (FreedomTab) -> Unit = { tab ->
        page = FreedomPage.NONE
        actions.selectTab(tab)
    }

    val tabShiftPx = with(LocalDensity.current) { FMotion.TAB_SHIFT.roundToPx() }
    val tabsContent: @Composable (Modifier) -> Unit = { contentModifier ->
        AnimatedContent(
            targetState = tabTarget,
            transitionSpec = {
                if (reduceMotion) {
                    EnterTransition.None togetherWith ExitTransition.None
                } else {
                    val forward = tabOrder(targetState) >= tabOrder(initialState)
                    val dir = (if (forward) 1 else -1) * (if (rtl) -1 else 1)
                    val slide = FMotion.standard(IntOffset.VisibilityThreshold)
                    (fadeIn(FMotion.fast(delayMillis = 40)) + slideInHorizontally(slide) { dir * tabShiftPx }) togetherWith
                        (fadeOut(tween(110, easing = FExitEase)) + slideOutHorizontally(slide) { -dir * tabShiftPx })
                }
            },
            label = "tabs",
            modifier = contentModifier,
        ) { tab ->
            when (tab) {
                FreedomTab.KONTROL, FreedomTab.TESHIS -> HomeTab(
                    vpn = vpn,
                    settings = settings,
                    diagnostics = diagnostics,
                    proActive = proActive,
                    profile = profile,
                    onToggle = actions.toggleVpn,
                    onSelectFree = { actions.selectRoute(TunnelMode.DIRECT_DPI) },
                    onSelectVpn = {
                        if (proActive) actions.selectRoute(TunnelMode.FREEDOM_CLOUD) else openPaywall()
                    },
                    onOpenPaywall = openPaywall,
                )
                FreedomTab.KALKAN -> ShieldTab(
                    settings = settings,
                    leakAudit = leakAudit,
                    proActive = proActive,
                    onSetStrictDns = actions.setStrictDns,
                    onSetWebRtc = { on ->
                        if (settings.tunnelMode == TunnelMode.DIRECT_DPI && on && !proActive) openPaywall() else actions.setWebRtc(on)
                    },
                    onSetBypassGames = actions.setBypassGames,
                    onOpen = { page = it },
                )
                FreedomTab.HESAP -> AccountTab(
                    settings = settings,
                    profile = profile,
                    proActive = proActive,
                    busy = cloudBusy,
                    rewardWorking = reward.working,
                    onGoogle = actions.googleSignIn,
                    onGoPro = goPro,
                    onWatchVideo = watchVideo,
                    onSignOut = actions.signOut,
                    onOpen = { target ->
                        if (target == FreedomPage.CONNECTION_TEST) actions.openConnectionTest()
                        page = target
                    },
                )
                FreedomTab.ADMIN -> AdminCenterScreen(
                    account = account,
                    selfEmail = profile?.email ?: settings.cloudEmail,
                    onNotice = onNotice,
                )
            }
        }
    }

    val subpageContent: @Composable (FreedomPage) -> Unit = { target ->
        val back = { page = FreedomPage.NONE }
        val pageModifier = Modifier
            .fillMaxSize()
            .fAurora()
            .systemBarsPadding()
            .displayCutoutPadding()
        when (target) {
            FreedomPage.NONE -> Box(Modifier)
            FreedomPage.EXCLUDE_APPS -> Box(pageModifier) {
                ExcludeAppsPage(excluded = settings.bypassApps, onChange = actions.setBypassApps, onBack = back)
            }
            FreedomPage.SECURITY_CHECK -> Box(pageModifier) {
                SecurityCheckPage(audit = leakAudit, onRun = actions.runLeakAudit, onBack = back)
            }
            FreedomPage.SECURITY_DEVICES -> Box(pageModifier) {
                SecurityDevicesPage(
                    profile = profile,
                    signedIn = signedIn,
                    account = account,
                    onNotice = onNotice,
                    onDeleteAccount = actions.deleteAccount,
                    onBack = back,
                )
            }
            FreedomPage.SETTINGS -> Box(pageModifier) {
                SettingsPage(
                    settings = settings,
                    currentLanguageTag = currentLanguageTag,
                    themeMode = themeMode,
                    autoConnect = autoConnect,
                    actions = actions,
                    onBack = back,
                )
            }
            FreedomPage.PAYWALL -> Box(pageModifier) {
                PaywallPage(
                    proActive = proActive,
                    rewardAvailable = reward.available || !signedIn,
                    working = reward.working,
                    onGoPro = goPro,
                    onWatchVideo = watchVideo,
                    onClose = back,
                )
            }
            FreedomPage.CONNECTION_TEST -> Box(pageModifier) {
                ConnectionTestPage(
                    settings = settings,
                    vpn = vpn,
                    diagnostics = diagnostics,
                    onSaveTargets = actions.saveDiagnosticTargets,
                    onRun = actions.runDiagnostics,
                    onCopyReport = actions.copyDiagnosticReport,
                    onBack = back,
                )
            }
            FreedomPage.BLOCKER -> Box(pageModifier) {
                BlockerPage(settings = settings, vpn = vpn, onChange = actions.setBlocker, onBack = back)
            }
            FreedomPage.LEGAL -> LegalPage(initialTab = LEGAL_TAB_PRIVACY, onBack = back)
        }
    }

    val fold = rememberFold()
    val density = LocalDensity.current
    var origin by remember { mutableStateOf(Offset.Zero) }

    Box(Modifier.fillMaxSize()) {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .systemBarsPadding()
                .displayCutoutPadding()
                .onGloballyPositioned { origin = it.positionInWindow() },
        ) {
            val localFold = fold?.toLocal(origin, density)
            val layout = shellLayoutFor(maxWidth, maxHeight, localFold)
            val showAdmin = settings.showsAdmin
            when (layout) {
                ShellLayout.COMPACT -> Column(Modifier.fillMaxSize()) {
                    LiveAnnouncementBanner(status = systemStatus)
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth(),
                        contentAlignment = Alignment.TopCenter,
                    ) {
                        tabsContent(Modifier.widthIn(max = 560.dp))
                    }
                    FreedomNavBar(activeTab = activeTab, showAdmin = showAdmin, onSelect = selectTab)
                }
                ShellLayout.TABLETOP -> Column(Modifier.fillMaxSize()) {
                    // Half-open on a table: everything to read sits above the hinge, the tab bar
                    // sits on the flat half below it, and nothing is drawn across the crease.
                    val fl = localFold ?: return@Column
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(fl.start),
                    ) {
                        LiveAnnouncementBanner(status = systemStatus)
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth(),
                            contentAlignment = Alignment.TopCenter,
                        ) {
                            tabsContent(Modifier.widthIn(max = 560.dp))
                        }
                    }
                    Spacer(Modifier.height(fl.end - fl.start))
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth(),
                        contentAlignment = Alignment.Center,
                    ) {
                        FreedomNavBar(activeTab = activeTab, showAdmin = showAdmin, onSelect = selectTab)
                    }
                }
                ShellLayout.RAIL, ShellLayout.TWO_PANE -> Row(Modifier.fillMaxSize()) {
                    FreedomNavRail(activeTab = activeTab, showAdmin = showAdmin, onSelect = selectTab)
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight(),
                    ) {
                        LiveAnnouncementBanner(status = systemStatus)
                        if (layout == ShellLayout.RAIL) {
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .fillMaxWidth(),
                                contentAlignment = Alignment.TopCenter,
                            ) {
                                tabsContent(Modifier.widthIn(max = 600.dp))
                            }
                        } else {
                            TwoPane(
                                fold = localFold?.takeIf { it.vertical && it.separating },
                                railWidth = NAV_RAIL_WIDTH,
                                list = { tabsContent(Modifier.fillMaxSize()) },
                                detail = {
                                    AnimatedContent(
                                        targetState = page,
                                        transitionSpec = {
                                            if (reduceMotion) {
                                                EnterTransition.None togetherWith ExitTransition.None
                                            } else {
                                                val slide = FMotion.standard(IntOffset.VisibilityThreshold)
                                                (fadeIn(FMotion.fast(delayMillis = 40)) + slideInVertically(slide) { tabShiftPx }) togetherWith
                                                    fadeOut(tween(110, easing = FExitEase))
                                            }
                                        },
                                        label = "detail",
                                    ) { target ->
                                        if (target == FreedomPage.NONE) DetailPlaceholder() else subpageContent(target)
                                    }
                                },
                            )
                        }
                    }
                }
            }

            // On narrow screens subpages slide in a few dp from the trailing edge and fade;
            // back slides them away. In two-pane they open on the right instead.
            if (layout != ShellLayout.TWO_PANE) {
                AnimatedContent(
                    targetState = page,
                    transitionSpec = {
                        val dir = if (rtl) -1 else 1
                        if (reduceMotion) {
                            EnterTransition.None togetherWith ExitTransition.None
                        } else if (targetState == FreedomPage.PAYWALL) {
                            (slideInVertically(FMotion.standard(IntOffset.VisibilityThreshold)) { it / 3 } +
                                fadeIn(tween(200, easing = FEase))) togetherWith
                                fadeOut(tween(120, easing = FExitEase))
                        } else if (initialState == FreedomPage.PAYWALL && targetState == FreedomPage.NONE) {
                            fadeIn(tween(1)) togetherWith
                                (slideOutVertically(FMotion.exit()) { it / 3 } + fadeOut(FMotion.exit()))
                        } else if (targetState != FreedomPage.NONE) {
                            (slideInHorizontally(FMotion.standard(IntOffset.VisibilityThreshold)) { dir * it / 8 } +
                                fadeIn(tween(200, easing = FEase))) togetherWith
                                fadeOut(tween(120, easing = FExitEase))
                        } else {
                            fadeIn(tween(1)) togetherWith
                                (slideOutHorizontally(FMotion.exit()) { dir * it / 8 } + fadeOut(FMotion.exit()))
                        }
                    },
                    label = "subpage",
                ) { target -> subpageContent(target) }
            }
        }
        AdminNoticeOverlay(profile)
    }
}

private val NAV_RAIL_WIDTH = 88.dp

/** List on the start side, details on the end side; split at the hinge when there is one. */
@Composable
private fun TwoPane(
    fold: LocalFold?,
    railWidth: Dp,
    list: @Composable () -> Unit,
    detail: @Composable () -> Unit,
) {
    val p = FreedomUi.palette
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val hingeStart = fold?.let { it.start - railWidth }
        val hingeWidth = fold?.let { (it.end - it.start).coerceAtLeast(0.dp) } ?: 0.dp
        val useHinge = hingeStart != null && hingeStart >= 280.dp && maxWidth - hingeStart - hingeWidth >= 280.dp
        val listWidth = when {
            useHinge -> hingeStart!!
            else -> (maxWidth * 0.42f).coerceIn(320.dp, 480.dp)
        }
        Row(Modifier.fillMaxSize()) {
            Box(
                modifier = Modifier
                    .width(listWidth)
                    .fillMaxHeight(),
                contentAlignment = Alignment.TopCenter,
            ) { list() }
            if (useHinge) {
                Spacer(Modifier.width(hingeWidth))
            } else {
                Box(
                    Modifier
                        .width(1.dp)
                        .fillMaxHeight()
                        .background(p.line),
                )
            }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight(),
                contentAlignment = Alignment.TopCenter,
            ) {
                Box(Modifier.widthIn(max = 640.dp)) { detail() }
            }
        }
    }
}

/** What the detail pane shows before anything is opened: the mark, quietly. */
@Composable
private fun DetailPlaceholder() {
    val p = FreedomUi.palette
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        FreedomMark(tint = p.line, size = 72.dp)
    }
}

private data class NavItem(val tab: FreedomTab, val icon: String, val label: String)

@Composable
private fun navItems(showAdmin: Boolean): List<NavItem> = buildList {
    add(NavItem(FreedomTab.KONTROL, "power", stringResource(R.string.ui_tab_connection)))
    add(NavItem(FreedomTab.KALKAN, "shield", stringResource(R.string.tab_shield)))
    add(NavItem(FreedomTab.HESAP, "user", stringResource(R.string.tab_account)))
    if (showAdmin) add(NavItem(FreedomTab.ADMIN, "admin", FreedomTab.ADMIN.overrideLabel ?: stringResource(FreedomTab.ADMIN.labelRes)))
}

/** One tab button, shared by the bottom bar and the side rail. */
@Composable
private fun NavButton(item: NavItem, selected: Boolean, onSelect: (FreedomTab) -> Unit, topPad: Dp, modifier: Modifier) {
    val p = FreedomUi.palette
    val tint by animateColorAsState(
        targetValue = if (selected) p.text else p.text3,
        animationSpec = if (LocalReduceMotion.current) snap() else FMotion.fast(),
        label = "navTint",
    )
    val iconTint by animateColorAsState(
        targetValue = if (selected) FStudio.GradientInk else p.text3,
        animationSpec = if (LocalReduceMotion.current) snap() else FMotion.fast(),
        label = "navIconTint",
    )
    val source = remember { MutableInteractionSource() }
    val scale = rememberPressScale(source, 0.9f)
    Column(
        modifier = modifier
            .clickable(
                interactionSource = source,
                indication = null,
                role = Role.Tab,
                onClick = { onSelect(item.tab) },
            )
            .semantics { contentDescription = item.label },
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.height(topPad))
        Box(Modifier.height(NAV_PILL_HEIGHT), contentAlignment = Alignment.Center) {
            FIcon(
                name = item.icon,
                tint = iconTint,
                size = 22.dp,
                stroke = if (selected) 1.8f else 1.6f,
                modifier = Modifier.graphicsLayer {
                    scaleX = scale
                    scaleY = scale
                },
            )
        }
        Spacer(Modifier.height(2.dp))
        Text(
            text = item.label,
            color = tint,
            fontSize = 11.5.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun FreedomNavRail(
    activeTab: FreedomTab,
    showAdmin: Boolean,
    onSelect: (FreedomTab) -> Unit,
) {
    val p = FreedomUi.palette
    val current = if (activeTab == FreedomTab.TESHIS) FreedomTab.KONTROL else activeTab
    Row(Modifier.fillMaxHeight()) {
        Column(
            modifier = Modifier
                .width(NAV_RAIL_WIDTH)
                .fillMaxHeight()
                .padding(vertical = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            FreedomMark(tint = p.text, size = 28.dp)
            Spacer(Modifier.height(28.dp))
            val items = navItems(showAdmin)
            val index = items.indexOfFirst { it.tab == current }.coerceAtLeast(0)
            val pillY by animateDpAsState(
                targetValue = NAV_RAIL_ITEM_HEIGHT * index + NAV_RAIL_TOP_PAD,
                animationSpec = fSpring(Dp.VisibilityThreshold),
                label = "railPill",
            )
            Box(Modifier.fillMaxWidth()) {
                NavPill(Modifier.align(Alignment.TopCenter).offset { IntOffset(0, pillY.roundToPx()) })
                Column(Modifier.fillMaxWidth()) {
                    for (item in items) key(item.tab) {
                        NavButton(
                            item = item,
                            selected = item.tab == current,
                            onSelect = onSelect,
                            topPad = NAV_RAIL_TOP_PAD,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(NAV_RAIL_ITEM_HEIGHT),
                        )
                    }
                }
            }
        }
        Box(
            Modifier
                .width(1.dp)
                .fillMaxHeight()
                .background(p.line),
        )
    }
}

/**
 * Floating glass tab bar. The selected tab opens into a gradient capsule with its name; the
 * others show only their icon. Widths move on a spring, so the capsule appears to flow from
 * one tab to the next.
 */
@Composable
private fun FreedomNavBar(
    activeTab: FreedomTab,
    showAdmin: Boolean,
    onSelect: (FreedomTab) -> Unit,
) {
    val current = if (activeTab == FreedomTab.TESHIS) FreedomTab.KONTROL else activeTab
    val items = navItems(showAdmin)
    val haptic = rememberHaptic()
    val shape = RoundedCornerShape(26.dp)
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 20.dp, end = 20.dp, top = 6.dp, bottom = 10.dp),
        contentAlignment = Alignment.Center,
    ) {
        Row(
            modifier = Modifier
                .widthIn(max = 460.dp)
                .fillMaxWidth()
                .height(60.dp)
                .fGlass(shape, strong = true)
                .padding(6.dp),
            horizontalArrangement = Arrangement.SpaceEvenly,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            for (item in items) key(item.tab) {
                BarTab(
                    item = item,
                    selected = item.tab == current,
                    onSelect = {
                        if (item.tab != current) haptic(HapticFeedbackConstants.CLOCK_TICK)
                        onSelect(it)
                    },
                )
            }
        }
    }
}

@Composable
private fun BarTab(item: NavItem, selected: Boolean, onSelect: (FreedomTab) -> Unit) {
    val p = FreedomUi.palette
    val reduceMotion = LocalReduceMotion.current
    val source = remember { MutableInteractionSource() }
    val scale = rememberPressScale(source, 0.92f)
    val lit by animateFloatAsState(
        targetValue = if (selected) 1f else 0f,
        animationSpec = if (reduceMotion) snap() else spring(dampingRatio = 0.8f, stiffness = 420f),
        label = "barLit",
    )
    val tint by animateColorAsState(
        targetValue = if (selected) FStudio.GradientInk else p.text2,
        animationSpec = if (reduceMotion) snap() else FMotion.fast(),
        label = "barTint",
    )
    val shape = RoundedCornerShape(20.dp)
    Row(
        modifier = Modifier
            .height(48.dp)
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
            }
            .clip(shape)
            .drawBehind {
                if (lit > 0.01f) {
                    drawRect(brush = FStudio.accent(), alpha = lit)
                }
            }
            .clickable(interactionSource = source, indication = null, role = Role.Tab, onClick = { onSelect(item.tab) })
            .semantics { contentDescription = item.label }
            .animateContentSize(if (reduceMotion) snap() else spring(dampingRatio = 0.78f, stiffness = 380f))
            .padding(horizontal = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        FIcon(name = item.icon, tint = tint, size = 21.dp, stroke = if (selected) 1.9f else 1.6f)
        if (selected) {
            Spacer(Modifier.width(8.dp))
            Text(
                text = item.label,
                color = tint,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.widthIn(max = 120.dp),
            )
        }
    }
}

private val NAV_PILL_WIDTH = 56.dp
private val NAV_PILL_HEIGHT = 32.dp
private val NAV_RAIL_TOP_PAD = 12.dp
private val NAV_RAIL_ITEM_HEIGHT = 72.dp

/** The pill behind the selected tab's icon; it slides to the new tab on a spring. */
@Composable
private fun NavPill(modifier: Modifier) {
    Box(
        modifier
            .size(NAV_PILL_WIDTH, NAV_PILL_HEIGHT)
            .clip(CircleShape)
            .background(FStudio.accent()),
    )
}

/** Position of a tab in the navigation order, so tab changes can slide the right way. */
private fun tabOrder(tab: FreedomTab): Int = when (tab) {
    FreedomTab.KONTROL, FreedomTab.TESHIS -> 0
    FreedomTab.KALKAN -> 1
    FreedomTab.HESAP -> 2
    FreedomTab.ADMIN -> 3
}

// ==================================================================================
// ONBOARDING
// ==================================================================================

/** A scrolling column at least as tall as the screen, so a weighted spacer can push buttons down. */
@Composable
private fun FFillScrollColumn(
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    BoxWithConstraints(modifier) {
        val minH = maxHeight
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .heightIn(min = minH)
                .padding(horizontal = 24.dp),
            content = content,
        )
    }
}

@Composable
private fun Bullet(icon: String, title: String, subtitle: String?, visible: Boolean, delayMillis: Int) {
    val p = FreedomUi.palette
    val a by animateFloatAsState(if (visible) 1f else 0f, if (LocalReduceMotion.current) snap() else tween(360, delayMillis, FEase), label = "bulletIn")
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 10.dp)
            .graphicsLayer {
                alpha = a
                translationY = (1f - a) * 10.dp.toPx()
            },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(36.dp)
                .clip(RoundedCornerShape(10.dp))
                .fGlass(RoundedCornerShape(10.dp)),
            contentAlignment = Alignment.Center,
        ) {
            FIcon(icon, p.text, size = 20.dp)
        }
        Spacer(Modifier.width(14.dp))
        Column {
            Text(text = title, color = p.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            if (subtitle != null) {
                Spacer(Modifier.height(2.dp))
                Text(text = subtitle, color = p.text2, fontSize = 13.sp)
            }
        }
    }
}

@Composable
private fun WelcomeScreen(
    busy: Boolean,
    statusMessage: String,
    onGoogle: () -> Unit,
    onPasskey: () -> Unit,
    onGuest: () -> Unit,
) {
    val p = FreedomUi.palette
    var shown by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { shown = true }
    var legalTab by remember { mutableStateOf<Int?>(null) }

    Box(Modifier.fillMaxSize()) {
    FFillScrollColumn(
        modifier = Modifier
            .fillMaxSize()
            .systemBarsPadding()
            .displayCutoutPadding(),
    ) {
        Spacer(Modifier.height(56.dp))
        val reduceMotion = LocalReduceMotion.current
        val markSweep by animateFloatAsState(
            targetValue = if (shown || reduceMotion) 1f else 0f,
            animationSpec = if (reduceMotion) snap() else tween(720, easing = FEase),
            label = "markDraw",
        )
        FreedomMark(tint = p.text, size = 44.dp, sweepFraction = markSweep)
        Spacer(Modifier.height(36.dp))
        Text(
            text = stringResource(R.string.ui_welcome_title),
            color = p.text,
            fontSize = 36.sp,
            lineHeight = 41.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-1.1).sp,
        )
        Spacer(Modifier.height(10.dp))
        Text(text = stringResource(R.string.ui_welcome_sub), color = p.text2, fontSize = 15.sp, lineHeight = 21.sp)
        Spacer(Modifier.height(22.dp))
        Bullet("route", stringResource(R.string.ui_welcome_b1_t), stringResource(R.string.ui_welcome_b1_s), shown, 80)
        Bullet("lock", stringResource(R.string.ui_welcome_b2_t), stringResource(R.string.ui_welcome_b2_s), shown, 160)
        Bullet("shieldcheck", stringResource(R.string.ui_welcome_b3_t), stringResource(R.string.ui_welcome_b3_s), shown, 240)
        Spacer(Modifier.weight(1f))
        Spacer(Modifier.height(28.dp))
        if (statusMessage.isNotBlank()) {
            FCrossText(statusMessage, color = p.text2, fontSize = 13f, modifier = Modifier.padding(bottom = 10.dp))
        }
        FButton(
            label = stringResource(R.string.auth_google),
            onClick = onGoogle,
            enabled = !busy,
            googleMark = true,
        )
        Spacer(Modifier.height(10.dp))
        FButton(
            label = stringResource(R.string.ui_passkey_sign_in),
            onClick = onPasskey,
            primary = false,
            enabled = !busy,
            leadingIcon = "key",
        )
        Spacer(Modifier.height(6.dp))
        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
            FTextLink(
                label = stringResource(R.string.ui_continue_no_account),
                onClick = { if (!busy) onGuest() },
                modifier = Modifier.padding(vertical = 10.dp),
                color = p.text2,
                fontSize = 14.5f,
            )
        }
        Spacer(Modifier.height(8.dp))
        Text(
            text = stringResource(R.string.ui_consent),
            color = p.text3,
            fontSize = 12.sp,
            lineHeight = 17.sp,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth(),
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.Center,
        ) {
            FTextLink(stringResource(R.string.auth_terms_link), { legalTab = LEGAL_TAB_TERMS }, color = p.text2, fontSize = 12.5f)
            FTextLink(stringResource(R.string.auth_privacy_link), { legalTab = LEGAL_TAB_PRIVACY }, color = p.text2, fontSize = 12.5f)
        }
        Spacer(Modifier.height(12.dp))
    }

    LegalOverlay(openTab = legalTab, onClose = { legalTab = null })
    }
}

@Composable
internal fun InfoDialog(title: String, body: String, onDismiss: () -> Unit) {
    val p = FreedomUi.palette
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = p.surface,
        titleContentColor = p.text,
        textContentColor = p.text2,
        title = { Text(title, fontWeight = FontWeight.SemiBold) },
        text = {
            Text(
                text = body,
                fontSize = 14.sp,
                lineHeight = 20.sp,
                modifier = Modifier
                    .heightIn(max = 420.dp)
                    .verticalScroll(rememberScrollState()),
            )
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.auth_ok), color = p.text, fontWeight = FontWeight.SemiBold)
            }
        },
    )
}

@Composable
private fun VpnPermissionScreen(
    onAllow: () -> Unit,
    onLater: () -> Unit,
) {
    val p = FreedomUi.palette
    var shown by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { shown = true }
    var showDetails by remember { mutableStateOf(false) }
    BackHandler(onBack = onLater)

    FFillScrollColumn(
        modifier = Modifier
            .fillMaxSize()
            .systemBarsPadding()
            .displayCutoutPadding(),
    ) {
        Spacer(Modifier.height(28.dp))
        Row {
            Box(Modifier.size(40.dp, 3.dp).clip(RoundedCornerShape(2.dp)).background(p.text))
            Spacer(Modifier.width(6.dp))
            Box(Modifier.size(40.dp, 3.dp).clip(RoundedCornerShape(2.dp)).background(p.text))
        }
        Spacer(Modifier.height(36.dp))
        Box(
            modifier = Modifier
                .align(Alignment.CenterHorizontally)
                .size(108.dp, 150.dp)
                .clip(RoundedCornerShape(18.dp))
                .fGlass(RoundedCornerShape(18.dp)),
            contentAlignment = Alignment.Center,
        ) {
            Box(
                modifier = Modifier
                    .size(60.dp)
                    .clip(CircleShape)
                    .background(p.surface2),
                contentAlignment = Alignment.Center,
            ) {
                FIcon("key", p.text, size = 30.dp, stroke = 1.8f)
            }
        }
        Spacer(Modifier.height(40.dp))
        Text(
            text = stringResource(R.string.ui_perm_title),
            color = p.text,
            fontSize = 30.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-0.8).sp,
        )
        Spacer(Modifier.height(8.dp))
        Text(text = stringResource(R.string.ui_perm_body), color = p.text2, fontSize = 15.sp, lineHeight = 21.sp)
        Spacer(Modifier.height(16.dp))
        Bullet("phone", stringResource(R.string.ui_perm_b1_t), stringResource(R.string.ui_perm_b1_s), shown, 80)
        Bullet("lock", stringResource(R.string.ui_perm_b2_t), stringResource(R.string.ui_perm_b2_s), shown, 160)
        Bullet("bell", stringResource(R.string.ui_perm_b3_t), stringResource(R.string.ui_perm_b3_s), shown, 240)
        FTextLink(
            label = stringResource(R.string.dialog_vpn_disclosure_title),
            onClick = { showDetails = true },
            color = p.text2,
            fontSize = 13.5f,
            modifier = Modifier.padding(top = 4.dp),
        )
        Spacer(Modifier.weight(1f))
        Spacer(Modifier.height(24.dp))
        FButton(label = stringResource(R.string.ui_perm_allow), onClick = onAllow)
        FTextLink(
            label = stringResource(R.string.ui_later),
            onClick = onLater,
            modifier = Modifier
                .align(Alignment.CenterHorizontally)
                .padding(top = 6.dp, bottom = 10.dp),
        )
    }

    if (showDetails) {
        InfoDialog(
            title = stringResource(R.string.dialog_vpn_disclosure_title),
            body = stringResource(R.string.dialog_vpn_disclosure_body),
            onDismiss = { showDetails = false },
        )
    }
}

// ==================================================================================
// HOME (Connection) TAB
// ==================================================================================

/** Session traffic of this app's uid since the tunnel came up (the tunnel carries the device's traffic). */
private object SessionTraffic {
    private var key = -1L
    private var rx0 = 0L
    private var tx0 = 0L

    @Synchronized
    fun read(sessionKey: Long): Pair<Long, Long> {
        val uid = Process.myUid()
        val rx = TrafficStats.getUidRxBytes(uid).coerceAtLeast(0L)
        val tx = TrafficStats.getUidTxBytes(uid).coerceAtLeast(0L)
        if (sessionKey != key) {
            key = sessionKey
            rx0 = rx
            tx0 = tx
        }
        return (rx - rx0).coerceAtLeast(0L) to (tx - tx0).coerceAtLeast(0L)
    }
}

internal fun formatBytes(bytes: Long): String {
    val locale = Locale.getDefault()
    return when {
        bytes < 1024L -> "$bytes B"
        bytes < 1024L * 1024L -> String.format(locale, "%.0f KB", bytes / 1024.0)
        bytes < 1024L * 1024L * 1024L -> String.format(locale, "%.1f MB", bytes / (1024.0 * 1024.0))
        else -> String.format(locale, "%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0))
    }
}

internal fun formatElapsed(ms: Long): String {
    val s = (ms / 1000L).coerceAtLeast(0L)
    return String.format(Locale.US, "%02d:%02d:%02d", s / 3600L, (s / 60L) % 60L, s % 60L)
}

@Composable
private fun HomeTab(
    vpn: VpnSnapshot,
    settings: FreedomSettings,
    diagnostics: DiagnosticsUiState,
    proActive: Boolean,
    profile: CloudProfile?,
    onToggle: () -> Unit,
    onSelectFree: () -> Unit,
    onSelectVpn: () -> Unit,
    onOpenPaywall: () -> Unit,
) {
    val p = FreedomUi.palette
    val state = vpn.state
    val vpnMode = settings.tunnelMode != TunnelMode.DIRECT_DPI

    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    var rxBytes by remember { mutableLongStateOf(0L) }
    var txBytes by remember { mutableLongStateOf(0L) }
    LaunchedEffect(state, vpn.connectedSinceMs) {
        while (state == VpnState.CONNECTED) {
            now = System.currentTimeMillis()
            val (rx, tx) = withContext(Dispatchers.IO) { SessionTraffic.read(vpn.connectedSinceMs) }
            rxBytes = rx
            txBytes = tx
            delay(1000)
        }
    }

    val modeName = stringResource(if (vpn.tunnelMode != TunnelMode.DIRECT_DPI) R.string.ui_mode_vpn else R.string.ui_mode_bypass)
    // Tunnel up but no usable network (airplane mode, lost signal): say so instead of "connected".
    val offline = state == VpnState.CONNECTED && vpn.waitingForNetwork
    val statusLabel = when {
        offline -> stringResource(R.string.diag_offline)
        else -> when (state) {
        VpnState.IDLE -> stringResource(R.string.ui_status_unprotected)
        VpnState.CONNECTING -> stringResource(R.string.status_connecting)
        VpnState.CONNECTED -> stringResource(R.string.ui_status_protected)
        VpnState.ERROR -> stringResource(R.string.status_error)
        }
    }
    val statusColor by animateColorAsState(
        targetValue = if (offline) p.warn else when (state) {
            VpnState.CONNECTED -> p.accent
            VpnState.CONNECTING -> p.warn
            VpnState.ERROR -> p.danger
            VpnState.IDLE -> p.text3
        },
        animationSpec = if (LocalReduceMotion.current) snap() else tween(260, easing = FEase),
        label = "statusColor",
    )
    val headline = when (state) {
        VpnState.CONNECTED -> if (offline) stringResource(R.string.ui_waiting_network) else stringResource(R.string.status_connected)
        VpnState.CONNECTING -> stringResource(R.string.status_connecting)
        else -> stringResource(R.string.ui_not_connected)
    }
    val networkLabel = vpn.activeNetworkLabel.ifBlank { diagnostics.networkLabel }
    val subtitle = when (state) {
        VpnState.CONNECTED -> if (offline) stringResource(R.string.ui_waiting_network_sub) else "$modeName · ${formatElapsed(now - vpn.connectedSinceMs)}"
        VpnState.CONNECTING -> stringResource(R.string.ui_connecting_hint)
        VpnState.ERROR -> vpn.failClosedMessage ?: stringResource(R.string.status_fail_closed)
        VpnState.IDLE -> networkLabel.ifBlank { stringResource(R.string.ui_tap_to_connect) }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        // Top bar: mark + name, Pro chip.
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 24.dp, end = 20.dp, top = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            FreedomMark(tint = p.text, size = 22.dp)
            Spacer(Modifier.width(10.dp))
            Text(text = "Freedom", color = p.text, fontSize = 17.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.3).sp)
            Spacer(Modifier.weight(1f))
            if (proActive) {
                FChip(label = BRAND_PRO, color = p.gold, outlined = true)
            } else {
                FChip(label = stringResource(R.string.ui_try_pro), color = p.text, outlined = true, onClick = onOpenPaywall)
            }
        }

        Spacer(Modifier.height(18.dp))
        Row(
            modifier = Modifier
                .fGlass(CircleShape)
                .padding(horizontal = 14.dp, vertical = 7.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            StatusDot(color = statusColor, pulsing = offline || state == VpnState.CONNECTING || state == VpnState.CONNECTED)
            Spacer(Modifier.width(8.dp))
            FCrossText(statusLabel.uppercase(Locale.getDefault()), color = statusColor, fontSize = 12f, weight = FontWeight.SemiBold, letterSpacing = 0.8f)
        }
        Spacer(Modifier.height(10.dp))
        FCrossText(headline, color = p.text, fontSize = 32f, weight = FontWeight.SemiBold, letterSpacing = -0.9f)
        Spacer(Modifier.height(6.dp))
        FCrossText(subtitle, color = p.text2, fontSize = 14.5f, modifier = Modifier.padding(horizontal = 24.dp))

        Spacer(Modifier.height(12.dp))
        PowerToggle(state = state, offline = offline, onClick = onToggle)
        Box(Modifier.height(34.dp), contentAlignment = Alignment.Center) {
            when (state) {
                VpnState.CONNECTING -> FTextLink(stringResource(R.string.ui_cancel), onToggle, color = p.text2, fontSize = 14f)
                VpnState.IDLE, VpnState.ERROR -> Text(stringResource(R.string.ui_tap_to_connect), color = p.text3, fontSize = 13.5.sp)
                VpnState.CONNECTED -> Unit
            }
        }

        val reduceMotion = LocalReduceMotion.current
        AnimatedVisibility(
            visible = state == VpnState.CONNECTING,
            enter = if (reduceMotion) EnterTransition.None else fadeIn(tween(220)) + expandVertically(tween(280, easing = FEase)),
            exit = if (reduceMotion) ExitTransition.None else fadeOut(tween(140)) + shrinkVertically(tween(240, easing = FEase)),
        ) {
            ConnectingSteps(vpnMode = vpnMode, connecting = state == VpnState.CONNECTING)
        }
        AnimatedVisibility(
            visible = state == VpnState.CONNECTED,
            enter = if (reduceMotion) EnterTransition.None else fadeIn(tween(260, delayMillis = 120)) + expandVertically(tween(300, easing = FEase)),
            exit = if (reduceMotion) ExitTransition.None else fadeOut(tween(140)) + shrinkVertically(tween(240, easing = FEase)),
        ) {
            StatsRow(
                download = formatBytes(rxBytes),
                upload = formatBytes(txBytes),
                ping = if (vpn.latencyMs > 0L) "${vpn.latencyMs} ms" else if (diagnostics.latencyMs > 0L) "${diagnostics.latencyMs} ms" else "—",
            )
        }

        FSectionLabel(stringResource(R.string.ui_section_mode), Modifier.fillMaxWidth())
        val timeLeft = remainingProMinutes(profile, now)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            ModeCard(
                selected = !vpnMode,
                icon = "route",
                title = stringResource(R.string.ui_mode_bypass),
                subtitle = stringResource(R.string.ui_mode_bypass_sub),
                badge = null,
                badgeColor = p.text2,
                onClick = onSelectFree,
                modifier = Modifier.weight(1f),
            )
            ModeCard(
                selected = vpnMode,
                icon = "lock",
                title = stringResource(R.string.ui_mode_vpn),
                subtitle = stringResource(R.string.ui_mode_vpn_sub),
                badge = when {
                    !proActive -> BRAND_PRO
                    timeLeft != null -> stringResource(R.string.ui_time_left_hm, timeLeft / 60, timeLeft % 60)
                    else -> null
                },
                badgeColor = p.gold,
                onClick = onSelectVpn,
                modifier = Modifier.weight(1f),
            )
        }
        Spacer(Modifier.height(24.dp))
    }
}

/** Minutes of Pro left when it ends within a day (video reward), else null. */
private fun remainingProMinutes(profile: CloudProfile?, nowMs: Long): Int? {
    if (profile == null) return null
    val exp = profile.expiresAt
    if (exp <= 0L || profile.isSuperadmin) return null
    val left = exp * 1000L - nowMs
    if (left <= 0L || left > 24L * 3600_000L) return null
    return ((left + 59_999L) / 60_000L).toInt()
}

@Composable
private fun PowerToggle(
    state: VpnState,
    offline: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val p = FreedomUi.palette
    val reduceMotion = LocalReduceMotion.current
    val haptic = rememberHaptic()
    val source = remember { MutableInteractionSource() }
    val scale = rememberPressScale(source, 0.95f)
    val connected = state == VpnState.CONNECTED
    val connecting = state == VpnState.CONNECTING
    val glass = glassFor(p)

    val colorSpec: AnimationSpec<Color> = if (reduceMotion) snap() else tween(520, easing = FEase)
    // 0 = resting glass orb, 1 = lit gradient orb.
    val on by animateFloatAsState(
        targetValue = if (connected) 1f else 0f,
        animationSpec = if (reduceMotion) snap() else spring(dampingRatio = 0.9f, stiffness = 140f),
        label = "orbOn",
    )
    val glowColor by animateColorAsState(
        targetValue = when {
            connected && offline -> FStudio.Amber
            connected -> FStudio.Green
            connecting -> FStudio.Amber
            state == VpnState.ERROR -> FStudio.Coral
            else -> FStudio.Teal
        },
        animationSpec = colorSpec,
        label = "orbGlow",
    )
    val glowLevel by animateFloatAsState(
        targetValue = when {
            connected && !offline -> 1f
            connected || connecting -> 0.6f
            state == VpnState.ERROR -> 0.6f
            else -> 0.28f
        },
        animationSpec = if (reduceMotion) snap() else tween(700, easing = FEase),
        label = "orbGlowLevel",
    )
    val iconTint by animateColorAsState(if (connected) FStudio.GradientInk else p.text, colorSpec, label = "pwrIcon")
    val ringAlpha by animateFloatAsState(
        targetValue = if (connected) 0.95f else if (connecting) 0.75f else 0.38f,
        animationSpec = if (reduceMotion) snap() else tween(600, easing = FEase),
        label = "orbRing",
    )

    // Living motion: breathing glow, a turning gradient ring and, while protected, ripples.
    val live = rememberInfiniteTransition(label = "orbLive")
    val breathe by live.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(3200, easing = FEase), RepeatMode.Reverse),
        label = "orbBreathe",
    )
    val turn by live.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(12000, easing = LinearEasing), RepeatMode.Restart),
        label = "orbTurn",
    )
    val ripple by live.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(2800, easing = LinearEasing), RepeatMode.Restart),
        label = "orbRipple",
    )

    // When the tunnel comes up: the spinning arc closes into a full ring and fades, a soft ring
    // widens out, the power icon gives one small spring "pop", and the phone ticks once.
    val bloom = remember { Animatable(1f) }
    val close = remember { Animatable(1f) }
    val iconPop = remember { Animatable(1f) }
    var lastState by remember { mutableStateOf(state) }
    LaunchedEffect(state) {
        if (state == VpnState.CONNECTED && lastState != VpnState.CONNECTED) {
            haptic(HapticFeedbackConstants.CONFIRM)
            if (!reduceMotion) {
                coroutineScope {
                    launch {
                        close.snapTo(0f)
                        close.animateTo(1f, tween(520, easing = FEase))
                    }
                    launch {
                        bloom.snapTo(0f)
                        bloom.animateTo(1f, tween(900, delayMillis = 100, easing = FEase))
                    }
                    launch {
                        iconPop.snapTo(0.82f)
                        iconPop.animateTo(1f, FMotion.emphasis())
                    }
                }
            }
        } else if (state == VpnState.ERROR && lastState != VpnState.ERROR) {
            haptic(HapticFeedbackConstants.REJECT)
        }
        lastState = state
    }

    val label = when (state) {
        VpnState.CONNECTED -> stringResource(R.string.status_connected)
        VpnState.CONNECTING -> stringResource(R.string.status_connecting)
        else -> stringResource(R.string.ui_tap_to_connect)
    }

    Box(
        modifier = modifier.size(244.dp),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.fillMaxSize()) {
            val c = center
            val r = 88.dp.toPx()
            val br = if (reduceMotion) 0.5f else breathe
            // Glow behind the orb.
            val glowR = r * (1.45f + 0.10f * br * glowLevel)
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        glowColor.copy(alpha = (if (p.isDark) 0.42f else 0.30f) * glowLevel),
                        glowColor.copy(alpha = 0.10f * glowLevel),
                        Color.Transparent,
                    ),
                    center = c,
                    radius = glowR,
                ),
                radius = glowR,
                center = c,
            )
            // Ripples while protected.
            if (on > 0.5f && !reduceMotion && !offline) {
                for (i in 0..1) {
                    val v = (ripple + i * 0.5f) % 1f
                    drawCircle(
                        color = FStudio.Green.copy(alpha = 0.32f * (1f - v) * on),
                        radius = r + 40.dp.toPx() * v,
                        center = c,
                        style = Stroke(1.5.dp.toPx()),
                    )
                }
            }
            // Turning gradient ring.
            val rr = 100.dp.toPx()
            rotate(if (reduceMotion) 0f else turn, c) {
                drawCircle(
                    brush = Brush.sweepGradient(
                        listOf(
                            FStudio.Green.copy(alpha = ringAlpha),
                            FStudio.Teal.copy(alpha = ringAlpha),
                            FStudio.Violet.copy(alpha = ringAlpha * 0.8f),
                            Color.Transparent,
                            FStudio.Green.copy(alpha = ringAlpha),
                        ),
                        center = c,
                    ),
                    radius = rr,
                    center = c,
                    style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round),
                )
            }
            val k = close.value
            if (k < 1f) {
                val ar = rr
                drawArc(
                    color = FStudio.Green.copy(alpha = 1f - k),
                    startAngle = -90f,
                    sweepAngle = 110f + 250f * k,
                    useCenter = false,
                    topLeft = Offset(c.x - ar, c.y - ar),
                    size = Size(ar * 2, ar * 2),
                    style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round),
                )
            }
            val b = bloom.value
            if (b < 1f) {
                drawCircle(color = FStudio.Green.copy(alpha = 0.45f * (1f - b)), radius = r + 44.dp.toPx() * b, center = c, style = Stroke(3.dp.toPx() * (1f - b) + 0.5f))
            }
        }
        AnimatedVisibility(
            visible = connecting,
            enter = if (reduceMotion) EnterTransition.None else fadeIn(tween(240)),
            exit = if (reduceMotion) ExitTransition.None else fadeOut(tween(240)),
        ) {
            ConnectingArc(color = p.text)
        }
        Box(
            modifier = Modifier
                .size(176.dp)
                .graphicsLayer {
                    scaleX = scale
                    scaleY = scale
                }
                .clip(CircleShape)
                .drawBehind {
                    val c = center
                    val r = size.minDimension / 2f
                    // Resting glass.
                    drawCircle(glass.fillStrong, r, c)
                    // Lit gradient, fading in as the tunnel comes up.
                    if (on > 0.01f) {
                        drawCircle(
                            brush = Brush.linearGradient(
                                listOf(Color(0xFF7CF0B4), FStudio.Green, FStudio.Teal),
                                start = Offset(0f, 0f),
                                end = Offset(size.width, size.height),
                            ),
                            radius = r,
                            center = c,
                            alpha = on,
                        )
                    }
                    // Soft top-left sheen gives the orb depth in both states.
                    drawCircle(
                        brush = Brush.radialGradient(
                            listOf(Color.White.copy(alpha = if (p.isDark) 0.16f else 0.55f), Color.Transparent),
                            center = Offset(c.x - r * 0.35f, c.y - r * 0.45f),
                            radius = r * 0.9f,
                        ),
                        radius = r,
                        center = c,
                    )
                    // Lit rim.
                    drawCircle(
                        brush = Brush.verticalGradient(listOf(glass.edgeTop.copy(alpha = 0.6f), glass.edgeBottom)),
                        radius = r - 0.5.dp.toPx(),
                        center = c,
                        style = Stroke(1.dp.toPx()),
                    )
                }
                .clickable(
                    interactionSource = source,
                    indication = null,
                    role = Role.Button,
                    onClick = {
                        haptic(HapticFeedbackConstants.CONTEXT_CLICK)
                        onClick()
                    },
                )
                .semantics { contentDescription = label },
            contentAlignment = Alignment.Center,
        ) {
            FIcon(
                "power",
                iconTint,
                size = 46.dp,
                stroke = 2f,
                modifier = Modifier.graphicsLayer {
                    scaleX = iconPop.value
                    scaleY = iconPop.value
                },
            )
        }
    }
}

/** The small status dot; it breathes slowly while connecting or waiting for a network. */
@Composable
private fun StatusDot(color: Color, pulsing: Boolean) {
    val reduceMotion = LocalReduceMotion.current
    val pulse = if (pulsing && !reduceMotion) {
        val t = rememberInfiniteTransition(label = "dotPulse")
        t.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(tween(1600, easing = FEase), RepeatMode.Restart),
            label = "dotPulseT",
        )
    } else {
        null
    }
    Box(Modifier.size(7.dp), contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(7.dp)) {
            val v = pulse?.value ?: 1f
            if (pulse != null) {
                // An outer ring that grows and fades, drawn outside the dot's own bounds.
                drawCircle(color = color.copy(alpha = 0.45f * (1f - v)), radius = size.minDimension / 2 * (1f + 1.4f * v))
            }
            drawCircle(color = color)
        }
    }
}

/** The thin arc that circles the button while the tunnel is coming up. Composed only while connecting. */
@Composable
private fun ConnectingArc(color: Color, modifier: Modifier = Modifier) {
    val reduceMotion = LocalReduceMotion.current
    val spin = rememberInfiniteTransition(label = "spin")
    val angle by spin.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(1100, easing = LinearEasing), RepeatMode.Restart),
        label = "spinAngle",
    )
    // The arc grows and shrinks while it turns, so it reads as work in progress, not a frozen dial.
    val sweep by spin.animateFloat(
        initialValue = 60f,
        targetValue = 170f,
        animationSpec = infiniteRepeatable(tween(900, easing = FEase), RepeatMode.Reverse),
        label = "spinSweep",
    )
    Canvas(modifier.size(244.dp)) {
        val ar = 100.dp.toPx()
        val c = center
        drawArc(
            color = color,
            startAngle = if (reduceMotion) -90f else angle - 90f,
            sweepAngle = if (reduceMotion) 110f else sweep,
            useCenter = false,
            topLeft = Offset(c.x - ar, c.y - ar),
            size = Size(ar * 2, ar * 2),
            style = Stroke(width = 2.5.dp.toPx(), cap = StrokeCap.Round),
        )
    }
}

@Composable
private fun ConnectingSteps(vpnMode: Boolean, connecting: Boolean) {
    val p = FreedomUi.palette
    var step by remember { mutableIntStateOf(0) }
    LaunchedEffect(connecting) {
        if (connecting) {
            step = 0
            delay(450)
            step = 1
            delay(650)
            step = 2
        }
    }
    val labels = listOf(
        stringResource(R.string.ui_step_network),
        stringResource(R.string.ui_step_dns),
        stringResource(if (vpnMode) R.string.ui_step_tunnel else R.string.ui_step_bypass),
    )
    Column(
        modifier = Modifier
            .padding(horizontal = 20.dp)
            .widthIn(max = 360.dp)
            .fillMaxWidth()
            .padding(top = 4.dp, bottom = 8.dp),
    ) {
        labels.forEachIndexed { i, text ->
            val done = i < step
            val active = i == step
            val tint by animateColorAsState(
                if (done || active) p.text else p.text3,
                if (LocalReduceMotion.current) snap() else tween(220, easing = FEase),
                label = "stepTint",
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 7.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(Modifier.size(20.dp), contentAlignment = Alignment.Center) {
                    when {
                        done -> FIcon("check", p.accent, size = 18.dp, stroke = 2f)
                        active -> SmallSpinner(color = p.text)
                        else -> Box(Modifier.size(6.dp).clip(CircleShape).background(p.text3))
                    }
                }
                Spacer(Modifier.width(12.dp))
                Text(text = text, color = tint, fontSize = 14.5.sp, fontWeight = if (active) FontWeight.Medium else FontWeight.Normal)
            }
        }
    }
}

@Composable
private fun SmallSpinner(color: Color, modifier: Modifier = Modifier) {
    val reduceMotion = LocalReduceMotion.current
    val t = rememberInfiniteTransition(label = "smallSpin")
    val a by t.animateFloat(0f, 360f, infiniteRepeatable(tween(900, easing = LinearEasing)), label = "smallSpinAngle")
    Canvas(modifier.size(16.dp)) {
        drawArc(
            color = color,
            startAngle = if (reduceMotion) -90f else a,
            sweepAngle = 100f,
            useCenter = false,
            style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round),
        )
    }
}

@Composable
private fun StatsRow(download: String, upload: String, ping: String) {
    val p = FreedomUi.palette
    Row(
        modifier = Modifier
            .padding(horizontal = 20.dp)
            .fillMaxWidth()
            .fGlass(RoundedCornerShape(20.dp))
            .padding(vertical = 14.dp),
    ) {
        StatCell(icon = "down", label = stringResource(R.string.ui_download), value = download, modifier = Modifier.weight(1f))
        Box(Modifier.width(1.dp).height(40.dp).background(p.line).align(Alignment.CenterVertically))
        StatCell(icon = "up", label = stringResource(R.string.ui_upload), value = upload, modifier = Modifier.weight(1f))
        Box(Modifier.width(1.dp).height(40.dp).background(p.line).align(Alignment.CenterVertically))
        StatCell(icon = "pulse", label = stringResource(R.string.metric_ping), value = ping, modifier = Modifier.weight(1f))
    }
}

@Composable
private fun StatCell(icon: String, label: String, value: String, modifier: Modifier = Modifier) {
    val p = FreedomUi.palette
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            FIcon(icon, p.text3, size = 14.dp, stroke = 1.8f)
            Spacer(Modifier.width(5.dp))
            Text(text = label, color = p.text3, fontSize = 12.sp)
        }
        Spacer(Modifier.height(4.dp))
        FRollingText(value, color = p.text, fontSize = 15.5f, weight = FontWeight.SemiBold)
    }
}

@Composable
private fun ModeCard(
    selected: Boolean,
    icon: String,
    title: String,
    subtitle: String,
    badge: String?,
    badgeColor: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val p = FreedomUi.palette
    val reduceMotion = LocalReduceMotion.current
    val source = remember { MutableInteractionSource() }
    val scale = rememberPressScale(source, 0.97f)
    val lit by animateFloatAsState(
        targetValue = if (selected) 1f else 0f,
        animationSpec = if (reduceMotion) snap() else tween(320, easing = FEase),
        label = "modeLit",
    )
    val shape = RoundedCornerShape(20.dp)
    val glass = glassFor(p)
    Column(
        modifier = modifier
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
            }
            .clip(shape)
            .fGlass(shape)
            .drawBehind {
                if (lit > 0.01f) {
                    // Selected: a faint brand wash and a gradient edge fade in.
                    drawRect(
                        brush = Brush.linearGradient(listOf(FStudio.Green.copy(alpha = 0.16f), FStudio.Teal.copy(alpha = 0.06f))),
                        alpha = lit,
                    )
                    val sw = 1.5.dp.toPx()
                    drawRoundRect(
                        brush = FStudio.accent(),
                        topLeft = Offset(sw / 2, sw / 2),
                        size = Size(size.width - sw, size.height - sw),
                        cornerRadius = androidx.compose.ui.geometry.CornerRadius(20.dp.toPx() - sw / 2),
                        style = Stroke(sw),
                        alpha = lit,
                    )
                }
            }
            .clickable(interactionSource = source, indication = null, role = Role.RadioButton, onClick = onClick)
            .padding(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(11.dp))
                    .background(glass.fillStrong)
                    .drawBehind { drawRect(brush = FStudio.accent(), alpha = lit) },
                contentAlignment = Alignment.Center,
            ) {
                FIcon(icon, if (selected) FStudio.GradientInk else p.text, size = 18.dp, stroke = 1.8f)
            }
            Spacer(Modifier.weight(1f))
            if (badge != null) {
                Text(
                    text = badge,
                    color = badgeColor,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier
                        .clip(CircleShape)
                        .background(badgeColor.copy(alpha = 0.14f))
                        .padding(horizontal = 8.dp, vertical = 3.dp),
                )
            }
        }
        Spacer(Modifier.height(14.dp))
        Text(text = title, color = p.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Spacer(Modifier.height(2.dp))
        Text(text = subtitle, color = p.text2, fontSize = 12.5.sp, lineHeight = 16.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
    }
}

// ==================================================================================
// SHIELD TAB
// ==================================================================================

@Composable
private fun ShieldTab(
    settings: FreedomSettings,
    leakAudit: LeakAuditState,
    proActive: Boolean,
    onSetStrictDns: (Boolean) -> Unit,
    onSetWebRtc: (Boolean) -> Unit,
    onSetBypassGames: (Boolean) -> Unit,
    onOpen: (FreedomPage) -> Unit,
) {
    val p = FreedomUi.palette
    val vpnMode = settings.tunnelMode != TunnelMode.DIRECT_DPI
    val callIpOn = settings.effectiveWebRtcStunShield
    val allOn = settings.strictDnsShield && leakAudit.ipv6Blocked && (!vpnMode || callIpOn)
    val checkClean = leakAudit.completed && leakAudit.dohOk && leakAudit.ipv6Blocked && leakAudit.dnsClean

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
    ) {
        FPageTitle(
            title = stringResource(R.string.tab_shield),
            subtitle = stringResource(if (allOn) R.string.ui_shield_all_on else R.string.ui_shield_some_off),
        )
        Spacer(Modifier.height(18.dp))

        // Summary: what is protecting the user right now.
        FGroup {
            Row(
                modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val tint by animateColorAsState(if (allOn) p.accent else p.warn, fTweenColor(), label = "shieldTint")
                FIcon(if (allOn) "shieldcheck" else "shield", tint, size = 26.dp, stroke = 1.8f)
                Spacer(Modifier.width(12.dp))
                Text(stringResource(R.string.ui_shield_card_title), color = p.text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            }
            SummaryLine(stringResource(R.string.metric_dns), stringResource(if (settings.strictDnsShield) R.string.metric_dns_encrypted else R.string.ui_off), settings.strictDnsShield)
            SummaryLine(stringResource(R.string.audit_ipv6_label), stringResource(if (leakAudit.ipv6Blocked) R.string.audit_ipv6_active else R.string.audit_ipv6_open), leakAudit.ipv6Blocked)
            SummaryLine(
                stringResource(R.string.switch_webrtc_title),
                if (vpnMode) stringResource(if (callIpOn) R.string.ui_on else R.string.ui_off) else BRAND_PRO,
                callIpOn,
            )
            Spacer(Modifier.height(10.dp))
        }

        FSectionLabel(stringResource(R.string.ui_section_protection))
        FGroup {
            FRow(
                title = stringResource(R.string.switch_dns_title),
                subtitle = stringResource(R.string.switch_dns_subtitle),
                icon = "lock",
                toggle = settings.strictDnsShield,
                onClick = { onSetStrictDns(!settings.strictDnsShield) },
            )
            FDivider(60.dp)
            FRow(
                title = stringResource(R.string.switch_webrtc_title),
                subtitle = stringResource(if (vpnMode) R.string.ui_webrtc_sub else R.string.switch_webrtc_subtitle),
                icon = "video",
                toggle = if (vpnMode || proActive) settings.webrtcStunShield else false,
                onClick = { onSetWebRtc(!settings.webrtcStunShield) },
            )
            FDivider(60.dp)
            FRow(
                title = stringResource(R.string.ui_blocker),
                subtitle = stringResource(R.string.ui_blocker_sub),
                icon = "filter",
                value = stringResource(if (settings.adBlockerEnabled) R.string.ui_on else R.string.ui_off),
                valueColor = if (settings.adBlockerEnabled) p.accent else p.text2,
                onClick = { onOpen(FreedomPage.BLOCKER) },
            )
        }

        FSectionLabel(stringResource(R.string.ui_section_rules))
        FGroup {
            FRow(
                title = stringResource(R.string.ui_exclude_apps),
                icon = "apps",
                value = settings.bypassApps.size.toString(),
                onClick = { onOpen(FreedomPage.EXCLUDE_APPS) },
            )
            FDivider(60.dp)
            FRow(
                title = stringResource(R.string.ui_exclude_games),
                subtitle = stringResource(R.string.ui_exclude_games_sub),
                icon = "game",
                toggle = settings.bypassGames,
                onClick = { onSetBypassGames(!settings.bypassGames) },
            )
            FDivider(60.dp)
            FRow(
                title = stringResource(R.string.ui_security_check),
                icon = "shieldcheck",
                value = when {
                    leakAudit.running -> stringResource(R.string.btn_testing)
                    !leakAudit.completed -> null
                    checkClean -> stringResource(R.string.ui_clean)
                    else -> stringResource(R.string.ui_seccheck_issue)
                },
                valueColor = if (leakAudit.completed && !checkClean) p.warn else p.text2,
                onClick = { onOpen(FreedomPage.SECURITY_CHECK) },
            )
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
internal fun fTweenColor(durationMillis: Int = 240): AnimationSpec<Color> =
    if (LocalReduceMotion.current) snap() else tween(durationMillis, easing = FEase)

@Composable
private fun SummaryLine(label: String, value: String, good: Boolean) {
    val p = FreedomUi.palette
    val dot by animateColorAsState(if (good) p.accent else p.text3, fTweenColor(), label = "sumDot")
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(6.dp).clip(CircleShape).background(dot))
        Spacer(Modifier.width(12.dp))
        Text(label, color = p.text2, fontSize = 14.sp, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
        Spacer(Modifier.width(8.dp))
        FCrossText(value, color = p.text, fontSize = 14f, weight = FontWeight.Medium)
    }
}

// ==================================================================================
// ACCOUNT TAB
// ==================================================================================

@Composable
private fun AccountTab(
    settings: FreedomSettings,
    profile: CloudProfile?,
    proActive: Boolean,
    busy: Boolean,
    rewardWorking: Boolean,
    onGoogle: () -> Unit,
    onGoPro: () -> Unit,
    onWatchVideo: () -> Unit,
    onSignOut: () -> Unit,
    onOpen: (FreedomPage) -> Unit,
) {
    val p = FreedomUi.palette
    val signedIn = settings.cloudAccessToken.isNotBlank()
    val email = profile?.email?.ifBlank { null } ?: settings.cloudEmail.ifBlank { null }
    var confirmSignOut by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
    ) {
        FPageTitle(title = stringResource(R.string.tab_account), subtitle = null)
        Spacer(Modifier.height(18.dp))

        // Identity
        FGroup {
            Row(
                modifier = Modifier.padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(48.dp)
                        .clip(CircleShape)
                        .background(FStudio.pro())
                        .padding(2.dp)
                        .clip(CircleShape)
                        .background(glassFor(p).fillStrong.copy(alpha = 1f)),
                    contentAlignment = Alignment.Center,
                ) {
                    val initial = email?.firstOrNull()?.uppercaseChar()?.toString()
                    if (initial != null) {
                        Text(initial, color = p.text, fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
                    } else {
                        FIcon("user", p.text, size = 22.dp)
                    }
                }
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        text = if (signedIn) email ?: stringResource(R.string.ui_google_account) else stringResource(R.string.ui_guest),
                        color = p.text,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = if (signedIn) stringResource(R.string.ui_google_account) else stringResource(R.string.ui_guest_sub),
                        color = p.text2,
                        fontSize = 13.sp,
                    )
                }
            }
            if (!signedIn) {
                Box(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp)) {
                    FButton(
                        label = stringResource(R.string.auth_google),
                        onClick = onGoogle,
                        enabled = !busy,
                        height = 46.dp,
                        googleMark = true,
                    )
                }
            }
        }

        // Plan
        FSectionLabel(stringResource(R.string.ui_section_plan))
        FGroup(featured = true) {
            Column(Modifier.padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        // Same plan names as the Windows app and the paywall.
                        text = if (proActive) "Freedom Pro" else "Freedom Free",
                        color = p.text,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f),
                    )
                    if (proActive) {
                        FChip(label = BRAND_PRO, color = p.gold, outlined = true)
                    } else {
                        Text(
                            text = stringResource(
                                if (PAYMENTS_ENABLED) R.string.ui_per_month else R.string.ui_price_soon,
                                rememberProPrice(),
                            ),
                            color = p.text2,
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                }
                Spacer(Modifier.height(4.dp))
                val until = profile?.takeIf { proActive && it.expiresAt > 0L && !it.isSuperadmin }?.expiresAt
                Text(
                    text = if (until != null) {
                        stringResource(R.string.ui_plan_pro_until, formatDateTime(until * 1000L))
                    } else if (proActive) {
                        stringResource(R.string.ui_mode_vpn_sub)
                    } else {
                        stringResource(R.string.ui_plan_free_sub)
                    },
                    color = p.text2,
                    fontSize = 13.sp,
                    lineHeight = 18.sp,
                )
                if (!proActive || until != null) {
                    Spacer(Modifier.height(14.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        // Until payments open, the video is the only way to Pro, so it is the main button.
                        val canBuy = !proActive && PAYMENTS_ENABLED
                        if (canBuy) {
                            FButton(label = stringResource(R.string.ui_go_pro), onClick = onGoPro, height = 44.dp, modifier = Modifier.weight(1f))
                        }
                        FButton(
                            label = stringResource(if (canBuy) R.string.ui_watch_video else R.string.ui_watch_for_pro),
                            onClick = onWatchVideo,
                            primary = !canBuy,
                            enabled = !rewardWorking,
                            height = 44.dp,
                            leadingIcon = "play",
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }
        }

        FSectionLabel(stringResource(R.string.ui_section_security))
        FGroup {
            if (signedIn) {
                FRow(title = stringResource(R.string.ui_security_devices), icon = "key", onClick = { onOpen(FreedomPage.SECURITY_DEVICES) })
                FDivider(60.dp)
            }
            FRow(title = stringResource(R.string.ui_security_check), icon = "shieldcheck", onClick = { onOpen(FreedomPage.SECURITY_CHECK) })
        }

        FSectionLabel(stringResource(R.string.ui_section_app))
        FGroup {
            FRow(title = stringResource(R.string.ui_blocker), icon = "filter", onClick = { onOpen(FreedomPage.BLOCKER) })
            FDivider(60.dp)
            FRow(title = stringResource(R.string.ui_exclude_apps), icon = "apps", onClick = { onOpen(FreedomPage.EXCLUDE_APPS) })
            FDivider(60.dp)
            FRow(title = stringResource(R.string.ui_settings), icon = "gear", onClick = { onOpen(FreedomPage.SETTINGS) })
        }

        FSectionLabel(stringResource(R.string.ui_section_help))
        FGroup {
            FRow(title = stringResource(R.string.ui_connection_test), icon = "pulse", onClick = { onOpen(FreedomPage.CONNECTION_TEST) })
            FDivider(60.dp)
            FRow(title = stringResource(R.string.ui_privacy_terms), icon = "doc", onClick = { onOpen(FreedomPage.LEGAL) })
        }

        if (signedIn) {
            Spacer(Modifier.height(18.dp))
            FGroup {
                FRow(
                    title = stringResource(R.string.ui_sign_out),
                    icon = "out",
                    titleColor = p.danger,
                    chevron = false,
                    onClick = { confirmSignOut = true },
                )
            }
        }
        Spacer(Modifier.height(24.dp))
    }

    if (confirmSignOut) {
        ConfirmDialog(
            title = stringResource(R.string.ui_sign_out),
            body = stringResource(R.string.ui_sign_out_body),
            confirmLabel = stringResource(R.string.ui_sign_out),
            danger = false,
            onConfirm = {
                confirmSignOut = false
                onSignOut()
            },
            onDismiss = { confirmSignOut = false },
        )
    }
}

internal fun formatDateTime(epochMs: Long): String =
    java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT).format(java.util.Date(epochMs))

@Composable
internal fun ConfirmDialog(
    title: String,
    body: String,
    confirmLabel: String,
    danger: Boolean,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    val p = FreedomUi.palette
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = p.surface,
        titleContentColor = p.text,
        textContentColor = p.text2,
        title = { Text(title, fontWeight = FontWeight.SemiBold) },
        text = { Text(body, fontSize = 14.sp, lineHeight = 20.sp) },
        confirmButton = {
            TextButton(onClick = onConfirm) {
                Text(confirmLabel, color = if (danger) p.danger else p.text, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.ui_cancel), color = p.text2)
            }
        },
    )
}

// ==================================================================================
// SUBPAGES
// ==================================================================================

private data class LauncherApp(val packageName: String, val label: String)

/** App icons for the app picker, as small bitmaps, kept while the app runs (about 30 KB each). */
private object AppIconCache {
    private val cache = android.util.LruCache<String, androidx.compose.ui.graphics.ImageBitmap>(300)

    fun get(pkg: String): androidx.compose.ui.graphics.ImageBitmap? = cache.get(pkg)

    fun load(context: android.content.Context, pkg: String): androidx.compose.ui.graphics.ImageBitmap? = runCatching {
        val px = (36 * context.resources.displayMetrics.density).toInt().coerceIn(48, 144)
        val d = context.packageManager.getApplicationIcon(pkg)
        val bmp = android.graphics.Bitmap.createBitmap(px, px, android.graphics.Bitmap.Config.ARGB_8888)
        val canvas = android.graphics.Canvas(bmp)
        d.setBounds(0, 0, px, px)
        d.draw(canvas)
        bmp.asImageBitmap().also { cache.put(pkg, it) }
    }.getOrNull()
}

@Composable
private fun ExcludeAppsPage(
    excluded: List<String>,
    onChange: (List<String>) -> Unit,
    onBack: () -> Unit,
) {
    val p = FreedomUi.palette
    val context = LocalContext.current
    var apps by remember { mutableStateOf<List<LauncherApp>?>(null) }
    var query by rememberSaveable { mutableStateOf("") }
    LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val found = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(intent, 0)
            }
            found
                .asSequence()
                .map { it.activityInfo }
                .filter { it.packageName != context.packageName }
                .distinctBy { it.packageName }
                .map { LauncherApp(it.packageName, it.loadLabel(pm).toString()) }
                .sortedBy { it.label.lowercase(Locale.getDefault()) }
                .toList()
        }
    }
    val set = excluded.toSet()
    val q = query.trim().lowercase(Locale.getDefault())
    val all = apps.orEmpty().filter { q.isEmpty() || it.label.lowercase(Locale.getDefault()).contains(q) || it.packageName.contains(q) }
    val chosen = all.filter { it.packageName in set }
    val rest = all.filter { it.packageName !in set }
    val toggle = { pkg: String ->
        onChange(if (pkg in set) excluded - pkg else excluded + pkg)
    }

    FSubpage(
        title = stringResource(R.string.ui_exclude_apps),
        subtitle = stringResource(R.string.ui_exclude_sub),
        onBack = onBack,
        scrollable = false,
    ) {
        Spacer(Modifier.height(16.dp))
        Row(
            modifier = Modifier
                .padding(horizontal = 20.dp)
                .fillMaxWidth()
                .height(46.dp)
                .clip(RoundedCornerShape(12.dp))
                .fGlass(RoundedCornerShape(12.dp))
                .padding(horizontal = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            FIcon("search", p.text3, size = 18.dp)
            Spacer(Modifier.width(10.dp))
            Box(Modifier.weight(1f)) {
                if (query.isEmpty()) {
                    Text(stringResource(R.string.ui_search_app), color = p.text3, fontSize = 15.sp)
                }
                BasicTextField(
                    value = query,
                    onValueChange = { query = it },
                    singleLine = true,
                    textStyle = TextStyle(color = p.text, fontSize = 15.sp, fontFamily = InterFamily),
                    cursorBrush = SolidColor(p.text),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            if (query.isNotEmpty()) {
                Box(
                    Modifier
                        .size(28.dp)
                        .clip(CircleShape)
                        .clickable(role = Role.Button, onClick = { query = "" }),
                    contentAlignment = Alignment.Center,
                ) { FIcon("x", p.text3, size = 16.dp) }
            }
        }
        Text(
            text = stringResource(R.string.ui_apply_on_reconnect),
            color = p.text3,
            fontSize = 12.5.sp,
            modifier = Modifier.padding(start = 24.dp, end = 24.dp, top = 10.dp),
        )
        if (apps == null) {
            Box(Modifier.fillMaxWidth().padding(top = 40.dp), contentAlignment = Alignment.Center) { SmallSpinner(p.text2) }
        } else {
            LazyColumn(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .imePadding(),
                contentPadding = PaddingValues(bottom = 24.dp),
            ) {
                if (chosen.isNotEmpty()) {
                    item(key = "h_ex") { FSectionLabel(stringResource(R.string.ui_excluded_count, chosen.size)) }
                    items(chosen, key = { "x_" + it.packageName }) { app ->
                        AppRow(app = app, checked = true, onToggle = { toggle(app.packageName) }, modifier = Modifier.animateItem())
                    }
                }
                item(key = "h_all") { FSectionLabel(stringResource(R.string.ui_all_apps)) }
                items(rest, key = { "a_" + it.packageName }) { app ->
                    AppRow(app = app, checked = false, onToggle = { toggle(app.packageName) }, modifier = Modifier.animateItem())
                }
            }
        }
    }
}

@Composable
private fun AppRow(app: LauncherApp, checked: Boolean, onToggle: () -> Unit, modifier: Modifier = Modifier) {
    val p = FreedomUi.palette
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clickable(role = Role.Checkbox, onClick = onToggle)
            .padding(horizontal = 24.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val context = LocalContext.current
        // The app's own icon, drawn once off the main thread and kept for the next scroll.
        val icon by androidx.compose.runtime.produceState(AppIconCache.get(app.packageName), app.packageName) {
            if (value == null) value = withContext(Dispatchers.IO) { AppIconCache.load(context, app.packageName) }
        }
        Box(
            modifier = Modifier
                .size(36.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(if (icon == null) p.surface2 else androidx.compose.ui.graphics.Color.Transparent),
            contentAlignment = Alignment.Center,
        ) {
            val bmp = icon
            if (bmp != null) {
                androidx.compose.foundation.Image(
                    bitmap = bmp,
                    contentDescription = null,
                    modifier = Modifier.size(36.dp),
                )
            } else {
                Text(
                    text = app.label.firstOrNull()?.uppercaseChar()?.toString() ?: "?",
                    color = p.text,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text(app.label, color = p.text, fontSize = 15.sp, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(app.packageName, color = p.text3, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.width(12.dp))
        FToggle(checked = checked)
    }
}

@Composable
private fun SecurityCheckPage(
    audit: LeakAuditState,
    onRun: () -> Unit,
    onBack: () -> Unit,
) {
    val p = FreedomUi.palette
    LaunchedEffect(Unit) {
        if (!audit.completed && !audit.running) onRun()
    }
    val clean = audit.completed && audit.dohOk && audit.ipv6Blocked && audit.dnsClean
    val headline = when {
        audit.running -> stringResource(R.string.row_security_check_running)
        !audit.completed -> stringResource(R.string.ui_seccheck_never)
        clean -> stringResource(R.string.ui_seccheck_ok)
        else -> stringResource(R.string.ui_seccheck_issue)
    }
    FSubpage(title = stringResource(R.string.ui_security_check), onBack = onBack) {
        Spacer(Modifier.height(18.dp))
        FGroup {
            Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(28.dp), contentAlignment = Alignment.Center) {
                    when {
                        audit.running -> SmallSpinner(p.text)
                        clean -> FIcon("shieldcheck", p.accent, size = 26.dp, stroke = 1.8f)
                        else -> FIcon("shield", if (audit.completed) p.warn else p.text2, size = 26.dp, stroke = 1.8f)
                    }
                }
                Spacer(Modifier.width(12.dp))
                FCrossText(headline, color = p.text, fontSize = 16f, weight = FontWeight.SemiBold)
            }
        }
        FSectionLabel(stringResource(R.string.ui_section_results))
        FGroup {
            CheckRow(
                title = stringResource(R.string.audit_dns_label, audit.dohProto),
                value = if (!audit.completed) "—" else if (audit.dohOk) stringResource(R.string.audit_dns_ok, audit.dohRttMs) else stringResource(R.string.audit_dns_fail),
                good = audit.completed && audit.dohOk,
                pending = !audit.completed,
            )
            FDivider()
            CheckRow(
                title = stringResource(R.string.audit_ipv6_label),
                value = if (!audit.completed) "—" else stringResource(if (audit.ipv6Blocked) R.string.audit_ipv6_active else R.string.audit_ipv6_open),
                good = audit.completed && audit.ipv6Blocked,
                pending = !audit.completed,
            )
            FDivider()
            CheckRow(
                title = stringResource(R.string.audit_stun_label),
                value = if (!audit.completed) "—" else audit.stunSummary.ifBlank { "—" },
                good = audit.completed && audit.stunPolicyOk,
                pending = !audit.completed,
            )
        }
        Text(
            text = stringResource(R.string.ui_seccheck_note),
            color = p.text3,
            fontSize = 12.5.sp,
            lineHeight = 17.sp,
            modifier = Modifier.padding(start = 24.dp, end = 24.dp, top = 12.dp),
        )
        Spacer(Modifier.height(20.dp))
        FButton(
            label = stringResource(if (audit.completed) R.string.ui_check_again else R.string.ui_check_run),
            onClick = onRun,
            enabled = !audit.running,
            modifier = Modifier.padding(horizontal = 20.dp),
        )
    }
}

@Composable
private fun CheckRow(title: String, value: String, good: Boolean, pending: Boolean) {
    val p = FreedomUi.palette
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(20.dp), contentAlignment = Alignment.Center) {
            when {
                pending -> Box(Modifier.size(6.dp).clip(CircleShape).background(p.text3))
                good -> FIcon("check", p.accent, size = 18.dp, stroke = 2f)
                else -> FIcon("x", p.warn, size = 16.dp, stroke = 2f)
            }
        }
        Spacer(Modifier.width(12.dp))
        Text(title, color = p.text, fontSize = 14.5.sp, fontWeight = FontWeight.Medium, modifier = Modifier.weight(1f))
        Spacer(Modifier.width(8.dp))
        FCrossText(value, color = p.text2, fontSize = 13.5f)
    }
}

@Composable
private fun SettingsPage(
    settings: FreedomSettings,
    currentLanguageTag: String,
    themeMode: Int,
    autoConnect: Boolean,
    actions: FreedomActions,
    onBack: () -> Unit,
) {
    val p = FreedomUi.palette
    var showTheme by remember { mutableStateOf(false) }
    var showLanguage by remember { mutableStateOf(false) }
    var showServer by remember { mutableStateOf(false) }
    val themeLabel = stringResource(
        when (themeMode) {
            FreedomUiPrefs.THEME_DARK -> R.string.ui_theme_dark
            FreedomUiPrefs.THEME_LIGHT -> R.string.ui_theme_light
            else -> R.string.ui_theme_system
        },
    )
    val languageLabel = FreedomLocaleManager.displayName(currentLanguageTag, stringResource(R.string.language_system_default))

    FSubpage(title = stringResource(R.string.ui_settings), onBack = onBack) {
        FSectionLabel(stringResource(R.string.ui_tab_connection))
        FGroup {
            FRow(
                title = stringResource(R.string.ui_auto_connect),
                subtitle = stringResource(R.string.ui_auto_connect_sub),
                icon = "power",
                toggle = autoConnect,
                onClick = { actions.setAutoConnect(!autoConnect) },
            )
            FDivider(60.dp)
            FRow(
                title = stringResource(R.string.ui_kill_switch),
                subtitle = stringResource(R.string.ui_kill_switch_sub),
                icon = "lock",
                onClick = actions.openVpnSettings,
            )
        }
        FSectionLabel(stringResource(R.string.ui_section_appearance))
        FGroup {
            FRow(title = stringResource(R.string.ui_theme), icon = "sliders", value = themeLabel, onClick = { showTheme = true })
            FDivider(60.dp)
            FRow(title = stringResource(R.string.row_language_title), icon = "globe", value = languageLabel, onClick = { showLanguage = true })
        }
        FSectionLabel(stringResource(R.string.ui_section_advanced))
        FGroup {
            FRow(
                title = stringResource(R.string.switch_http3_title),
                subtitle = stringResource(R.string.switch_http3_subtitle),
                toggle = settings.quicPassthrough,
                onClick = { actions.setQuic(!settings.quicPassthrough) },
            )
            FDivider()
            FRow(
                title = stringResource(R.string.switch_low_latency_title),
                subtitle = stringResource(R.string.switch_low_latency_subtitle),
                toggle = settings.lowLatencyPriority,
                onClick = { actions.setLowLatency(!settings.lowLatencyPriority) },
            )
            FDivider()
            val ctx = LocalContext.current
            var netReport by remember { mutableStateOf(NetReport.isEnabled(ctx)) }
            FRow(
                title = stringResource(R.string.ui_net_report),
                subtitle = stringResource(R.string.ui_net_report_sub),
                toggle = netReport,
                onClick = {
                    netReport = !netReport
                    NetReport.setEnabled(ctx, netReport)
                },
            )
            if (settings.showsAdmin) {
                FDivider()
                FRow(title = "Sunucu", subtitle = settings.cloudApiBase, onClick = { showServer = true })
            }
        }
    }

    if (showTheme) {
        ChoiceDialog(
            title = stringResource(R.string.ui_theme),
            options = listOf(
                FreedomUiPrefs.THEME_SYSTEM to stringResource(R.string.ui_theme_system),
                FreedomUiPrefs.THEME_DARK to stringResource(R.string.ui_theme_dark),
                FreedomUiPrefs.THEME_LIGHT to stringResource(R.string.ui_theme_light),
            ),
            selected = themeMode,
            onSelect = {
                actions.setThemeMode(it)
                showTheme = false
            },
            onDismiss = { showTheme = false },
        )
    }
    if (showLanguage) {
        LanguagePickerDialog(
            selectedTag = currentLanguageTag,
            onSelect = {
                showLanguage = false
                actions.selectLanguage(it)
            },
            onDismiss = { showLanguage = false },
        )
    }
    if (showServer) {
        ServerDialog(
            apiBase = settings.cloudApiBase,
            webClientId = settings.googleWebClientId,
            onSave = { base, client ->
                showServer = false
                actions.updateServer(base, client)
            },
            onDismiss = { showServer = false },
        )
    }
}

@Composable
private fun ChoiceDialog(
    title: String,
    options: List<Pair<Int, String>>,
    selected: Int,
    onSelect: (Int) -> Unit,
    onDismiss: () -> Unit,
) {
    val p = FreedomUi.palette
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = p.surface,
        titleContentColor = p.text,
        title = { Text(title, fontWeight = FontWeight.SemiBold) },
        text = {
            Column {
                for ((value, label) in options) {
                    val on = value == selected
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .clickable(role = Role.RadioButton, onClick = { onSelect(value) })
                            .padding(horizontal = 8.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(20.dp)
                                .clip(CircleShape)
                                .border(if (on) 6.dp else 1.5.dp, if (on) p.text else p.text3, CircleShape),
                        )
                        Spacer(Modifier.width(14.dp))
                        Text(label, color = p.text, fontSize = 15.sp)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.btn_close), color = p.text2) }
        },
    )
}

@Composable
private fun fieldColors() = OutlinedTextFieldDefaults.colors(
    focusedTextColor = FreedomUi.palette.text,
    unfocusedTextColor = FreedomUi.palette.text,
    focusedBorderColor = FreedomUi.palette.text2,
    unfocusedBorderColor = FreedomUi.palette.line,
    focusedLabelColor = FreedomUi.palette.text2,
    unfocusedLabelColor = FreedomUi.palette.text3,
    cursorColor = FreedomUi.palette.text,
)

@Composable
private fun ServerDialog(
    apiBase: String,
    webClientId: String,
    onSave: (String, String) -> Unit,
    onDismiss: () -> Unit,
) {
    val p = FreedomUi.palette
    var base by remember { mutableStateOf(apiBase) }
    var client by remember { mutableStateOf(webClientId) }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = p.surface,
        titleContentColor = p.text,
        title = { Text("Sunucu", fontWeight = FontWeight.SemiBold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(value = base, onValueChange = { base = it }, label = { Text("API adresi") }, singleLine = true, colors = fieldColors())
                OutlinedTextField(value = client, onValueChange = { client = it }, label = { Text("Google Web Client ID") }, singleLine = true, colors = fieldColors())
            }
        },
        confirmButton = {
            TextButton(onClick = { onSave(base.trim(), client.trim()) }) {
                Text(stringResource(R.string.btn_save), color = p.text, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.ui_cancel), color = p.text2) }
        },
    )
}

@Composable
private fun PaywallPage(
    proActive: Boolean,
    rewardAvailable: Boolean,
    working: Boolean,
    onGoPro: () -> Unit,
    onWatchVideo: () -> Unit,
    onClose: () -> Unit,
) {
    val p = FreedomUi.palette
    BackHandler(onBack = onClose)
    val closeLabel = stringResource(R.string.btn_close)
    var shown by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { shown = true }
    val features = listOf(
        Triple(R.string.ui_feat_bypass, true, true),
        Triple(R.string.ui_feat_dns, true, true),
        Triple(R.string.ui_feat_callip, false, true),
        Triple(R.string.ui_feat_cloud, false, true),
        Triple(R.string.ui_feat_alltraffic, false, true),
    )
    // The sheet follows a downward drag on its top bar; let go past 120 dp (or flick) to close,
    // otherwise it springs back.
    val reduceMotion = LocalReduceMotion.current
    val dragY = remember { Animatable(0f) }
    val dragScope = rememberCoroutineScope()
    val closeDistance = with(LocalDensity.current) { 120.dp.toPx() }
    val dragState = rememberDraggableState { delta ->
        dragScope.launch { dragY.snapTo((dragY.value + delta).coerceAtLeast(0f)) }
    }
    FFillScrollColumn(
        modifier = Modifier
            .fillMaxSize()
            .graphicsLayer {
                translationY = dragY.value
                alpha = 1f - (dragY.value / (closeDistance * 4f)).coerceIn(0f, 0.4f)
            },
    ) {
        Box(
            Modifier
                .fillMaxWidth()
                .draggable(
                    state = dragState,
                    orientation = Orientation.Vertical,
                    onDragStopped = { velocity ->
                        if (dragY.value > closeDistance || velocity > 1800f) {
                            onClose()
                        } else if (reduceMotion) {
                            dragY.snapTo(0f)
                        } else {
                            dragY.animateTo(0f, FMotion.standard())
                        }
                    },
                )
                .padding(top = 8.dp),
            contentAlignment = Alignment.TopCenter,
        ) {
            Box(
                Modifier
                    .size(36.dp, 4.dp)
                    .clip(CircleShape)
                    .background(p.line),
            )
        }
        Row(Modifier.fillMaxWidth().padding(top = 2.dp), horizontalArrangement = Arrangement.End) {
            Box(
                Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .fGlass(CircleShape)
                    .clickable(role = Role.Button, onClick = onClose)
                    .semantics { contentDescription = closeLabel },
                contentAlignment = Alignment.Center,
            ) { FIcon("x", p.text, size = 18.dp, stroke = 1.9f) }
        }
        Spacer(Modifier.height(18.dp))
        FreedomMark(tint = p.gold, size = 40.dp)
        Spacer(Modifier.height(18.dp))
        Text("Freedom Pro", color = p.text, fontSize = 32.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.9).sp)
        Spacer(Modifier.height(6.dp))
        Text(stringResource(R.string.ui_pro_sub), color = p.text2, fontSize = 15.sp, lineHeight = 21.sp)
        Spacer(Modifier.height(24.dp))

        Column(
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .fGlass(RoundedCornerShape(14.dp))
                .padding(vertical = 6.dp),
        ) {
            Row(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
                Spacer(Modifier.weight(1f))
                Text(stringResource(R.string.ui_free), color = p.text3, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center, modifier = Modifier.width(64.dp))
                Text(BRAND_PRO, color = p.gold, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center, modifier = Modifier.width(52.dp))
            }
            features.forEachIndexed { i, (res, free, pro) ->
                val a by animateFloatAsState(
                    if (shown) 1f else 0f,
                    if (LocalReduceMotion.current) snap() else tween(320, delayMillis = 60 + i * 50, easing = FEase),
                    label = "featIn",
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .graphicsLayer {
                            alpha = a
                            translationY = (1f - a) * 6.dp.toPx()
                        }
                        .padding(horizontal = 16.dp, vertical = 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(stringResource(res), color = p.text, fontSize = 14.5.sp, modifier = Modifier.weight(1f))
                    Box(Modifier.width(64.dp), contentAlignment = Alignment.Center) {
                        if (free) FIcon("check", p.text2, size = 16.dp, stroke = 2f) else Text("—", color = p.text3, fontSize = 14.sp)
                    }
                    Box(Modifier.width(52.dp), contentAlignment = Alignment.Center) {
                        if (pro) FIcon("check", p.accent, size = 16.dp, stroke = 2f)
                    }
                }
            }
        }

        Spacer(Modifier.height(24.dp))
        Row(verticalAlignment = Alignment.Bottom) {
            Text(stringResource(if (PAYMENTS_ENABLED) R.string.ui_per_month else R.string.ui_price_soon, rememberProPrice()), color = p.text, fontSize = 26.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp)
        }
        Spacer(Modifier.weight(1f))
        Spacer(Modifier.height(20.dp))
        // Payments are not open yet: no buy button that would only start a video.
        if (!proActive && PAYMENTS_ENABLED) {
            FButton(label = stringResource(R.string.ui_go_pro), onClick = onGoPro)
            Spacer(Modifier.height(10.dp))
        }
        if (rewardAvailable) {
            FButton(
                label = stringResource(R.string.ui_watch_for_pro),
                onClick = onWatchVideo,
                primary = !PAYMENTS_ENABLED,
                enabled = !working,
                leadingIcon = "play",
            )
        }
        if (!PAYMENTS_ENABLED) {
            Text(
                text = stringResource(R.string.ui_payments_soon),
                color = p.text3,
                fontSize = 12.5.sp,
                textAlign = TextAlign.Center,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 12.dp),
            )
        }
        Spacer(Modifier.height(16.dp))
    }
}

@Composable
private fun ConnectionTestPage(
    settings: FreedomSettings,
    vpn: VpnSnapshot,
    diagnostics: DiagnosticsUiState,
    onSaveTargets: (List<String>, String) -> Unit,
    onRun: () -> Unit,
    onCopyReport: () -> Unit,
    onBack: () -> Unit,
) {
    val p = FreedomUi.palette
    var targets by rememberSaveable(settings.testTargets) { mutableStateOf(settings.testTargets.joinToString(", ")) }
    var dns by rememberSaveable(settings.customDns) { mutableStateOf(settings.customDns) }
    val dirty = targets != settings.testTargets.joinToString(", ") || dns != settings.customDns

    FSubpage(title = stringResource(R.string.ui_connection_test), subtitle = diagnostics.lastRunTimestamp.ifBlank { null }, onBack = onBack) {
        Spacer(Modifier.height(18.dp))
        FGroup {
            CheckRow(
                title = stringResource(R.string.diag_label_network),
                value = diagnostics.networkLabel.ifBlank { stringResource(R.string.diag_offline) },
                good = diagnostics.networkLabel.isNotBlank(),
                pending = false,
            )
            FDivider()
            CheckRow(
                title = stringResource(R.string.diag_label_dns),
                value = diagnostics.protocolLabel.ifBlank { vpn.dnsProtocol },
                good = settings.strictDnsShield,
                pending = false,
            )
            FDivider()
            CheckRow(
                title = stringResource(R.string.diag_label_latency),
                value = if (diagnostics.latencyMs > 0L) "${diagnostics.latencyMs} ms" else "—",
                good = diagnostics.latencyMs > 0L,
                pending = diagnostics.latencyMs <= 0L,
            )
        }
        if (diagnostics.targetResults.isNotEmpty()) {
            FSectionLabel(stringResource(R.string.ui_section_results))
            FGroup {
                diagnostics.targetResults.forEachIndexed { i, r ->
                    if (i > 0) FDivider()
                    CheckRow(
                        title = r.host,
                        value = if (r.reachable && r.rttMs > 0L) "${r.rttMs} ms" else r.detail.ifBlank { stringResource(R.string.diag_result_unreachable) },
                        good = r.reachable,
                        pending = false,
                    )
                }
            }
        }
        Spacer(Modifier.height(20.dp))
        Column(Modifier.padding(horizontal = 20.dp)) {
            FButton(
                label = stringResource(if (diagnostics.running) R.string.btn_testing else R.string.btn_run_test),
                onClick = onRun,
                enabled = !diagnostics.running,
            )
            if (diagnostics.reportText.isNotBlank()) {
                Spacer(Modifier.height(10.dp))
                FButton(label = stringResource(R.string.btn_copy_report), onClick = onCopyReport, primary = false)
            }
        }
        FSectionLabel(stringResource(R.string.diag_settings_title))
        Column(Modifier.padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            OutlinedTextField(
                value = targets,
                onValueChange = { targets = it },
                label = { Text(stringResource(R.string.diag_targets_label)) },
                colors = fieldColors(),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = dns,
                onValueChange = { dns = it },
                label = { Text(stringResource(R.string.diag_custom_dns_label)) },
                singleLine = true,
                colors = fieldColors(),
                modifier = Modifier.fillMaxWidth(),
            )
            AnimatedVisibility(visible = dirty) {
                FButton(
                    label = stringResource(R.string.btn_save),
                    onClick = {
                        onSaveTargets(
                            targets.split(',', '\n', ' ').map { it.trim() }.filter { it.isNotEmpty() },
                            dns.trim(),
                        )
                    },
                    primary = false,
                    height = 46.dp,
                )
            }
        }
    }
}
