// Freedom Network — ad and tracker blocker screen.
//
// The blocking itself is the Rust core's DNS filter (`adblock` module): while the tunnel runs,
// every DNS question is checked against its built-in lists and a blocked name gets "no such
// domain". This screen only chooses what to block; changes reach a running tunnel at once.

package com.freedom.network

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.text.NumberFormat

/** What the blocker should stop. Off by default; turning it on picks ads, trackers and harmful sites. */
internal data class BlockerChoice(
    val enabled: Boolean,
    val ads: Boolean,
    val trackers: Boolean,
    val oem: Boolean,
    val malware: Boolean,
)

internal fun FreedomSettings.blockerChoice() = BlockerChoice(
    enabled = adBlockerEnabled,
    ads = adblockAds,
    trackers = adblockTrackers,
    oem = adblockOem,
    malware = adblockMalware,
)

@Composable
internal fun BlockerPage(
    settings: FreedomSettings,
    vpn: VpnSnapshot,
    onChange: (BlockerChoice) -> Unit,
    onBack: () -> Unit,
) {
    val p = FreedomUi.palette
    val c = settings.blockerChoice()
    val connected = vpn.state == VpnState.CONNECTED

    FSubpage(title = stringResource(R.string.ui_blocker), onBack = onBack) {
        FGroup {
            FRow(
                title = stringResource(R.string.ui_blocker),
                subtitle = stringResource(if (connected || !c.enabled) R.string.ui_blocker_sub else R.string.ui_blocker_when_connected),
                icon = "shield",
                toggle = c.enabled,
                onClick = {
                    val turningOn = !c.enabled
                    val nothingPicked = !c.ads && !c.trackers && !c.oem && !c.malware
                    onChange(
                        if (turningOn && nothingPicked) {
                            c.copy(enabled = true, ads = true, trackers = true, malware = true)
                        } else {
                            c.copy(enabled = turningOn)
                        },
                    )
                },
            )
        }

        AnimatedVisibility(
            visible = c.enabled,
            enter = fadeIn() + expandVertically(),
            exit = fadeOut() + shrinkVertically(),
        ) {
            Column {
                FSectionLabel(stringResource(R.string.ui_blocker_section_types))
                FGroup {
                    FRow(
                        title = stringResource(R.string.ui_blocker_cat_ads),
                        toggle = c.ads,
                        onClick = { onChange(c.copy(ads = !c.ads)) },
                    )
                    FDivider()
                    FRow(
                        title = stringResource(R.string.ui_blocker_cat_trackers),
                        toggle = c.trackers,
                        onClick = { onChange(c.copy(trackers = !c.trackers)) },
                    )
                    FDivider()
                    FRow(
                        title = stringResource(R.string.ui_blocker_cat_malware),
                        toggle = c.malware,
                        onClick = { onChange(c.copy(malware = !c.malware)) },
                    )
                    FDivider()
                    FRow(
                        title = stringResource(R.string.ui_blocker_cat_oem),
                        toggle = c.oem,
                        onClick = { onChange(c.copy(oem = !c.oem)) },
                    )
                }

                FSectionLabel(stringResource(R.string.ui_blocker_recent))
                FGroup {
                    FRow(
                        title = stringResource(R.string.ui_blocker_blocked),
                        value = NumberFormat.getIntegerInstance().format(vpn.blockedAdsCount),
                        chevron = false,
                    )
                    val recent = vpn.recentBlockedDomains.take(8)
                    if (recent.isEmpty()) {
                        FDivider()
                        FRow(title = stringResource(R.string.ui_blocker_none_yet), titleColor = p.text3, chevron = false)
                    } else {
                        recent.forEach { host ->
                            FDivider()
                            FRow(title = host, titleColor = p.text2, chevron = false)
                        }
                    }
                }
            }
        }

        Text(
            stringResource(R.string.ui_blocker_note),
            color = p.text3,
            fontSize = 12.5.sp,
            lineHeight = 18.sp,
            modifier = Modifier.padding(start = 24.dp, end = 24.dp, top = 14.dp, bottom = 24.dp),
        )
    }
}
