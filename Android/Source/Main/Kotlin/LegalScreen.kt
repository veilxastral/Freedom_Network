// Freedom Network — in-app Privacy Policy and Terms of Use (full screen, matches the v2 design).
//
// The texts mirror the public pages at freedom.eaquel.blahaj.tr/privacy and /terms, which exist in
// Turkish and English only. Turkish devices get Turkish, every other language gets English. The
// screen chrome (titles, tab labels) still comes from the localized string resources.

package com.freedom.network

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

internal const val LEGAL_TAB_PRIVACY = 0
internal const val LEGAL_TAB_TERMS = 1

@Immutable
internal data class LegalSection(val title: String, val body: String = "", val bullets: List<String> = emptyList())

@Immutable
internal data class LegalHighlight(val icon: String, val title: String, val text: String)

@Immutable
internal data class LegalDoc(
    val updated: String,
    val intro: String,
    val highlights: List<LegalHighlight>,
    val sections: List<LegalSection>,
    val webPath: String,
    val webLabel: String,
    val contactLabel: String,
)

internal object LegalTexts {
    const val CONTACT_EMAIL = "eaquelxonline@gmail.com"

    fun privacy(turkish: Boolean): LegalDoc = if (turkish) privacyTr else privacyEn
    fun terms(turkish: Boolean): LegalDoc = if (turkish) termsTr else termsEn

    private val privacyTr = LegalDoc(
        updated = "Son güncelleme: 11 Aralık 2026",
        intro = "Bu politika, Eaquel Studios tarafından geliştirilen Freedom Network uygulaması ve " +
            "freedom.eaquel.blahaj.tr adresindeki hizmetler için geçerlidir. Kısaca: internette ne yaptığını " +
            "kaydetmiyoruz, hesabın için gereken en az bilgiyi tutuyoruz.",
        highlights = listOf(
            LegalHighlight("shieldcheck", "Trafik kaydı yok", "Gezinme geçmişin, DNS sorguların ve tünel trafiğin kaydedilmez."),
            LegalHighlight("user", "En az bilgi", "Hesap için yalnızca e-posta, paket ve oturum bilgisi tutulur."),
            LegalHighlight("x", "İstediğin an sil", "Hesabını uygulamadan kalıcı olarak silebilirsin."),
        ),
        sections = listOf(
            LegalSection(
                "Kaydetmediklerimiz",
                bullets = listOf(
                    "Tarama geçmişin, ziyaret ettiğin alan adları ve IP adresleri",
                    "DNS sorguların",
                    "Tünelden geçen trafiğin içeriği",
                ),
            ),
            LegalSection(
                "Hesap açarsan tuttuklarımız",
                "Hesap yalnızca Pro ve Freedom Cloud için gerekir. Hesabında şunları saklarız:",
                listOf(
                    "E-posta adresin",
                    "E-postayla kaydolduysan parolanın Argon2id ile özetlenmiş hâli (parolanın kendisi saklanmaz)",
                    "Google ile giriş yaptıysan Google hesap kimliğin ve e-posta adresin; Google'dan başka bilgi istemeyiz",
                    "Paketin (Free veya Pro), bitiş tarihi ve bağlı cihaz sayın",
                    "Oturumunu açık tutan güvenlik anahtarları",
                ),
            ),
            LegalSection(
                "Sunucu kayıtları",
                "Web sunucumuz, saldırıları ve hataları tespit etmek için standart erişim kayıtları tutar: IP adresi, " +
                    "zaman ve istenen sayfa. Bu kayıtlar tünel trafiğini içermez ve en fazla 14 gün saklanır.",
            ),
            LegalSection(
                "VPN izni",
                "Uygulama, Android'in VpnService özelliğini yalnızca bağlantını şifrelemek, DPI engellerini aşmak ve " +
                    "seçtiğin modda trafiğini Freedom Cloud sunucularına taşımak için kullanır. Diğer uygulamaların " +
                    "içeriğini okumaz veya satmaz.",
            ),
            LegalSection(
                "Reklamlar",
                "Ücretsiz sürümde, istersen ödüllü bir reklam izleyerek kısa süreli Pro kazanabilirsin. Reklam izlemek " +
                    "tamamen isteğe bağlıdır. Reklamları Google AdMob gösterir; AdMob reklam göstermek ve ölçmek için " +
                    "cihazının reklam kimliği gibi bilgileri kullanabilir. Avrupa Ekonomik Alanı, İngiltere ve İsviçre'de " +
                    "reklamdan önce onayın istenir. Reklam kimliğini telefonunun ayarlarından sıfırlayabilir veya silebilirsin.",
            ),
            LegalSection(
                "Ödemeler",
                "Pro için ücretli satın alma eklendiğinde ödemeni ödeme sağlayıcısı işler. Kart bilgilerin bize ulaşmaz. " +
                    "Biz yalnızca satın almanın geçerli olup olmadığını ve paketinin bitiş tarihini saklarız.",
            ),
            LegalSection(
                "Paylaşım",
                "Bilgilerini satmayız ve reklam amacıyla kimseyle paylaşmayız. Yalnızca yasal bir zorunluluk olduğunda, " +
                    "elimizdeki bilgiyle sınırlı olarak paylaşabiliriz. Trafik kaydı tutmadığımız için bu bilgiler hiçbir " +
                    "zaman internette ne yaptığını içermez.",
            ),
            LegalSection(
                "Saklama ve silme",
                "Hesap bilgilerini hesabın açık olduğu sürece saklarız. Hesabını uygulamanın Hesap bölümünden ya da hesap " +
                    "silme sayfasından istediğin an kalıcı olarak silebilirsin. Silme işlemi hesabını, oturum anahtarlarını " +
                    "ve paket bilgini hemen kaldırır.",
            ),
            LegalSection(
                "Hakların",
                "KVKK ve GDPR kapsamında bilgilerine erişme, düzeltilmesini veya silinmesini isteme hakkın var. Bunun " +
                    "için bize e-posta gönderebilirsin.",
            ),
            LegalSection(
                "Çocuklar",
                "Freedom Network 13 yaşın altındaki çocuklara yönelik değildir ve bilerek onlardan bilgi toplamaz.",
            ),
            LegalSection(
                "Değişiklikler",
                "Bu politikayı değiştirirsek güncelleme tarihini yeniler, önemli değişiklikleri uygulamada duyururuz.",
            ),
        ),
        webPath = "/privacy",
        webLabel = "Web sürümünü aç",
        contactLabel = "İletişim",
    )

    private val privacyEn = LegalDoc(
        updated = "Last updated: December 11, 2026",
        intro = "This policy covers the Freedom Network app by Eaquel Studios and the services at " +
            "freedom.eaquel.blahaj.tr. In short: we don't record what you do online, and we keep only the " +
            "minimum needed for your account.",
        highlights = listOf(
            LegalHighlight("shieldcheck", "No traffic logs", "Your browsing, DNS queries and tunnel traffic are never recorded."),
            LegalHighlight("user", "Minimal data", "An account keeps only your email, plan and session keys."),
            LegalHighlight("x", "Delete anytime", "You can permanently delete your account in the app."),
        ),
        sections = listOf(
            LegalSection(
                "What we don't record",
                bullets = listOf(
                    "Your browsing history, the domains or IP addresses you visit",
                    "Your DNS queries",
                    "The content of traffic passing through the tunnel",
                ),
            ),
            LegalSection(
                "Account data",
                "An account is only needed for Pro and Freedom Cloud. We store:",
                listOf(
                    "Your email address",
                    "A password hash (Argon2id) if you signed up with email; never the password itself",
                    "Your Google account ID and email if you used Google sign-in",
                    "Your plan, its expiry date and your device count",
                    "The session keys that keep you signed in",
                ),
            ),
            LegalSection(
                "Server logs",
                "Our web server keeps standard access logs (IP address, time, requested page) for security for up to " +
                    "14 days. They never include tunnel traffic.",
            ),
            LegalSection(
                "VPN permission",
                "The app uses Android's VpnService only to encrypt your connection, get around DPI blocking and, in the " +
                    "mode you choose, carry your traffic to Freedom Cloud servers.",
            ),
            LegalSection(
                "Ads",
                "In the free tier you may choose to watch a rewarded ad for temporary Pro access. Ads are served by " +
                    "Google AdMob, which may use your device's advertising ID. Users in the EEA, UK and Switzerland are " +
                    "asked for consent first. You can reset or delete the advertising ID in your phone's settings.",
            ),
            LegalSection(
                "Payments",
                "When paid Pro becomes available, the payment provider processes your payment; we never receive card details.",
            ),
            LegalSection(
                "Sharing",
                "We don't sell your data or share it for advertising. We only disclose what we hold when legally required.",
            ),
            LegalSection(
                "Deletion and rights",
                "Delete your account at any time in the app or on the account deletion page. You can request access, " +
                    "correction or deletion by email under KVKK and GDPR.",
            ),
            LegalSection("Children", "The service isn't directed at children under 13."),
        ),
        webPath = "/privacy",
        webLabel = "Open the web version",
        contactLabel = "Contact",
    )

    private val termsTr = LegalDoc(
        updated = "Son güncelleme: 11 Aralık 2026",
        intro = "Freedom Network'ü kullanarak bu koşulları kabul etmiş olursun. Hizmeti Eaquel Studios sağlar.",
        highlights = listOf(
            LegalHighlight("globe", "Engelleri aş", "Free cihazında çalışır, Pro şifreli tünel sağlar."),
            LegalHighlight("play", "Ödüllü reklam", "Bir reklamı sonuna kadar izle, 3 saat Pro kazan."),
            LegalHighlight("lock", "Adil kullanım", "Yasa dışı kullanım ve kötüye kullanım yasaktır."),
        ),
        sections = listOf(
            LegalSection(
                "Hizmet",
                "Freedom Network, internet engellerini aşmak ve bağlantını korumak için bir uygulama ve buna bağlı " +
                    "sunucu hizmetleridir. Free sürüm cihazında çalışır. Pro sürüm Freedom Cloud sunucuları üzerinden " +
                    "şifreli tünel sağlar.",
            ),
            LegalSection(
                "Hesap",
                "Pro için bir hesap açman gerekir. Hesap bilgilerini doğru tutmak ve hesabını korumak senin " +
                    "sorumluluğundadır. Hesabını başkasıyla paylaşmamalısın.",
            ),
            LegalSection(
                "Pro ve ödüllü reklam",
                "Ödüllü bir reklamı sonuna kadar izlediğinde hesabına 3 saat Pro tanımlanır. Günlük reklam sayısı sınırlı " +
                    "olabilir. Reklamlara sahte etkileşim üretmek, otomatik araçlar kullanmak veya sistemi kötüye kullanmak " +
                    "yasaktır ve hesabın kapatılmasına yol açabilir. Ücretli Pro sunulduğunda fiyat, süre ve iade koşulları " +
                    "satın almadan önce uygulamada gösterilir.",
            ),
            LegalSection(
                "Kabul edilebilir kullanım",
                "Hizmeti şu amaçlarla kullanamazsın:",
                listOf(
                    "Yasa dışı faaliyetler",
                    "Başkalarına saldırı veya izinsiz erişim",
                    "İstenmeyen toplu mesaj (spam) ve zararlı yazılım yaymak",
                    "Çocukların istismarı",
                    "Sunucularımızı aşırı yükleyerek diğer kullanıcıları engellemek",
                ),
            ),
            LegalSection(
                "Sorumluluk",
                "Hizmeti olduğu gibi sunarız. Kesintisiz çalışacağını, her engeli aşacağını veya her ülkede " +
                    "kullanılabileceğini garanti etmeyiz. Bulunduğun ülkede bu tür hizmetlerin yasal olup olmadığını kontrol " +
                    "etmek senin sorumluluğundadır. Yasaların izin verdiği ölçüde dolaylı zararlardan sorumlu değiliz.",
            ),
            LegalSection(
                "Fesih",
                "Hesabını istediğin an silebilirsin. Bu koşulları ihlal eden hesapları askıya alabilir veya kapatabiliriz.",
            ),
            LegalSection(
                "Değişiklikler ve hukuk",
                "Koşulları güncelleyebiliriz. Önemli değişiklikleri uygulamada duyururuz. Bu koşullara Türkiye " +
                    "Cumhuriyeti hukuku uygulanır.",
            ),
        ),
        webPath = "/terms",
        webLabel = "Web sürümünü aç",
        contactLabel = "İletişim",
    )

    private val termsEn = LegalDoc(
        updated = "Last updated: December 11, 2026",
        intro = "By using Freedom Network you agree to these terms. The service is provided by Eaquel Studios.",
        highlights = listOf(
            LegalHighlight("globe", "Get around blocks", "Free runs on your device; Pro adds an encrypted tunnel."),
            LegalHighlight("play", "Rewarded ads", "Watch an ad to the end to get 3 hours of Pro."),
            LegalHighlight("lock", "Fair use", "Illegal use and abuse of the service are not allowed."),
        ),
        sections = listOf(
            LegalSection(
                "Service",
                "An app and related server services to get around internet blocking and protect your connection. Free " +
                    "runs on your device; Pro provides an encrypted tunnel through Freedom Cloud servers.",
            ),
            LegalSection(
                "Rewarded ads",
                "Watching a rewarded ad to the end adds 3 hours of Pro to your account. Daily limits may apply. Fake ad " +
                    "interactions or automation are prohibited and may lead to account closure. If paid Pro is offered, " +
                    "price, duration and refund terms are shown in the app before purchase.",
            ),
            LegalSection(
                "Acceptable use",
                "You may not use the service for:",
                listOf(
                    "Illegal activity",
                    "Attacks on others or unauthorized access",
                    "Spam or spreading malware",
                    "Child exploitation",
                    "Overloading our servers",
                ),
            ),
            LegalSection(
                "Liability",
                "The service is provided as is, without guarantees of availability or that it will work in every country. " +
                    "You are responsible for checking whether such services are legal where you are.",
            ),
            LegalSection(
                "Termination and law",
                "You can delete your account at any time. We may suspend accounts that violate these terms. These terms " +
                    "are governed by the laws of the Republic of Türkiye.",
            ),
        ),
        webPath = "/terms",
        webLabel = "Open the web version",
        contactLabel = "Contact",
    )
}

/**
 * Full-screen privacy and terms page. A two-option switch at the top moves between the two
 * documents with a sliding indicator; the content slides in the direction of the switch.
 */
@Composable
internal fun LegalPage(initialTab: Int, onBack: () -> Unit, modifier: Modifier = Modifier) {
    val p = FreedomUi.palette
    val reduceMotion = LocalReduceMotion.current
    val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    val turkish = LocalConfiguration.current.locales[0]?.language == "tr"
    var tab by rememberSaveable { mutableIntStateOf(initialTab) }
    val backLabel = stringResource(R.string.ui_back)
    BackHandler(onBack = onBack)

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(p.bg)
            .statusBarsPadding()
            .navigationBarsPadding(),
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
        Text(
            text = stringResource(R.string.ui_privacy_terms),
            color = p.text,
            fontSize = 28.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-0.6).sp,
            modifier = Modifier.padding(start = 24.dp, end = 24.dp, top = 8.dp),
        )
        Spacer(Modifier.height(16.dp))
        LegalSwitch(
            labels = listOf(stringResource(R.string.auth_privacy_link), stringResource(R.string.auth_terms_link)),
            selected = tab,
            onSelect = { tab = it },
        )
        Spacer(Modifier.height(6.dp))
        AnimatedContent(
            targetState = tab,
            transitionSpec = {
                if (reduceMotion) {
                    EnterTransition.None togetherWith ExitTransition.None
                } else {
                    val forward = targetState > initialState
                    val dir = (if (forward) 1 else -1) * (if (rtl) -1 else 1)
                    (slideInHorizontally(tween(320, easing = FEase)) { dir * it / 6 } + fadeIn(tween(240, delayMillis = 40))) togetherWith
                        (slideOutHorizontally(tween(260, easing = FEase)) { -dir * it / 10 } + fadeOut(tween(140)))
                }
            },
            label = "legalTab",
            modifier = Modifier.weight(1f),
        ) { current ->
            val doc = if (current == LEGAL_TAB_TERMS) LegalTexts.terms(turkish) else LegalTexts.privacy(turkish)
            LegalDocBody(doc)
        }
    }
}

/** Slides [LegalPage] up over whatever is under it (used on the welcome screen). */
@Composable
internal fun LegalOverlay(openTab: Int?, onClose: () -> Unit) {
    val reduceMotion = LocalReduceMotion.current
    // Keeps the last opened tab while the page slides away (plain holder: no recomposition).
    val lastTab = remember { IntArray(1) }
    if (openTab != null) lastTab[0] = openTab
    AnimatedVisibility(
        visible = openTab != null,
        enter = if (reduceMotion) EnterTransition.None else slideInVertically(tween(360, easing = FEase)) { it / 5 } + fadeIn(tween(240)),
        exit = if (reduceMotion) ExitTransition.None else slideOutVertically(tween(260, easing = FEase)) { it / 6 } + fadeOut(tween(200)),
    ) {
        LegalPage(initialTab = lastTab[0], onBack = onClose)
    }
}

@Composable
private fun LegalSwitch(labels: List<String>, selected: Int, onSelect: (Int) -> Unit) {
    val p = FreedomUi.palette
    val reduceMotion = LocalReduceMotion.current
    val shape = RoundedCornerShape(12.dp)
    BoxWithConstraints(
        modifier = Modifier
            .padding(horizontal = 20.dp)
            .fillMaxWidth()
            .height(44.dp)
            .clip(shape)
            .background(p.surface2)
            .padding(4.dp),
    ) {
        val segment = maxWidth / labels.size
        val x by animateDpAsState(
            targetValue = segment * selected,
            animationSpec = if (reduceMotion) tween<Dp>(0) else spring<Dp>(dampingRatio = 0.82f, stiffness = Spring.StiffnessMediumLow),
            label = "legalSwitch",
        )
        Box(
            Modifier
                .offset(x = x)
                .width(segment)
                .fillMaxHeight()
                .clip(RoundedCornerShape(9.dp))
                .background(p.surface)
                .border(1.dp, p.line, RoundedCornerShape(9.dp)),
        )
        Row(Modifier.fillMaxSize()) {
            labels.forEachIndexed { i, label ->
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .clip(RoundedCornerShape(9.dp))
                        .clickable(role = Role.Tab) { onSelect(i) },
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = label,
                        color = if (i == selected) p.text else p.text2,
                        fontSize = 14.sp,
                        fontWeight = if (i == selected) FontWeight.SemiBold else FontWeight.Medium,
                        maxLines = 1,
                    )
                }
            }
        }
    }
}

@Composable
private fun LegalDocBody(doc: LegalDoc) {
    val p = FreedomUi.palette
    val uri = LocalUriHandler.current
    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
    ) {
        Text(
            text = doc.updated,
            color = p.text3,
            fontSize = 12.5.sp,
            modifier = Modifier.padding(start = 24.dp, end = 24.dp, top = 14.dp),
        )
        Spacer(Modifier.height(8.dp))
        Text(
            text = doc.intro,
            color = p.text2,
            fontSize = 15.sp,
            lineHeight = 22.sp,
            modifier = Modifier.padding(horizontal = 24.dp),
        )
        Spacer(Modifier.height(18.dp))
        // Three short highlights first, so the page reads at a glance.
        FGroup {
            doc.highlights.forEachIndexed { i, h ->
                if (i > 0) FDivider(62.dp)
                Row(
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.Top,
                ) {
                    Box(
                        modifier = Modifier
                            .size(32.dp)
                            .clip(RoundedCornerShape(9.dp))
                            .background(p.accentSoft),
                        contentAlignment = Alignment.Center,
                    ) {
                        FIcon(h.icon, p.accent, size = 18.dp)
                    }
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        Text(h.title, color = p.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Spacer(Modifier.height(2.dp))
                        Text(h.text, color = p.text2, fontSize = 13.5.sp, lineHeight = 19.sp)
                    }
                }
            }
        }
        doc.sections.forEach { section ->
            FSectionLabel(section.title)
            FGroup {
                Column(Modifier.padding(horizontal = 16.dp, vertical = 14.dp)) {
                    if (section.body.isNotBlank()) {
                        Text(section.body, color = p.text, fontSize = 14.5.sp, lineHeight = 21.sp)
                    }
                    if (section.bullets.isNotEmpty()) {
                        if (section.body.isNotBlank()) Spacer(Modifier.height(10.dp))
                        section.bullets.forEachIndexed { i, b ->
                            if (i > 0) Spacer(Modifier.height(8.dp))
                            Row(verticalAlignment = Alignment.Top) {
                                Box(
                                    Modifier
                                        .padding(top = 8.dp)
                                        .size(5.dp)
                                        .clip(CircleShape)
                                        .background(p.accent),
                                )
                                Spacer(Modifier.width(12.dp))
                                Text(b, color = p.text, fontSize = 14.5.sp, lineHeight = 21.sp, modifier = Modifier.weight(1f))
                            }
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(22.dp))
        FGroup {
            FRow(
                title = doc.webLabel,
                icon = "globe",
                onClick = { runCatching { uri.openUri(DEFAULT_CLOUD_API_BASE + doc.webPath) } },
            )
            FDivider(60.dp)
            FRow(
                title = doc.contactLabel,
                subtitle = LegalTexts.CONTACT_EMAIL,
                icon = "bell",
                onClick = { runCatching { uri.openUri("mailto:" + LegalTexts.CONTACT_EMAIL) } },
            )
        }
        Spacer(Modifier.height(16.dp))
        Text(
            text = "© 2026 Eaquel Studios",
            color = p.text3,
            fontSize = 12.sp,
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp),
        )
        Spacer(Modifier.height(28.dp))
    }
}
