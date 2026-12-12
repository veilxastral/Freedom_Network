package com.freedom.network

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

/**
 * Automated 2026–2027 Google Play & Global Release Readiness verification suite:
 * - 50-locale string resource parity, non-empty check, placeholder parity, and locales_config.xml sync
 * - RTL sliding route selector & chevron rotation math + 50-locale tag normalization
 * - Play vs Direct flavor policy enforcement, Proto codec round-trip, and secret redaction
 */
class ReleaseReadinessTests {

    private fun resolveResDir(): File {
        val candidates = listOf(
            File("Source/Main/Resources"),
            File("Android/Source/Main/Resources"),
        )
        return candidates.firstOrNull { it.isDirectory }
            ?: error("Could not locate Android/Source/Main/Resources from cwd=${File(".").absolutePath}")
    }

    private fun parseStringsXml(file: File): Pair<Map<String, String>, Set<String>> {
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file)
        val nodes = doc.getElementsByTagName("string")
        val map = LinkedHashMap<String, String>()
        val nonTranslatable = HashSet<String>()
        for (i in 0 until nodes.length) {
            val el = nodes.item(i) as Element
            val name = el.getAttribute("name")
            if (el.getAttribute("translatable") == "false") {
                nonTranslatable.add(name)
            }
            map[name] = el.textContent ?: ""
        }
        return map to nonTranslatable
    }

    private fun extractPlaceholders(value: String): List<String> =
        Regex("""%\d+\$[sd]""").findAll(value).map { it.value }.sorted().toList()

    @Test
    fun all50LocalesHaveCompleteParityAndValidPlaceholders() {
        val resDir = resolveResDir()
        val expectedFolders = listOf(
            "values",
            "values-tr", "values-es", "values-fr", "values-de", "values-it",
            "values-pt-rBR", "values-pt-rPT", "values-ru", "values-uk", "values-pl",
            "values-nl", "values-sv", "values-nb", "values-da", "values-fi",
            "values-cs", "values-sk", "values-hu", "values-ro", "values-bg",
            "values-el", "values-hr", "values-sr", "values-sl", "values-lt",
            "values-lv", "values-et",
            "values-ar", "values-fa", "values-iw", "values-ur",
            "values-hi", "values-bn", "values-ta", "values-te", "values-mr",
            "values-zh-rCN", "values-zh-rTW", "values-ja", "values-ko", "values-vi",
            "values-th", "values-in", "values-ms", "values-b+fil", "values-az",
            "values-kk", "values-uz", "values-sw",
        )
        assertEquals("Expected exactly 50 locale folders", 50, expectedFolders.size)

        val baseFile = File(resDir, "values/strings.xml")
        assertTrue("Default English values/strings.xml must exist", baseFile.isFile)
        val (baseStrings, nonTranslatable) = parseStringsXml(baseFile)
        val expectedKeys = baseStrings.keys - nonTranslatable
        assertTrue("Expected at least 100 translatable keys", expectedKeys.size >= 100)

        for (folder in expectedFolders) {
            val f = File(resDir, "$folder/strings.xml")
            assertTrue("Missing strings.xml for $folder", f.isFile)
            val (strings, _) = parseStringsXml(f)
            val keys = if (folder == "values") strings.keys - nonTranslatable else strings.keys
            val missing = expectedKeys - keys
            val extra = keys - expectedKeys
            assertTrue("Missing keys in $folder: $missing", missing.isEmpty())
            assertTrue("Extra keys in $folder: $extra", extra.isEmpty())

            for (key in expectedKeys) {
                val value = strings[key].orEmpty()
                assertTrue("Empty value for '$key' in $folder", value.isNotBlank())
                val basePh = extractPlaceholders(baseStrings.getValue(key))
                val locPh = extractPlaceholders(value)
                assertEquals("Placeholder mismatch for '$key' in $folder", basePh, locPh)
            }
        }
    }

    @Test
    fun localesConfigMatchesAll50SupportedLocales() {
        val resDir = resolveResDir()
        val cfgFile = File(resDir, "xml/locales_config.xml")
        assertTrue("xml/locales_config.xml must exist", cfgFile.isFile)
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(cfgFile)
        val nodes = doc.getElementsByTagName("locale")
        val xmlTags = ArrayList<String>()
        for (i in 0 until nodes.length) {
            val el = nodes.item(i) as Element
            val tag = el.getAttribute("android:name")
            if (tag.isNotBlank()) xmlTags.add(tag)
        }
        assertEquals("locales_config.xml must list exactly 50 locales", 50, xmlTags.size)
        val managerTags = FreedomLocaleManager.SUPPORTED_LOCALES.map { it.tag }
        assertEquals("FreedomLocaleManager must list exactly 50 locales", 50, managerTags.size)
        assertEquals("locales_config.xml and FreedomLocaleManager tags must match", xmlTags, managerTags)
    }

    @Test
    fun rtlLayoutMathMirrorsRouteSelectorAndChevrons() {
        assertEquals(0f, FreedomLayoutMath.slideOffsetPx(0f, 160f, isRtl = false), 0.001f)
        assertEquals(0f, FreedomLayoutMath.slideOffsetPx(0f, 160f, isRtl = true), 0.001f)
        assertEquals(160f, FreedomLayoutMath.slideOffsetPx(1f, 160f, isRtl = false), 0.001f)
        assertEquals(-160f, FreedomLayoutMath.slideOffsetPx(1f, 160f, isRtl = true), 0.001f)
        assertEquals(80f, FreedomLayoutMath.slideOffsetPx(0.5f, 160f, isRtl = false), 0.001f)
        assertEquals(-80f, FreedomLayoutMath.slideOffsetPx(0.5f, 160f, isRtl = true), 0.001f)

        assertEquals(-90f, FreedomLayoutMath.forwardChevronRotation(isRtl = false), 0.001f)
        assertEquals(90f, FreedomLayoutMath.forwardChevronRotation(isRtl = true), 0.001f)
    }

    @Test
    fun localeTagNormalizationHandlesLegacyAndScriptVariants() {
        assertEquals("", FreedomLocaleManager.normalizeTag(""))
        assertEquals("he", FreedomLocaleManager.normalizeTag("iw"))
        assertEquals("id", FreedomLocaleManager.normalizeTag("in"))
        assertEquals("fil", FreedomLocaleManager.normalizeTag("tl"))
        assertEquals("zh-CN", FreedomLocaleManager.normalizeTag("zh-Hans-CN"))
        assertEquals("zh-TW", FreedomLocaleManager.normalizeTag("zh-Hant-TW"))
        assertEquals("pt-BR", FreedomLocaleManager.normalizeTag("pt-br"))
        assertEquals("tr", FreedomLocaleManager.normalizeTag("tr-TR"))
        assertEquals("Türkçe", FreedomLocaleManager.displayName("tr", "System Default"))
        assertEquals("System Default", FreedomLocaleManager.displayName("", "System Default"))
    }

    @Test
    fun settingsProtoCodecRoundTripsDisclosureAndLanguageTag() {
        val defaults = FreedomSettings()
        assertFalse("Adblocker must be disabled by default for Google Play compliance", defaults.adBlockerEnabled)
        assertEquals(DEFAULT_CLOUD_API_BASE, defaults.cloudApiBase)

        val original = FreedomSettings(
            tunnelMode = TunnelMode.FREEDOM_CLOUD,
            customRelayUri = "https://relay.example.com:443",
            strictDnsShield = true,
            adBlockerEnabled = false,
            quicPassthrough = false,
            webrtcStunShield = true,
            allowlist = listOf("example.com", "sub.test.org"),
            testTargets = listOf("cloudflare.com", "github.com"),
            customDns = "https://dns.quad9.net/dns-query",
            vpnDisclosureAccepted = true,
            languageTag = "ar",
            cloudApiBase = "https://eaquelstudios.com",
            cloudEmail = "user@eaquel.blahaj.tr",
            cloudAccessToken = "jwt.access.token",
            cloudRefreshToken = "refresh.token.value",
            cloudTier = "max",
            cloudProvisionedUri = "freedom://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef@77.216.133.227:9929?sid=a1b2c3d4e5f60718",
            cloudFailoverUri = "freedom://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef@77.216.133.227:44332?sid=a1b2c3d4e5f60718",
            googleWebClientId = "1234567890-abc.apps.googleusercontent.com",
        )
        assertTrue(original.effectiveWebRtcStunShield)
        val encoded = FreedomSettingsProtoCodec.encode(original)
        val decoded = FreedomSettingsProtoCodec.decode(encoded)
        assertEquals(original, decoded)
        assertTrue(decoded.vpnDisclosureAccepted)
        assertEquals("ar", decoded.languageTag)
        assertEquals(TunnelMode.FREEDOM_CLOUD, decoded.tunnelMode)
        assertEquals("max", decoded.cloudTier)
    }

    @Test
    fun crashLoggerRedactsCredentialsAndTokens() {
        val raw = "relay=socks5://alice:s3cr3tPass@10.0.0.1:1080 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456 token=xyz987"
        val safe = CrashLogger.sanitizeSensitive(raw)
        assertFalse(safe.contains("s3cr3tPass"))
        assertFalse(safe.contains("alice"))
        assertFalse(safe.contains("eyJhbGciOiJIUzI1NiJ9"))
        assertFalse(safe.contains("xyz987"))
        assertTrue(safe.contains("[REDACTED]"))
    }

    @Test
    fun lowLatencyPriorityAndRustTunBridgeCodecRoundtrip() {
        val defaultSettings = FreedomSettings()
        assertTrue(defaultSettings.lowLatencyPriority)
        assertFalse(defaultSettings.bypassGames)
        assertFalse(FreedomSettingsProtoCodec.decode(FreedomSettingsProtoCodec.encode(defaultSettings)).bypassGames)
        assertTrue(
            FreedomSettingsProtoCodec.decode(
                FreedomSettingsProtoCodec.encode(defaultSettings.copy(bypassGames = true)),
            ).bypassGames,
        )
        val encoded = FreedomSettingsProtoCodec.encode(defaultSettings.copy(lowLatencyPriority = false))
        val decoded = FreedomSettingsProtoCodec.decode(encoded)
        assertFalse(decoded.lowLatencyPriority)
        assertFalse(decoded.bypassGames)

        val rawTun = Wire.decode(RustTunBridge.encodeConfig(RustTunConfig(rawDesyncMode = true, skipFdProtect = false)))
        assertEquals(1L, rawTun.getInt(Tags.TunCfg.RAW_DESYNC_MODE))
        assertEquals(0L, rawTun.getInt(Tags.TunCfg.SKIP_FD_PROTECT))

        val tunBytes = RustTunBridge.encodeConfig(
            RustTunConfig(
                mode = TunnelMode.DIRECT_DPI,
                lowLatencyPriority = true,
                mtu = 1500,
                netHandle = 12345L,
            ),
        )
        val rec = Wire.decode(tunBytes)
        assertEquals("direct_dpi", rec.getText(Tags.TunCfg.MODE))
        assertEquals(1L, rec.getInt(Tags.TunCfg.LOW_LATENCY_PRIORITY))
        assertEquals(1500L, rec.getInt(Tags.TunCfg.MTU))
        assertEquals(12345L, rec.getInt(Tags.TunCfg.NET_HANDLE))
        assertEquals("1.4 ms", RustTunStats(jitterTenthsMs = 14L).formattedJitterMs())
    }

    @Test
    fun manifestSingleTopPrivateDns50LocalesAndRelayDebouncer() {
        val manifestFile = listOf(
            java.io.File("Source/Main/AndroidManifest.xml"),
            java.io.File("Android/Source/Main/AndroidManifest.xml"),
        ).first { it.isFile }
        val manifest = manifestFile.readText(Charsets.UTF_8)
        assertTrue(
            "MainActivity must declare android:launchMode=\"singleTop\"",
            manifest.contains("android:launchMode=\"singleTop\""),
        )

        val resDir = listOf(
            java.io.File("Source/Main/Resources"),
            java.io.File("Android/Source/Main/Resources"),
        ).first { it.isDirectory }
        val valuesDirs = resDir.listFiles { f -> f.isDirectory && f.name.startsWith("values") && java.io.File(f, "strings.xml").isFile }
            ?.sortedBy { it.name }
            .orEmpty()
        assertEquals(50, valuesDirs.size)
        for (dir in valuesDirs) {
            val xml = java.io.File(dir, "strings.xml").readText(Charsets.UTF_8)
            assertTrue("${dir.name} missing private_dns_strict_warning", xml.contains("name=\"private_dns_strict_warning\""))
            assertTrue("${dir.name} missing %1\$s in private_dns_strict_warning", xml.contains("%1\$s"))
            assertTrue("${dir.name} missing btn_network_settings", xml.contains("name=\"btn_network_settings\""))
        }

        // Verify SettingsDebouncer coalesces rapid keystrokes into a single commit
        val writes = java.util.concurrent.atomic.AtomicInteger(0)
        val latest = java.util.concurrent.atomic.AtomicReference("")
        SettingsDebouncer(120L) { writes.incrementAndGet() }.use { debouncer ->
            for (ch in "socks5://192.0.2.1:1080") {
                latest.set(latest.get() + ch)
                debouncer.trigger()
                Thread.sleep(5L)
            }
            Thread.sleep(240L)
            assertEquals(1, writes.get())
            assertEquals("socks5://192.0.2.1:1080", latest.get())
        }
    }

    @Test
    fun freedomProtocolUriParsingAndLogRedaction() {
        val pubHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val sidHex = "a1b2c3d4e5f60718"
        val uri = "freedom://$pubHex@77.216.133.227:9929?sid=$sidHex"
        val parsed = ExitRelayConfig.parse(uri)
        assertNotNull(parsed)
        assertEquals("freedom", parsed!!.scheme)
        assertEquals("77.216.133.227", parsed.host)
        assertEquals(9929, parsed.port)
        assertEquals(pubHex, parsed.username)
        assertEquals(sidHex, parsed.sid)
        assertEquals("FREEDOM 77.216.133.227:9929", parsed.label())

        // Invalid freedom:// URIs (short key, missing sid, bad sid) must be rejected
        assertNull(ExitRelayConfig.parse("freedom://shortkey@77.216.133.227:9929?sid=$sidHex"))
        assertNull(ExitRelayConfig.parse("freedom://$pubHex@77.216.133.227:9929"))
        assertNull(ExitRelayConfig.parse("freedom://$pubHex@77.216.133.227:9929?sid=short"))

        // CrashLogger must redact both pubkey and sid from logs
        val scrubbed = CrashLogger.sanitizeSensitive("connecting to $uri")
        assertFalse(scrubbed.contains(pubHex))
        assertFalse(scrubbed.contains(sidHex))
        assertTrue(scrubbed.contains("freedom://[REDACTED]@77.216.133.227:9929?sid=[REDACTED]"))
    }
}
