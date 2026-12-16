package com.freedom.network

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.vector.PathNode
import androidx.compose.ui.graphics.vector.PathParser
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The shared icon set and the colours, checked on the JVM (the same rules as .github/ci/ui_check.py, so a
 * hand edit that skips that script still fails here).
 */
class DesignTests {
    private val sources: List<File> =
        File("Source/Main/Kotlin").listFiles { f -> f.extension == "kt" }?.toList().orEmpty()

    @Test
    fun everyIconParsesAndStaysOnTheGrid() {
        assertTrue("the icon table is empty", FIconSet.paths.size >= 40)
        for ((name, d) in FIconSet.paths) {
            val nodes = PathParser().parsePathString(d).toNodes()
            assertTrue("$name has no drawing", nodes.size >= 2)
            assertTrue("$name must start with an absolute move", nodes.first() is PathNode.MoveTo)
            for (n in nodes) {
                val points: List<Pair<Float, Float>> = when (n) {
                    is PathNode.MoveTo -> listOf(n.x to n.y)
                    is PathNode.LineTo -> listOf(n.x to n.y)
                    is PathNode.HorizontalTo -> emptyList()
                    is PathNode.VerticalTo -> emptyList()
                    is PathNode.CurveTo -> listOf(n.x1 to n.y1, n.x2 to n.y2, n.x3 to n.y3)
                    is PathNode.QuadTo -> listOf(n.x1 to n.y1, n.x2 to n.y2)
                    is PathNode.ArcTo -> listOf(n.arcStartX to n.arcStartY)
                    is PathNode.Close -> emptyList()
                    else -> error("$name uses a relative command ($n); run .github/ci/ui_check.py --write")
                }
                for ((x, y) in points) {
                    assertTrue("$name leaves the 24-unit grid at ($x, $y)", x in 0f..24f && y in 0f..24f)
                }
            }
        }
    }

    @Test
    fun unknownNamesAreNotInTheSet() {
        // Unknown names draw nothing instead of a stand-in glyph.
        assertTrue(FIconSet.paths.containsKey("shieldcheck"))
        assertTrue(!FIconSet.paths.containsKey("does-not-exist"))
    }

    @Test
    fun everyIconTheScreensAskForExists() {
        assertTrue("no Kotlin sources found from ${File(".").absolutePath}", sources.isNotEmpty())
        val patterns = listOf(
            Regex("""FIcon\(\s*"([a-z0-9]+)""""),
            Regex("""FIcon\(\s*if\s*\([^)]*\)\s*"([a-z0-9]+)"\s*else\s*"([a-z0-9]+)""""),
            Regex("""(?:icon|leadingIcon)\s*=\s*"([a-z0-9]+)""""),
            Regex("""(?:LegalHighlight|NavItem\([^,]+,|Bullet|StatCell\(icon\s*=)\(?\s*"([a-z0-9]+)""""),
        )
        val unknown = mutableListOf<String>()
        var seen = 0
        for (f in sources) {
            if (f.name == "Icons.kt") continue
            val text = f.readText()
            for (p in patterns) for (m in p.findAll(text)) for (g in m.groupValues.drop(1)) {
                if (g.isEmpty()) continue
                seen++
                if (g !in FIconSet.paths) unknown += "${f.name}: $g"
            }
        }
        assertTrue("found only $seen icon names; the patterns in this test are stale", seen >= 40)
        assertEquals("unknown icon names", emptyList<String>(), unknown)
    }

    private fun contrast(a: Color, b: Color): Double {
        val la = a.luminance().toDouble()
        val lb = b.luminance().toDouble()
        return (maxOf(la, lb) + 0.05) / (minOf(la, lb) + 0.05)
    }

    @Test
    fun textAndAccentColoursAreReadable() {
        // WCAG AA for normal text: 4.5:1 against the page background, in both themes.
        for (p in listOf(FreedomDarkPalette, FreedomLightPalette)) {
            val theme = if (p.isDark) "dark" else "light"
            mapOf(
                "text" to p.text, "text2" to p.text2, "text3" to p.text3,
                "accent" to p.accent, "warn" to p.warn, "danger" to p.danger,
            ).forEach { (name, c) ->
                val r = contrast(c, p.bg)
                assertTrue("$theme $name is only ${"%.2f".format(r)}:1 on the background", r >= 4.5)
            }
            val ink = contrast(p.accentInk, p.accent)
            assertTrue("$theme accentInk on accent is only ${"%.2f".format(ink)}:1", ink >= 4.5)
        }
    }
}
