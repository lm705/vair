package io.github.lm705.vair.ui.theme

import androidx.compose.foundation.LocalIndication
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.text.selection.LocalTextSelectionColors
import androidx.compose.foundation.text.selection.TextSelectionColors
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.ExperimentalTextApi
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Look

/** The desktop program's colours. */
@Immutable
class Colors(
    val dark: Boolean,
    val back: Color,
    val raised: Color,
    val panel: Color,
    val line: Color,
    val text: Color,
    val dim: Color,
    /** For text and thin lines; where gold fills something it is [Gold]. */
    val accent: Color,
    val green: Color,
    val red: Color,
    val orange: Color,
    val purple: Color,
    val blue: Color,
    val teal: Color,
    val indigo: Color,
)

val Gold = Color(0xFFE8C547)
val OnGold = Color(0xFF141205)

private val dark = Colors(
    dark = true,
    back = Color(0xFF0C0C0C), raised = Color(0xFF181818), panel = Color(0xFF1E1E1E), line = Color(0xFF262626),
    text = Color(0xFFD2D2D2), dim = Color(0xFF8C8C8C), accent = Gold,
    green = Color(0xFF4ADE80), red = Color(0xFFF87171), orange = Color(0xFFFB923C), purple = Color(0xFFC084FC),
    blue = Color(0xFF60A5FA), teal = Color(0xFF2DD4BF), indigo = Color(0xFF818CF8),
)

private val light = Colors(
    dark = false,
    back = Color(0xFFF4F4F5), raised = Color(0xFFECECEF), panel = Color(0xFFE2E2E6), line = Color(0xFFD4D4D8),
    text = Color(0xFF1D1D20), dim = Color(0xFF65656B), accent = Color(0xFFB8860B),
    green = Color(0xFF15803D), red = Color(0xFFDC2626), orange = Color(0xFFEA580C), purple = Color(0xFF9333EA),
    blue = Color(0xFF2563EB), teal = Color(0xFF0F766E), indigo = Color(0xFF4F46E5),
)

val LocalColors = staticCompositionLocalOf { dark }

val colors: Colors
    @Composable get() = LocalColors.current

@OptIn(ExperimentalTextApi::class)
private fun jetBrains(weight: Int) =
    Font(R.font.jbm, FontWeight(weight), variationSettings = FontVariation.Settings(FontVariation.weight(weight)))

private val Mono = FontFamily(jetBrains(400), jetBrains(500), jetBrains(600), jetBrains(800))

/** Vair's own type is JetBrains Mono, as on the desktop; what a server is called is in the phone's. */
object Type {
    private const val PLAIN = "calt 0, liga 0" // it draws // and == of an address as one sign
    val word = TextStyle(fontFamily = Mono, fontWeight = FontWeight.W800, fontSize = 21.sp, letterSpacing = (-0.04).em)
    val title = TextStyle(fontFamily = Mono, fontWeight = FontWeight.W600, fontSize = 16.sp)
    val body = TextStyle(fontFamily = Mono, fontFeatureSettings = PLAIN, fontSize = 13.5.sp, lineHeight = 19.sp)
    val small = TextStyle(fontFamily = Mono, fontFeatureSettings = PLAIN, fontSize = 12.sp, lineHeight = 17.sp)
    val number = TextStyle(fontFamily = Mono, fontWeight = FontWeight.W500, fontSize = 14.sp)
    val button = TextStyle(fontFamily = Mono, fontWeight = FontWeight.W600, fontSize = 15.sp)
    val name = TextStyle(fontSize = 16.5.sp, fontWeight = FontWeight.W500, lineHeight = 21.sp)
}

@Composable
fun isDark(theme: String) = when (theme) {
    Look.DARK -> true
    Look.LIGHT -> false
    else -> isSystemInDarkTheme()
}

@Composable
fun VairTheme(isDark: Boolean, content: @Composable () -> Unit) {
    val now = if (isDark) dark else light
    CompositionLocalProvider(
        LocalColors provides now,
        LocalIndication provides Press(now.text),
        LocalTextSelectionColors provides TextSelectionColors(now.accent, now.accent.copy(alpha = 0.3f)),
        content = content,
    )
}
