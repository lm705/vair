package io.github.lm705.vair.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Look
import io.github.lm705.vair.libvair.Libvair
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.home.Bird
import io.github.lm705.vair.ui.parts.Button
import io.github.lm705.vair.ui.parts.QuietButton
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors
import io.github.lm705.vair.vpn.EventLog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

fun themeName(theme: String) = when (theme) {
    Look.DARK -> R.string.theme_dark
    Look.LIGHT -> R.string.theme_light
    else -> R.string.as_phone
}

@Composable
fun ColumnScope.Theme(actions: Actions) {
    val context = LocalContext.current
    var now by remember { mutableStateOf(Look(context).theme) }
    for (theme in listOf("", Look.DARK, Look.LIGHT)) {
        Option(stringResource(themeName(theme)), if (theme == "") stringResource(R.string.by_default) else "", now == theme) {
            now = theme
            actions.look(theme = theme)
        }
    }
}

/** A language in itself: whoever looks for it can read it. */
@Composable
fun languageName(language: String) = when (language) {
    "ru" -> "Русский"
    "en" -> "English"
    else -> stringResource(R.string.as_phone)
}

@Composable
fun ColumnScope.Language(actions: Actions) {
    val now = Look(LocalContext.current).language
    Words(stringResource(R.string.language_text), Type.small, colors.dim, Modifier.padding(16.dp, 14.dp, 16.dp, 6.dp))
    for (language in listOf("") + Look.LANGUAGES) {
        Option(languageName(language), if (language == "") stringResource(R.string.by_default) else "", now == language) { actions.look(language = language) }
    }
}

@Composable
fun Log() {
    val lines by EventLog.lines.collectAsState()
    if (lines.isEmpty()) return Words(stringResource(R.string.journal_empty), Type.body, colors.dim, Modifier.padding(16.dp, 20.dp))
    SelectionContainer {
        LazyColumn(Modifier.fillMaxSize().navigationBarsPadding().padding(16.dp, 0.dp)) {
            items(lines.asReversed()) { Words(it, Type.small, colors.text, Modifier.padding(vertical = 5.dp)) } // the last one first
        }
    }
}

@Composable
fun LogActions(actions: Actions) {
    for ((name, act) in listOf(R.string.clear to EventLog::clear, R.string.copy to actions::copyLog)) {
        Words(stringResource(name), Type.body, colors.accent, Modifier.clickable { act() }.padding(10.dp, 12.dp))
    }
}

/** The user sees all of it before it goes anywhere. */
@Composable
fun ColumnScope.Report(model: Model, actions: Actions) {
    val context = LocalContext.current
    var text by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) { text = model.report(context) }
    val c = colors
    Words(stringResource(R.string.report_text), Type.body, c.text, Modifier.padding(16.dp, 14.dp))
    val ready = text ?: return
    Row(Modifier.padding(horizontal = 16.dp), Arrangement.spacedBy(10.dp)) {
        QuietButton(stringResource(R.string.copy), c.text, Modifier.weight(1f)) { actions.copyReport(ready) }
        Button(stringResource(R.string.send), Gold, OnGold, Modifier.weight(1f)) { actions.sendReport(ready) }
    }
    SelectionContainer { Words(ready, Type.small, c.dim, Modifier.padding(16.dp, 16.dp)) }
}

@Composable
fun version(): String {
    val context = LocalContext.current
    return remember { context.packageManager.getPackageInfo(context.packageName, 0).versionName.orEmpty() }
}

@Composable
fun ColumnScope.About(actions: Actions, licences: () -> Unit) {
    val c = colors
    Row(Modifier.padding(16.dp, 18.dp), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) {
        Bird(c.accent, 72.dp)
        Column {
            Words("Vair " + version(), Type.word, c.text)
            Words(Libvair.engines(), Type.small, c.dim)
        }
    }
    Words(stringResource(R.string.about_text), Type.body, c.text, Modifier.padding(16.dp, 4.dp, 16.dp, 10.dp))
    Leads(null, "GitHub", "github.com/lm705/vair") { actions.browse("https://github.com/lm705/vair") }
    Leads(null, "Telegram", "t.me/vair705") { actions.browse("https://t.me/vair705") }
    Leads(null, stringResource(R.string.licences), stringResource(R.string.licences_about), licences)
}

/** Vair's licence and those of all that is in it, as tools/licences has gathered them. */
@Composable
fun Licences() {
    val assets = LocalContext.current.assets
    val parts by produceState(emptyList<String>()) {
        value = withContext(Dispatchers.IO) { assets.open("licences.txt").bufferedReader().use { it.readText() }.split(Regex("\n{2,}")) }
    }
    SelectionContainer {
        LazyColumn(Modifier.fillMaxSize().navigationBarsPadding().padding(16.dp, 0.dp)) {
            items(parts) { part ->
                if (part.startsWith("====")) Line() else Words(part, Type.small, colors.text, Modifier.padding(vertical = 5.dp))
            }
        }
    }
}

@Composable
private fun Line() = Box(Modifier.padding(vertical = 14.dp).fillMaxWidth().height(1.dp).background(colors.line))
