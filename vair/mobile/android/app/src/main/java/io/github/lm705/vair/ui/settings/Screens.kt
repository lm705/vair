package io.github.lm705.vair.ui.settings

import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.coerceAtLeast
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.TabSettings
import io.github.lm705.vair.data.VpnSettings
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.ActionRow
import io.github.lm705.vair.ui.parts.Dot
import io.github.lm705.vair.ui.parts.Icon
import io.github.lm705.vair.ui.parts.IconButton
import io.github.lm705.vair.ui.parts.LocalSides
import io.github.lm705.vair.ui.parts.Readable
import io.github.lm705.vair.ui.parts.Sheet
import io.github.lm705.vair.ui.parts.Toggle
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors

/** The user's own lists of sites. */
enum class Sites(@StringRes val title: Int) {
    DIRECT(R.string.sites_direct), PROXY(R.string.sites_proxy), BLOCK(R.string.sites_block)
}

/** A screen over the main one: most are of the settings. */
sealed class Screen(@StringRes val title: Int) {
    data object Root : Screen(R.string.settings)
    data object Routing : Screen(R.string.routing)
    data class OwnSites(val sites: Sites) : Screen(sites.title)
    data object Apps : Screen(R.string.apps)
    data object Dns : Screen(R.string.dns)
    data object Network : Screen(R.string.network)
    data object Guard : Screen(R.string.guard)
    data object Auto : Screen(R.string.auto)
    data object Tls : Screen(R.string.tls)
    data object Share : Screen(R.string.share)
    data object Connections : Screen(R.string.connections)
    data object Leaks : Screen(R.string.leaks)

    /** Of a list, which is in [Model.tabSettings]. */
    data class Tab(val list: String) : Screen(R.string.tab_settings)
    data class Exclusions(val list: String) : Screen(R.string.exclusions)

    /** Of the server in [Model.editing]. */
    data object Edit : Screen(R.string.edit)

    /** A file for another phone, and what is in one that came from it. */
    data object Transfer : Screen(R.string.transfer)
    data object Brought : Screen(R.string.brought)
    data object Theme : Screen(R.string.theme)
    data object Language : Screen(R.string.language)
    data object Log : Screen(R.string.journal)
    data object Report : Screen(R.string.report)
    data object About : Screen(R.string.about)
    data object Licences : Screen(R.string.licences)
}

/** What a setting does: about it as a whole, then about each of its states, of which one may be the default. */
class Explanation(@StringRes val title: Int, @StringRes val general: Int, val default: Int?, vararg val states: Pair<Int, Int>)

@Composable
fun Page(screen: Screen, model: Model, actions: Actions) {
    LaunchedEffect(Unit) { model.readSettings() }
    var explained by remember { mutableStateOf<Explanation?>(null) }
    val explain = { it: Explanation -> explained = it }
    val c = colors
    BoxWithConstraints(Modifier.fillMaxSize().background(c.back)) {
        val sides = ((maxWidth - Readable) / 2).coerceAtLeast(0.dp)
        Column(Modifier.fillMaxSize().statusBarsPadding().imePadding()) {
            Row(
                Modifier.fillMaxWidth().heightIn(min = 50.dp)
                    .drawBehind { drawLine(c.line, Offset(0f, size.height), Offset(size.width, size.height), 1.dp.toPx()) }.padding(end = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(Icon.BACK, stringResource(R.string.back)) { model.back() }
                Words(stringResource(screen.title), Type.title, c.text, Modifier.weight(1f).padding(start = 4.dp), lines = 1)
                if (screen == Screen.Log) LogActions(actions)
            }
            val settings = model.settings ?: return@Column // for a moment
            CompositionLocalProvider(LocalSides provides sides) { On(screen, settings, model, actions, explain) }
        }
        if (screen == Screen.Edit) EditSheets(model)
        if (screen is Screen.Tab) model.tabSettings?.takeIf { it.id == screen.list }?.let { TabSheets(it, model, actions) }
        Sheet(explained, { explained = null }, stringResource(R.string.close), { c.raised }, { c.dim }) { what ->
            Column(Modifier.padding(20.dp, 0.dp, 20.dp, 22.dp), Arrangement.spacedBy(10.dp)) {
                Words(stringResource(what.title), Type.title, c.text)
                Words(stringResource(what.general), Type.body, c.text)
                for ((name, text) in what.states) {
                    Words(
                        buildAnnotatedString {
                            val byDefault = if (name == what.default) " (" + stringResource(R.string.by_default) + ")" else ""
                            withStyle(SpanStyle(color = c.accent)) { append(stringResource(name) + byDefault + ": ") }
                            append(stringResource(text))
                        },
                        Type.body, c.text,
                    )
                }
            }
        }
    }
}

/** What is on a screen, below its title. */
@Composable
private fun ColumnScope.On(screen: Screen, settings: VpnSettings, model: Model, actions: Actions, explain: (Explanation) -> Unit) = when (screen) {
    Screen.Root -> Scrolled { Root(settings, model, actions) }
    Screen.Routing -> Scrolled { Routing(settings, model, explain) }
    is Screen.OwnSites -> OwnSites(screen.sites, settings, model)
    Screen.Apps -> Apps(settings, model, explain)
    Screen.Dns -> Scrolled { Dns(settings, model, explain) }
    Screen.Network -> Scrolled { Network(settings, model, explain) }
    Screen.Guard -> Scrolled { Guard(model, actions) }
    Screen.Auto -> Scrolled { Auto(settings, model, explain) }
    Screen.Tls -> Scrolled { Tls(settings, model, explain) }
    Screen.Share -> Scrolled { Share(settings, model, actions, explain) }
    Screen.Connections -> Connections(model)
    Screen.Leaks -> Scrolled { Leaks(model, actions) }
    is Screen.Tab -> OfTab(screen.list, model) { Scrolled { Tab(it, model, explain) } }
    is Screen.Exclusions -> OfTab(screen.list, model) { Scrolled { Exclusions(it, model, explain) } }
    Screen.Edit -> Edit(model)
    Screen.Transfer -> Scrolled { Transfer(model.transfer, actions) }
    Screen.Brought -> Scrolled { Brought(model) }
    Screen.Theme -> Scrolled { Theme(actions) }
    Screen.Language -> Scrolled { Language(actions) }
    Screen.Log -> Log()
    Screen.Report -> Scrolled { Report(model, actions) }
    Screen.About -> Scrolled { About(actions) { model.screens.add(Screen.Licences) } }
    Screen.Licences -> Licences()
}

/** Shows the settings of a list, and has them read anew with every change of the lists. */
@Composable
private fun OfTab(list: String, model: Model, content: @Composable (TabSettings) -> Unit) {
    LaunchedEffect(model.lists) { model.readTab(list) }
    model.tabSettings?.takeIf { it.id == list }?.let { content(it) }
}

@Composable
private fun ColumnScope.Scrolled(content: @Composable ColumnScope.() -> Unit) =
    Column(Modifier.weight(1f).verticalScroll(rememberScrollState()).navigationBarsPadding().padding(horizontal = LocalSides.current).padding(bottom = 16.dp), content = content)

/** The name of a group of settings, with a way to their explanation. */
@Composable
fun Group(@StringRes title: Int, explanation: Explanation? = null, explain: (Explanation) -> Unit = {}) {
    Row(Modifier.fillMaxWidth().heightIn(min = 46.dp).padding(start = 16.dp, top = 6.dp, end = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Words(stringResource(title), Type.small, colors.accent, Modifier.weight(1f))
        if (explanation != null) IconButton(Icon.INFO, stringResource(R.string.explain, stringResource(title))) { explain(explanation) }
    }
}

/** One of several, of which one is chosen. */
@Composable
fun Option(name: String, about: String, on: Boolean, choose: () -> Unit) =
    ActionRow(name, about, role = Role.RadioButton, start = { Dot(on) }, click = choose)

@Composable
fun Switch(name: String, about: String, on: Boolean, change: (Boolean) -> Unit) =
    ActionRow(name, about, role = Role.Switch, end = { Toggle(on) }) { change(!on) }

/** A row that leads to another screen. */
@Composable
fun Leads(icon: Icon?, name: String, about: String, open: () -> Unit) =
    ActionRow(name, about, icon, end = { Icon(Icon.RIGHT, colors.dim, size = 20.dp) }, click = open)
