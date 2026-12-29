package io.github.lm705.vair.ui.settings

import android.icu.text.MeasureFormat
import android.icu.util.Measure
import android.icu.util.MeasureUnit
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Reasons
import io.github.lm705.vair.data.TabSettings
import io.github.lm705.vair.data.keep
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.home.dayOf
import io.github.lm705.vair.ui.home.moment
import io.github.lm705.vair.ui.home.size
import io.github.lm705.vair.ui.parts.ActionRow
import io.github.lm705.vair.ui.parts.Fact
import io.github.lm705.vair.ui.parts.Icon
import io.github.lm705.vair.ui.parts.Sheet
import io.github.lm705.vair.ui.parts.Sure
import io.github.lm705.vair.ui.parts.Title
import io.github.lm705.vair.ui.parts.Toggle
import io.github.lm705.vair.ui.parts.Typed
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.scan.ShownCode
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors

/** What is asked over the settings of a tab. */
sealed interface TabQuestion {
    data object Name : TabQuestion
    data object NewSource : TabQuestion
    data object Interval : TabQuestion
    data class OfSource(val id: Long) : TabQuestion

    /** The address as a QR code, for another phone. */
    data class Code(val name: String, val address: String) : TabQuestion
    data class Remove(val id: Long, val name: String) : TabQuestion
}

private val aboutSources = Explanation(
    R.string.sources, R.string.sources_text, R.string.enabled,
    R.string.enabled to R.string.source_on_text, R.string.disabled to R.string.source_off_text,
)
private val aboutRefresh = Explanation(
    R.string.refresh, R.string.refresh_text, R.string.enabled,
    R.string.enabled to R.string.refresh_on_text, R.string.disabled to R.string.refresh_off_text,
)
private val aboutTest = Explanation(
    R.string.refresh_test, R.string.refresh_test_text, R.string.refresh_test_none,
    R.string.refresh_test_none to R.string.refresh_test_none_text, R.string.check_delay to R.string.refresh_test_delay_text,
    R.string.check_speed to R.string.refresh_test_speed_text,
)

/** Every so many minutes; 0 is as often as the sources say. */
private val intervals = listOf(0, 15, 30, 60, 3 * 60, 6 * 60, 12 * 60, 24 * 60, 7 * 24 * 60)

/** The settings of a subscription: each change is in force at once. */
@Composable
fun ColumnScope.Tab(tab: TabSettings, model: Model, explain: (Explanation) -> Unit) {
    fun set(refresh: TabSettings.Refresh) = model.change(tab.copy(refresh = refresh)) { it.keep(refresh, tab.id) }
    ActionRow(tab.name.ifEmpty { tab.usual }, stringResource(if (tab.name.isEmpty()) R.string.tab_name_usual else R.string.tab_name)) {
        model.asking = TabQuestion.Name
    }
    Group(R.string.sources, aboutSources, explain)
    for (source in tab.sources) SourceRow(source, { model.asking = TabQuestion.OfSource(source.id) }) { on ->
        model.change(tab.with(source.id, on)) { it.switchSource(tab.id, source.id, on) }
    }
    if (tab.loading) Words(stringResource(R.string.source_loading), Type.small, colors.dim, Modifier.padding(16.dp, 4.dp))
    ActionRow(stringResource(R.string.source_add), icon = Icon.PLUS) { model.asking = TabQuestion.NewSource }

    val refresh = tab.refresh
    Group(R.string.refresh, aboutRefresh, explain)
    Switch(stringResource(R.string.refresh_on), stringResource(R.string.refresh_on_about), refresh.on) { set(refresh.copy(on = it)) }
    if (refresh.on) {
        ActionRow(stringResource(R.string.refresh_interval), interval(refresh.minutes), end = { Icon(Icon.DOWN, colors.dim, size = 20.dp) }) {
            model.asking = TabQuestion.Interval
        }
        Group(R.string.refresh_test, aboutTest, explain)
        for ((test, name, about) in listOf(
            Triple("", R.string.refresh_test_none, R.string.by_default),
            Triple("delay", R.string.check_delay, R.string.refresh_test_delay_about),
            Triple("speed", R.string.check_speed, R.string.refresh_test_speed_about),
        )) Option(stringResource(name), stringResource(about), refresh.test == test) { set(refresh.copy(test = test)) }
    }

    Group(R.string.exclusions)
    Leads(null, stringResource(R.string.exclusions_open), excluded(tab)) { model.screens.add(Screen.Exclusions(tab.id)) }
}

/** How many servers the exclusions hide now. */
@Composable
fun excluded(tab: TabSettings) = when {
    tab.rules.isEmpty() -> stringResource(R.string.exclusions_none)
    !tab.excluding -> stringResource(R.string.exclusions_off)
    else -> stringResource(R.string.exclusions_hide, pluralStringResource(R.plurals.servers, tab.hidden, tab.hidden))
}

@Composable
private fun interval(minutes: Int): String {
    val say = MeasureFormat.getInstance(LocalConfiguration.current.locales[0], MeasureFormat.FormatWidth.WIDE)
    return when {
        minutes == 0 -> stringResource(R.string.refresh_usual)
        minutes % (24 * 60) == 0 -> say.format(Measure(minutes / (24 * 60), MeasureUnit.DAY))
        minutes % 60 == 0 -> say.format(Measure(minutes / 60, MeasureUnit.HOUR))
        else -> say.format(Measure(minutes, MeasureUnit.MINUTE))
    }
}

/** A source: a press on it shows what there is to know of it, and the switch puts it on or off. */
@Composable
private fun SourceRow(source: TabSettings.Source, open: () -> Unit, switch: (Boolean) -> Unit) {
    val c = colors
    Row(Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = open).heightIn(min = 54.dp).padding(start = 16.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(vertical = 9.dp)) {
            Words(source.title, Type.body, if (source.on) c.text else c.dim, lines = 1)
            val servers = pluralStringResource(R.plurals.servers, source.servers, source.servers)
            Words(
                if (source.updated == 0L) servers else stringResource(R.string.source_updated, servers, moment(source.updated)),
                Type.small, c.dim,
            )
            if (source.plain) Words(stringResource(R.string.source_plain), Type.small, c.red)
            if (source.on && source.problem.isNotEmpty()) Words(Reasons.text(LocalContext.current, source.problem), Type.small, c.red)
        }
        Box(
            Modifier.toggleable(source.on, role = Role.Switch, onValueChange = switch).semantics { contentDescription = source.title }.padding(16.dp, 12.dp),
        ) { Toggle(source.on) }
    }
}

/** What is asked over the settings. */
@Composable
fun TabSheets(tab: TabSettings, model: Model, actions: Actions) {
    val c = colors
    val close = { model.asking = null }
    Sheet(model.asking, close, stringResource(R.string.close), { c.raised }, { c.dim }) { what ->
        when (what) {
            TabQuestion.Name -> Typed(stringResource(R.string.tab_name), tab.name.ifEmpty { tab.usual }, tab.usual, stringResource(R.string.save), 1) { typed ->
                close()
                val name = typed.trim().takeIf { it != tab.usual }.orEmpty()
                model.change(tab.copy(name = name)) { it.rename(tab.id, name) }
            }
            TabQuestion.NewSource -> {
                Typed(stringResource(R.string.source_add), "", stringResource(R.string.source_hint), stringResource(R.string.add_button), 3) { model.addSource(tab.id, it) }
                Words(stringResource(R.string.source_trust), Type.small, c.dim, Modifier.padding(16.dp, 0.dp, 16.dp, 18.dp))
            }
            TabQuestion.Interval -> {
                Title(stringResource(R.string.refresh_interval))
                for (minutes in (intervals + tab.refresh.minutes).distinct().sorted()) {
                    Option(interval(minutes), if (minutes == 0) stringResource(R.string.refresh_usual_about) else "", minutes == tab.refresh.minutes) {
                        close()
                        val refresh = tab.refresh.copy(minutes = minutes)
                        model.change(tab.copy(refresh = refresh)) { it.keep(refresh, tab.id) }
                    }
                }
            }
            is TabQuestion.OfSource -> tab.sources.find { it.id == what.id }?.let { OfSource(it, tab, model, actions) }
            is TabQuestion.Code -> {
                Title(what.name)
                ShownCode(what.address)
                Words(stringResource(R.string.secret), Type.small, c.dim, Modifier.padding(16.dp, 4.dp, 16.dp, 18.dp))
            }
            is TabQuestion.Remove -> Sure(stringResource(R.string.source_remove_sure, what.name), stringResource(R.string.delete), close) {
                close()
                model.ask { it.removeSource(tab.id, what.id) }
            }
        }
    }
}

@Composable
private fun OfSource(source: TabSettings.Source, tab: TabSettings, model: Model, actions: Actions) {
    Title(source.title)
    Fact(stringResource(R.string.site), source.site)
    when {
        source.total > 0 -> Fact(stringResource(R.string.traffic), stringResource(R.string.traffic_of, size(source.used), size(source.total)))
        source.used > 0 -> Fact(stringResource(R.string.traffic), size(source.used))
    }
    if (source.expires > 0) Fact(stringResource(R.string.expires), dayOf(source.expires))
    if (source.updated > 0) Fact(stringResource(R.string.updated), moment(source.updated))
    for (note in source.notes) Words(note, Type.small, colors.dim, Modifier.padding(16.dp, 4.dp), lines = 3)
    if (source.problem.isNotEmpty()) Words(Reasons.text(LocalContext.current, source.problem), Type.small, colors.red, Modifier.padding(16.dp, 4.dp))
    ActionRow(stringResource(R.string.copy_address), stringResource(R.string.secret)) { model.asking = null; actions.copy { it.address(tab.id, source.id) } }
    ActionRow(stringResource(R.string.show_code), stringResource(R.string.source_code_about)) { model.showCode(tab.id, source) }
    if (tab.sources.size > 1) {
        ActionRow(stringResource(R.string.source_remove), color = colors.red) { model.asking = TabQuestion.Remove(source.id, source.title) }
    }
}
