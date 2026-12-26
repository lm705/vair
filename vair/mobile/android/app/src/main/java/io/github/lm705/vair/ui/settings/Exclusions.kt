package io.github.lm705.vair.ui.settings

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.TabSettings
import io.github.lm705.vair.data.TabSettings.Column
import io.github.lm705.vair.data.TabSettings.Rule
import io.github.lm705.vair.data.keepRules
import io.github.lm705.vair.data.protocolName
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.ActionRow
import io.github.lm705.vair.ui.parts.Field
import io.github.lm705.vair.ui.parts.Icon
import io.github.lm705.vair.ui.parts.IconButton
import io.github.lm705.vair.ui.parts.Tick
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors

private val aboutExclusions = Explanation(
    R.string.exclusions, R.string.exclusions_text, R.string.enabled,
    R.string.enabled to R.string.exclusions_on_text, R.string.disabled to R.string.exclusions_off_text,
)

/** Which servers are left out of a tab: by a part of the name or the address, and by what there is of the rest. */
@Composable
fun ColumnScope.Exclusions(tab: TabSettings, model: Model, explain: (Explanation) -> Unit) {
    fun set(now: TabSettings) = model.change(now) { it.keepRules(now) }
    Group(R.string.exclusions, aboutExclusions, explain)
    Switch(stringResource(R.string.exclusions_on), excluded(tab), tab.excluding) { set(tab.copy(excluding = it)) }
    Parts(R.string.exclude_name, R.string.exclude_name_hint, Column.NAME, tab, ::set)
    Parts(R.string.exclude_host, R.string.exclude_host_hint, Column.HOST, tab, ::set)
    Values(R.string.exclude_type, Column.TYPE, tab, ::set)
    Values(R.string.exclude_transport, Column.TRANSPORT, tab, ::set)
    Values(R.string.exclude_security, Column.SECURITY, tab, ::set)
}

/** Texts that the user types. */
@Composable
private fun Parts(@StringRes title: Int, @StringRes hint: Int, column: Column, tab: TabSettings, set: (TabSettings) -> Unit) {
    var typed by remember { mutableStateOf(TextFieldValue()) }
    fun add() {
        val rule = Rule(column, typed.text.trim())
        if (rule.value.isNotEmpty() && !tab.has(rule)) set(tab.with(rule, true))
        typed = TextFieldValue()
    }
    Group(title)
    Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 6.dp, bottom = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Field(
            typed, { typed = it }, stringResource(hint), Modifier.weight(1f), says = stringResource(title), quiet = true,
            keys = KeyboardOptions(autoCorrectEnabled = false, imeAction = ImeAction.Done), actions = KeyboardActions { add() },
        )
        IconButton(Icon.PLUS, stringResource(R.string.add_button) + ": " + stringResource(title), if (typed.text.isBlank()) colors.dim else colors.accent, click = ::add)
    }
    for (rule in tab.rules.filter { it.column == column }) key(rule) {
        Row(Modifier.fillMaxWidth().heightIn(min = 46.dp).padding(start = 16.dp, end = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Words(rule.value, Type.body, colors.text, Modifier.weight(1f))
            IconButton(Icon.CROSS, stringResource(R.string.remove, rule.value)) { set(tab.with(rule, false)) }
        }
    }
}

/** What there is among the servers, to be ticked. */
@Composable
private fun Values(@StringRes title: Int, column: Column, tab: TabSettings, set: (TabSettings) -> Unit) {
    val found = tab.found.getValue(column)
    if (found.isEmpty()) return
    Group(title)
    for ((value, servers) in found) key(value) {
        val rule = Rule(column, value)
        val on = tab.has(rule)
        val name = when {
            column == Column.TYPE -> protocolName(value)
            value == "none" -> stringResource(R.string.exclude_unencrypted)
            else -> value
        }
        ActionRow(name, pluralStringResource(R.plurals.servers, servers, servers), role = Role.Checkbox, start = { Tick(on) }) { set(tab.with(rule, !on)) }
    }
}
