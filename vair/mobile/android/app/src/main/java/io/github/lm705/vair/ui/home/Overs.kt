package io.github.lm705.vair.ui.home

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Reasons
import io.github.lm705.vair.data.ServerList
import io.github.lm705.vair.libvair.Libvair
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.Over
import io.github.lm705.vair.ui.parts.ActionRow
import io.github.lm705.vair.ui.parts.Button
import io.github.lm705.vair.ui.parts.Fact
import io.github.lm705.vair.ui.parts.Field
import io.github.lm705.vair.ui.parts.QuietButton
import io.github.lm705.vair.ui.parts.Sheet
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.scan.Camera
import io.github.lm705.vair.ui.scan.ShownCode
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors

/** The menus and the questions of the main screen. */
@Composable
fun Overs(model: Model, actions: Actions) {
    val c = colors
    val close = { model.over = null }
    Sheet(model.over, close, stringResource(R.string.close), { c.raised }, { c.dim }) { over ->
        when (over) {
            Over.Add -> {
                Title(stringResource(R.string.add_title))
                ActionRow(stringResource(R.string.from_clipboard)) { close(); actions.paste() }
                if (Camera.has(LocalContext.current)) ActionRow(stringResource(R.string.scan)) { close(); actions.scan() }
                ActionRow(stringResource(R.string.scan_picture)) { close(); actions.scanPicture() }
                ActionRow(stringResource(R.string.enter_text)) { model.over = Over.Enter() }
                ActionRow(stringResource(R.string.vair_list), stringResource(R.string.vair_list_about)) { close(); model.add(Libvair.VairList) }
            }
            is Over.Enter -> Typed(
                stringResource(R.string.add_title), over.text, stringResource(R.string.add_hint), stringResource(R.string.add_button), 4,
            ) { close(); model.add(it) }
            is Over.Rename -> Typed(
                stringResource(R.string.rename), over.name, stringResource(R.string.name), stringResource(R.string.save), 1,
            ) { close(); model.ask { vair -> vair.rename(over.id, it.trim()) } }
            is Over.OfList -> model.lists?.find { it.id == over.id }?.let { OfList(it, model, actions) }
            Over.Sort -> Sorting(model)
            // The server as it is now: a check may be at it.
            is Over.OfServer -> OfServer(over.list, model.lists?.find { it.id == over.list }?.servers?.find { it.key == over.server.key } ?: over.server, model, actions)
            is Over.Check -> model.lists?.find { it.id == over.id }?.let { CheckOf(it, model) }
            is Over.Code -> {
                Title(over.name)
                ShownCode(over.link)
                Words(stringResource(R.string.secret), Type.small, c.dim, Modifier.padding(16.dp, 4.dp, 16.dp, 18.dp))
            }
            is Over.Sure -> {
                val text = over.question(LocalContext.current)
                Words(text, Type.body, c.text, Modifier.padding(20.dp, 4.dp))
                Row(Modifier.padding(16.dp, 14.dp), Arrangement.spacedBy(10.dp)) {
                    QuietButton(stringResource(R.string.cancel), c.text, Modifier.weight(1f), close)
                    Button(stringResource(R.string.delete), c.red, c.back, Modifier.weight(1f)) { close(); model.ask(over.what) }
                }
            }
        }
    }
}

@Composable
fun Title(text: String) = Words(text, Type.title, colors.text, Modifier.padding(16.dp, 2.dp, 16.dp, 8.dp), lines = 2)

@Composable
private fun OfList(list: ServerList, model: Model, actions: Actions) {
    Title(if (list.own) stringResource(R.string.my_servers) else list.title)
    val facts = listOfNotNull(
        list.site.takeIf { it.isNotEmpty() && it != list.title }?.let { stringResource(R.string.site) to it },
        when {
            list.total > 0 -> stringResource(R.string.traffic) to stringResource(R.string.traffic_of, size(list.used), size(list.total))
            list.used > 0 -> stringResource(R.string.traffic) to size(list.used)
            else -> null
        },
        list.expires.takeIf { it > 0 }?.let { stringResource(R.string.expires) to dayOf(it) },
        list.updated.takeIf { it > 0 }?.let { stringResource(R.string.updated) to moment(it) },
    )
    for ((name, value) in facts) Fact(name, value)
    if (list.problem.isNotEmpty()) Words(Reasons.text(LocalContext.current, list.problem), Type.small, colors.red, Modifier.padding(16.dp, 4.dp))
    val close = { model.over = null }
    if (!list.own) {
        ActionRow(stringResource(R.string.update)) { close(); model.ask { it.refresh(list.id) } }
        ActionRow(stringResource(R.string.rename)) { model.over = Over.Rename(list.id, list.title) }
        ActionRow(stringResource(R.string.copy_address), stringResource(R.string.secret)) { close(); actions.copy { it.address(list.id) } }
    }
    ActionRow(stringResource(if (list.own) R.string.delete_all else R.string.delete), color = colors.red) {
        model.over = Over.Sure({ it.getString(if (list.own) R.string.delete_own else R.string.delete_list, list.title) }) { it.remove(list.id) }
    }
}

@Composable
private fun Typed(title: String, before: String, hint: String, button: String, lines: Int, done: (String) -> Unit) {
    var text by remember(before) { mutableStateOf(TextFieldValue(before, if (lines == 1) TextRange(0, before.length) else TextRange(before.length))) }
    val focus = remember { FocusRequester() }
    Title(title)
    Field(
        text, { text = it }, hint, Modifier.padding(16.dp, 4.dp).focusRequester(focus), lines,
        // Links are secrets: a keyboard is asked not to learn them.
        KeyboardOptions(
            autoCorrectEnabled = false,
            keyboardType = if (lines == 1) KeyboardType.Text else KeyboardType.Uri,
            imeAction = if (lines == 1) ImeAction.Done else ImeAction.Default,
        ),
        KeyboardActions { done(text.text) },
    )
    Button(button, Gold, OnGold, Modifier.fillMaxWidth().padding(16.dp, 12.dp)) { done(text.text) }
    LaunchedEffect(Unit) { if (lines == 1 || before.isEmpty()) focus.requestFocus() } // a link that came has only to be added
}
