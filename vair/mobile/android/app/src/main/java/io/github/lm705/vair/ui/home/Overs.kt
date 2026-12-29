package io.github.lm705.vair.ui.home

import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.ServerList
import io.github.lm705.vair.libvair.Libvair
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.Over
import io.github.lm705.vair.ui.parts.ActionRow
import io.github.lm705.vair.ui.parts.Fact
import io.github.lm705.vair.ui.parts.Sheet
import io.github.lm705.vair.ui.parts.Sure
import io.github.lm705.vair.ui.parts.Title
import io.github.lm705.vair.ui.parts.Typed
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.scan.Camera
import io.github.lm705.vair.ui.scan.ShownCode
import io.github.lm705.vair.ui.settings.Screen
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
            is Over.OfList -> model.lists?.find { it.id == over.id }?.let { OfList(it, model) }
            Over.Sort -> Sorting(model)
            // The server as it is now: a check may be at it.
            is Over.OfServer -> OfServer(over.list, model.lists?.find { it.id == over.list }?.servers?.find { it.key == over.server.key } ?: over.server, model, actions)
            is Over.Check -> model.lists?.find { it.id == over.id }?.let { CheckOf(it, model) }
            is Over.Code -> {
                Title(over.name)
                ShownCode(over.link)
                Words(stringResource(R.string.secret), Type.small, c.dim, Modifier.padding(16.dp, 4.dp, 16.dp, 18.dp))
            }
            is Over.Sure -> Sure(over.question(LocalContext.current), stringResource(R.string.delete), close) { close(); model.ask(over.what) }
        }
    }
}

@Composable
private fun OfList(list: ServerList, model: Model) {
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
    if (list.problem.isNotEmpty()) Words(problem(list), Type.small, colors.red, Modifier.padding(16.dp, 4.dp))
    val close = { model.over = null }
    val open = { screen: Screen -> close(); model.screens.add(screen) }
    if (list.own) {
        ActionRow(stringResource(R.string.exclusions), stringResource(R.string.exclusions_about)) { open(Screen.Exclusions(list.id)) }
    } else {
        ActionRow(stringResource(R.string.update)) { close(); model.ask { it.refresh(list.id) } }
        ActionRow(stringResource(R.string.tab_settings), stringResource(R.string.tab_about)) { open(Screen.Tab(list.id)) }
    }
    ActionRow(stringResource(if (list.own) R.string.delete_all else R.string.delete), color = colors.red) {
        model.over = Over.Sure({ it.getString(if (list.own) R.string.delete_own else R.string.delete_list, list.title) }) { it.remove(list.id) }
    }
}
