package io.github.lm705.vair.ui.home

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.activity.compose.BackHandler
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Order
import io.github.lm705.vair.libvair.Libvair
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.Over
import io.github.lm705.vair.ui.parts.Button
import io.github.lm705.vair.ui.parts.Field
import io.github.lm705.vair.ui.parts.Icon
import io.github.lm705.vair.ui.parts.IconButton
import io.github.lm705.vair.ui.parts.QuietButton
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.settings.Screen
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors

/**
 * The main screen: the lists of servers, and the connection in a panel below them, unless it is beside them. In English
 * in every language, as on the desktop.
 */
@Composable
fun Home(model: Model, actions: Actions, wide: Boolean) {
    val lists = model.lists
    Box(Modifier.fillMaxSize().background(colors.back)) {
        Column(Modifier.fillMaxSize().statusBarsPadding().imePadding()) {
            Header(model)
            if (lists == null) return@Column // for a moment
            // The user's own list is there once there is something in it.
            val shown = lists.filter { !it.own || it.servers.isNotEmpty() || it.hidden > 0 }
            val list = shown.find { it.id == model.tab } ?: shown.lastOrNull()
            if (list == null) {
                Empty(model, actions)
            } else {
                Tabs(shown, list, model)
                ListInfo(list)
                Rows(list, model, if (wide) 16.dp else BEHIND_PANEL)
            }
        }
        if (!wide) Panel(model, actions, Modifier.align(Alignment.BottomCenter).navigationBarsPadding())
    }
    BackHandler(model.search != null) { model.search = null }
}

@Composable
private fun Header(model: Model) {
    Row(Modifier.fillMaxWidth().height(50.dp).padding(start = 16.dp, end = 6.dp), Arrangement.Start, Alignment.CenterVertically) {
        val search = model.search
        if (search == null) {
            Words("Vair", Type.word, colors.text, Modifier.weight(1f))
            if (model.lists?.any { it.servers.isNotEmpty() } == true) {
                IconButton(Icon.SORT, "Sort", if (model.order == Order.GIVEN) colors.dim else colors.accent) { model.over = Over.Sort }
                IconButton(Icon.FIND, "Search") { model.search = "" }
            }
            IconButton(Icon.PLUS, "Add") { model.over = Over.Add }
            IconButton(Icon.TUNE, "Settings") { model.screens.add(Screen.Root) }
        } else {
            val focus = remember { FocusRequester() }
            val keyboard = LocalSoftwareKeyboardController.current
            var typed by remember { mutableStateOf(TextFieldValue(search, TextRange(search.length))) }
            Field(
                typed, { typed = it; model.search = it.text }, "name, protocol, transport", Modifier.weight(1f).focusRequester(focus),
                keys = KeyboardOptions(imeAction = ImeAction.Search, autoCorrectEnabled = false),
                actions = KeyboardActions { keyboard?.hide() },
            )
            IconButton(Icon.CROSS, "Close search") { model.search = null }
            LaunchedEffect(Unit) { focus.requestFocus() }
        }
    }
}

/** Before the first server: where to take one from. */
@Composable
private fun Empty(model: Model, actions: Actions) {
    Column(Modifier.fillMaxSize().padding(24.dp, 40.dp), Arrangement.spacedBy(12.dp)) {
        Words(stringResource(R.string.no_servers), Type.body, colors.text, Modifier.padding(bottom = 12.dp))
        Button(stringResource(R.string.from_clipboard), Gold, OnGold, Modifier.fillMaxWidth()) { actions.paste() }
        QuietButton(stringResource(R.string.vair_list), colors.text, Modifier.fillMaxWidth()) { model.add(Libvair.VairList) }
    }
}
