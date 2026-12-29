package io.github.lm705.vair.ui.parts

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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors

/** The name of a sheet. */
@Composable
fun Title(text: String) = Words(text, Type.title, colors.text, Modifier.padding(16.dp, 2.dp, 16.dp, 8.dp), lines = 2)

/** What a sheet asks to be typed. One line is a name, several are links and addresses. */
@Composable
fun Typed(title: String, before: String, hint: String, button: String, lines: Int, done: (String) -> Unit) {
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

/** A question before something that cannot be undone. */
@Composable
fun Sure(question: String, yes: String, cancel: () -> Unit, does: () -> Unit) {
    val c = colors
    Words(question, Type.body, c.text, Modifier.padding(20.dp, 4.dp))
    Row(Modifier.padding(16.dp, 14.dp), Arrangement.spacedBy(10.dp)) {
        QuietButton(stringResource(R.string.cancel), c.text, Modifier.weight(1f), cancel)
        Button(yes, c.red, c.back, Modifier.weight(1f), click = does)
    }
}
