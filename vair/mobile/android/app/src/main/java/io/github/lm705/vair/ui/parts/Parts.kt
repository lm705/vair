package io.github.lm705.vair.ui.parts

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors

@Composable
fun Words(text: String, style: TextStyle, color: Color, modifier: Modifier = Modifier, lines: Int = Int.MAX_VALUE) =
    Words(AnnotatedString(text), style, color, modifier, lines)

@Composable
fun Words(text: AnnotatedString, style: TextStyle, color: Color, modifier: Modifier = Modifier, lines: Int = Int.MAX_VALUE) =
    BasicText(text, modifier, style.copy(color = color), maxLines = lines, overflow = TextOverflow.Ellipsis)

/** A button that is an icon, on 44 dp. */
@Composable
fun IconButton(icon: Icon, says: String, color: Color = colors.dim, modifier: Modifier = Modifier, click: () -> Unit) {
    Box(
        modifier.size(44.dp).clip(CircleShape).clickable(role = Role.Button, onClick = click).semantics { contentDescription = says },
        Alignment.Center,
    ) { Icon(icon, color) }
}

@Composable
fun Button(text: String, fill: Color, ink: Color, modifier: Modifier = Modifier, enabled: Boolean = true, click: () -> Unit) {
    val shape = RoundedCornerShape(14.dp)
    Box(
        modifier.clip(shape).background(fill).clickable(enabled, role = Role.Button, onClick = click).heightIn(min = 50.dp).padding(14.dp, 12.dp),
        Alignment.Center,
    ) { Words(text, Type.button.copy(textAlign = TextAlign.Center), ink) }
}

/** One with an outline alone, for what is not the first thing to do. */
@Composable
fun QuietButton(text: String, ink: Color, modifier: Modifier = Modifier, click: () -> Unit) =
    Button(text, Color.Transparent, ink, modifier.border(1.5.dp, ink.copy(alpha = 0.5f), RoundedCornerShape(14.dp)), click = click)

@Composable
fun Toggle(on: Boolean) {
    val c = colors
    val fill by animateColorAsState(if (on) c.accent else c.panel, label = "toggle")
    val at by animateDpAsState(if (on) 18.dp else 2.dp, label = "knob")
    Box(Modifier.size(40.dp, 24.dp).border(1.dp, if (on) fill else c.line, CircleShape).background(fill, CircleShape)) {
        Box(Modifier.align(Alignment.CenterStart).offset(at).size(20.dp).padding(1.dp).background(if (on) Color.White else c.dim, CircleShape))
    }
}

@Composable
fun Dot(on: Boolean) {
    val c = colors
    Box(Modifier.size(18.dp).border(if (on) 5.dp else 1.5.dp, if (on) c.accent else c.dim, CircleShape))
}

@Composable
fun Tick(on: Boolean) {
    val c = colors
    val shape = RoundedCornerShape(5.dp)
    Box(
        Modifier.size(20.dp).border(1.5.dp, if (on) c.accent else c.dim, shape).background(if (on) c.accent else Color.Transparent, shape),
        Alignment.Center,
    ) { if (on) Icon(Icon.CHECK, if (c.dark) c.back else Color.White, size = 16.dp, weight = 3f) }
}

/** A place to type in. One of many is quiet: only the one typed in has the accent. */
@Composable
fun Field(
    value: TextFieldValue,
    changed: (TextFieldValue) -> Unit,
    hint: String,
    modifier: Modifier = Modifier,
    lines: Int = 1,
    keys: KeyboardOptions = KeyboardOptions.Default,
    actions: KeyboardActions = KeyboardActions.Default,
    says: String = hint,
    quiet: Boolean = false,
) {
    val c = colors
    val touches = remember { MutableInteractionSource() }
    val typedIn by touches.collectIsFocusedAsState()
    BasicTextField(
        value, changed, modifier.semantics { contentDescription = says },
        textStyle = Type.body.copy(color = c.text),
        singleLine = lines == 1, minLines = lines, maxLines = maxOf(lines, 8).takeIf { lines > 1 } ?: 1,
        keyboardOptions = keys, keyboardActions = actions,
        cursorBrush = SolidColor(c.accent), interactionSource = touches,
    ) { inner ->
        Box(
            Modifier.border(1.dp, if (quiet && !typedIn) c.line else c.accent, RoundedCornerShape(10.dp)).padding(12.dp, 10.dp).fillMaxWidth(),
            Alignment.TopStart,
        ) {
            if (value.text.isEmpty()) Words(hint, Type.body, c.dim)
            inner()
        }
    }
}

/** A name on the left and what it is on the right, for reading alone. */
@Composable
fun Fact(name: String, value: String, color: Color = colors.text) {
    Row(Modifier.fillMaxWidth().padding(16.dp, 4.dp), Arrangement.spacedBy(12.dp)) {
        Words(name, Type.small, colors.dim)
        Words(value, Type.small.copy(textAlign = TextAlign.End), color, Modifier.weight(1f))
    }
}

/** A row that does something: a sign, a name with a line under it, and what stands at the end. */
@Composable
fun ActionRow(
    name: String,
    about: String = "",
    icon: Icon? = null,
    color: Color = colors.text,
    role: Role = Role.Button,
    enabled: Boolean = true,
    start: (@Composable () -> Unit)? = null,
    end: (@Composable () -> Unit)? = null,
    click: () -> Unit,
) {
    val c = colors
    Row(
        Modifier.fillMaxWidth().clickable(enabled, role = role, onClick = click).heightIn(min = 54.dp).padding(16.dp, 9.dp),
        Arrangement.spacedBy(13.dp), Alignment.CenterVertically,
    ) {
        if (icon != null) Icon(icon, if (color == c.text) c.dim else color, size = 20.dp)
        start?.invoke()
        Column(Modifier.weight(1f)) {
            Words(name, Type.body, color)
            if (about.isNotEmpty()) Words(about, Type.small, c.dim)
        }
        end?.invoke()
    }
}
