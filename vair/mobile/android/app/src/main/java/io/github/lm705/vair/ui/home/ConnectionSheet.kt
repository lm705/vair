package io.github.lm705.vair.ui.home

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.withFrameMillis
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.Button
import io.github.lm705.vair.ui.parts.Icon
import io.github.lm705.vair.ui.parts.QuietButton
import io.github.lm705.vair.ui.parts.Sheet
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.settings.Screen
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors
import io.github.lm705.vair.vpn.Phase
import kotlinx.coroutines.delay

/** The panel raised. */
@Composable
fun ConnectionSheet(model: Model, actions: Actions) {
    val c = colors
    val on = model.status.phase == Phase.ON
    val ink = if (on) OnGold else c.text
    Sheet(
        Unit.takeIf { model.raised }, { model.raised = false }, "Close",
        fill = { if (on) Gold else c.raised }, ink = { ink }, whole = true,
    ) { Whole(model, actions, ink, if (on) Gold else c.raised) }
}

/** The same beside the servers, where the window has room for both. */
@Composable
fun ConnectionBeside(model: Model, actions: Actions, modifier: Modifier) {
    val c = colors
    val on = model.status.phase == Phase.ON
    val fill by animateColorAsState(if (on) Gold else c.raised, tween(400), label = "fill")
    val shape = RoundedCornerShape(24.dp)
    Column(modifier.fillMaxHeight().clip(shape).background(fill).border(1.dp, if (on) Gold else c.line, shape).padding(top = 18.dp)) {
        Whole(model, actions, if (on) OnGold else c.text, fill)
    }
}

/** The way the traffic takes, who sees what of it, and what can be done about it. */
@Composable
private fun ColumnScope.Whole(model: Model, actions: Actions, ink: Color, under: Color) {
    LaunchedEffect(Unit) {
        while (true) {
            withFrameMillis { } // not while nobody looks
            model.readConnection()
            delay(1000)
        }
    }
    // In a low window all of it but the buttons is scrolled; in a high one the notices are down at the buttons.
    BoxWithConstraints(Modifier.weight(1f)) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).heightIn(min = maxHeight).padding(horizontal = 22.dp), Arrangement.SpaceBetween) {
            Top(model, actions, ink, under)
            Notices(model, actions, ink)
        }
    }
    Buttons(model, actions, ink)
}

@Composable
private fun Top(model: Model, actions: Actions, ink: Color, under: Color) {
    val c = colors
    val phase = model.status.phase
    val connection = model.connection
    Column {
        Row(Modifier.fillMaxWidth().heightIn(min = 92.dp).padding(bottom = 24.dp), Arrangement.spacedBy(8.dp), Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                val name = when (phase) {
                    Phase.ON -> connection.server?.name ?: model.status.server
                    Phase.OFF -> "Not\nconnected"
                    Phase.CONNECTING -> "Connecting…"
                    Phase.BLOCKED -> "No\nconnection"
                    Phase.EXPOSED -> "Not\nprotected"
                }
                BasicText(
                    name, maxLines = 2, overflow = TextOverflow.Ellipsis,
                    style = Type.word.copy(color = ink, letterSpacing = (-0.05).em, lineHeight = 1.05.em),
                    autoSize = TextAutoSize.StepBased(20.sp, if ('\n' in name) 29.sp else 42.sp, 1.sp),
                )
                Words(
                    when {
                        phase == Phase.OFF -> if (connection.ready) "${target(connection)} is chosen" else "No server is chosen"
                        connection.auto -> if (phase == Phase.ON) "Chosen by Auto" else "Auto is picking a server"
                        phase == Phase.ON -> "Chosen by you"
                        else -> target(connection)
                    },
                    Type.body, if (phase == Phase.ON) ink else c.dim, Modifier.padding(top = 6.dp), lines = 2,
                )
            }
            Bird(if (phase == Phase.ON) ink else c.dim.copy(alpha = 0.45f), 88.dp)
        }
        Path(stops(model, actions), way(phase, if (model.status.lockdown == true) connection.past.held() else connection.past), ink, under, c.red)
        model.status.problem?.let { Words(it, Type.body, c.red, Modifier.padding(top = 16.dp)) }
    }
}

@Composable
private fun Notices(model: Model, actions: Actions, ink: Color) {
    val phase = model.status.phase
    val connection = model.connection
    // Beside the servers this can be pressed with the screen open already.
    fun open(screen: Screen) {
        if (model.screens.lastOrNull() != screen) model.screens.add(screen)
    }
    Column(Modifier.padding(top = 10.dp), Arrangement.spacedBy(10.dp)) {
        if (phase == Phase.ON) {
            connection.sharing?.let { sharing ->
                val at = sharing.addresses.firstOrNull()
                Notice(if (at == null) "Shared, but the phone is in no Wi-Fi. " else "Shared at $at:${sharing.port}. ", "Sharing", ink, Icon.SHARE) { open(Screen.Share) }
            }
            Notice("Which app goes where. ", "Connections", ink, Icon.FLOW) { open(Screen.Connections) }
            val leaks = connection.leaks
            Notice(
                when {
                    leaks == null -> "Does anything get past the VPN? "
                    leaks.some -> "Something gets past the VPN. "
                    leaks.whole -> "No leaks were found. "
                    else -> "Not everything could be checked for leaks. "
                },
                "Leak check", ink, if (leaks?.some == true) Icon.WARN else Icon.SHIELD,
            ) { open(Screen.Leaks) }
        }
        if (phase != Phase.OFF && connection.outdated) {
            Notice("The settings were changed after you connected. ", "Connect again", ink) { actions.connect() }
        }
        if (phase != Phase.OFF && model.status.lockdown != true) {
            Notice(if (model.status.lockdown == null) "Apps may be able to go around the VPN. " else "Android lets apps go around the VPN. ", "Open VPN settings", ink) { actions.vpnSettings() }
            if (model.autostart == false) Notice("After a failure or a restart of the phone the VPN stays off. ", "Allow autostart", ink) { actions.autostart() }
        }
    }
}

@Composable
private fun Buttons(model: Model, actions: Actions, ink: Color) {
    val c = colors
    val phase = model.status.phase
    Box(Modifier.padding(22.dp, 10.dp, 22.dp, 16.dp)) {
        when (phase) {
            Phase.OFF -> Button("Connect", Gold, OnGold, Modifier.fillMaxWidth()) { model.raised = false; actions.connect() }
            Phase.ON -> Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                if (model.connection.auto) QuietButton(if (model.switching) "Switching…" else "Switch now", ink, Modifier.weight(1f)) { model.switchServer() }
                Button("Disconnect", OnGold, Gold, Modifier.weight(1f)) { model.raised = false; actions.disconnect() }
            }
            else -> Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                QuietButton("Disconnect", c.red, Modifier.weight(1f)) { model.raised = false; actions.disconnect() }
                if (phase != Phase.CONNECTING) Button("Try again", Gold, OnGold, Modifier.weight(1f)) { actions.tryAgain() }
            }
        }
    }
}

/** Something to know, and what can be done about it. */
@Composable
private fun Notice(text: String, action: String, ink: Color, icon: Icon = Icon.WARN, click: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = click)
            .drawBehind { drawLine(ink.copy(alpha = 0.22f), Offset.Zero, Offset(size.width, 0f), 1.dp.toPx()) }
            .padding(vertical = 9.dp),
        Arrangement.spacedBy(10.dp),
    ) {
        Icon(icon, ink, size = 20.dp)
        Words(
            buildAnnotatedString {
                append(text)
                withStyle(SpanStyle(textDecoration = TextDecoration.Underline)) { append(action) }
            },
            Type.small, ink,
        )
    }
}
