package io.github.lm705.vair.ui.home

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.gestures.draggable
import androidx.compose.foundation.gestures.rememberDraggableState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.foundation.Image
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.util.lerp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Connection
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.Glide
import io.github.lm705.vair.ui.parts.Icon
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors
import io.github.lm705.vair.vpn.Phase
import io.github.lm705.vair.vpn.Status

/** The connection, at the bottom of the main screen. Its gold is the button's: on connecting it spreads over the whole of it. */
@Composable
fun Panel(model: Model, actions: Actions, modifier: Modifier) {
    val c = colors
    val phase = model.status.phase
    val on = phase == Phase.ON
    val shape = RoundedCornerShape(24.dp)
    val ink by animateColorAsState(if (on) OnGold else c.text, tween(400), label = "ink")
    val bird by animateColorAsState(if (on) OnGold else c.dim.copy(alpha = 0.45f), tween(400), label = "bird")
    val spread = spread(phase)
    Box(
        modifier.padding(8.dp, 0.dp, 8.dp, 10.dp).fillMaxWidth().height(88.dp).clip(shape).background(c.panel)
            .drawBehind { drawCircle(Gold, spread(), Offset(size.width - 45.dp.toPx(), size.height / 2)) }
            .border(1.dp, if (on) Gold else c.line, shape)
            .draggable(rememberDraggableState {}, Orientation.Vertical, onDragStopped = { if (it < -300) model.raised = true }),
    ) {
        Row(
            Modifier.fillMaxSize().clickable(role = Role.Button, onClickLabel = "Show the connection") { model.raised = true }.padding(start = 14.dp, end = 88.dp),
            Arrangement.spacedBy(12.dp), Alignment.CenterVertically,
        ) {
            Bird(bird, 54.dp)
            Column {
                BasicText(
                    title(model.status, model.connection), maxLines = 1, overflow = TextOverflow.Ellipsis,
                    style = Type.word.copy(color = if (phase == Phase.BLOCKED || phase == Phase.EXPOSED) c.red else ink),
                    autoSize = TextAutoSize.StepBased(14.sp, if (on) 19.sp else 16.sp, 0.5.sp),
                )
                Words(under(model.status, model.connection), Type.small, if (on) OnGold else c.dim, lines = 1)
            }
        }
        val stops = phase == Phase.BLOCKED || phase == Phase.EXPOSED
        Box(
            Modifier.align(Alignment.CenterEnd).padding(end = 16.dp).size(58.dp).clip(CircleShape)
                // Vair goes on trying here, and the traffic is held: this is not the button that connects.
                .background(if (on) OnGold else if (stops) c.panel else Color.Transparent)
                .then(if (stops) Modifier.border(2.dp, c.red, CircleShape) else Modifier)
                .clickable(role = Role.Button) { if (phase == Phase.OFF) actions.connect() else actions.disconnect() }
                .semantics { contentDescription = if (phase == Phase.OFF) "Connect" else "Disconnect" },
            Alignment.Center,
        ) { Icon(Icon.POWER, if (on) Gold else if (stops) c.red else OnGold, size = 27.dp, weight = 2.3f) }
    }
}

/** How far the gold reaches: over the button, or over the whole panel. While connecting it breathes. */
@Composable
private fun spread(phase: Phase): DrawScope.() -> Float {
    if (phase == Phase.CONNECTING) {
        val breath by rememberInfiniteTransition("breath")
            .animateFloat(29f, 74f, infiniteRepeatable(tween(1000), RepeatMode.Reverse), "breath")
        return { breath.dp.toPx() }
    }
    val reach by animateFloatAsState(if (phase == Phase.ON) 1f else 0f, tween(750, easing = Glide), label = "spread")
    return { lerp(29.dp.toPx(), size.width, reach) }
}

@Composable
fun Bird(color: Color, size: Dp, modifier: Modifier = Modifier) =
    Image(painterResource(R.drawable.bird), null, modifier.size(size), colorFilter = ColorFilter.tint(color))

private fun title(status: Status, connection: Connection) = when (status.phase) {
    Phase.OFF -> "Not connected"
    Phase.CONNECTING -> "Connecting…"
    Phase.ON -> connection.server?.name ?: status.server
    Phase.BLOCKED -> "No connection"
    Phase.EXPOSED -> "Not protected"
}

@Composable
private fun under(status: Status, connection: Connection) = when (status.phase) {
    Phase.ON -> listOfNotNull(connection.server?.ms?.takeIf { it > 0 }?.let { "$it ms" }, connection.since.takeIf { it > 0 }?.let { elapsed(it) }).joinToString(", ")
    Phase.BLOCKED -> if (status.partly) "VPN traffic is blocked" else "traffic is blocked"
    Phase.EXPOSED -> "Android gave no tunnel"
    else -> target(connection)
}

/** What Connect connects to. */
fun target(connection: Connection) = when {
    !connection.ready -> "no server is chosen"
    else -> connection.server?.name ?: "Auto"
}
