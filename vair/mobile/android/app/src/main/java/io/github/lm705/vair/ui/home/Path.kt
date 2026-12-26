package io.github.lm705.vair.ui.home

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.data.Connection
import io.github.lm705.vair.data.Past
import io.github.lm705.vair.data.VpnSettings
import io.github.lm705.vair.data.protocolName
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors
import io.github.lm705.vair.vpn.Phase
import kotlin.math.max

/** How the traffic goes now. */
enum class Way {
    OPEN, // without the VPN

    /** It is held in the phone. */
    HELD,
    THROUGH,

    /** Through the server, and a part of it around. */
    SPLIT,
}

fun way(phase: Phase, past: Past) = when (phase) {
    Phase.OFF, Phase.EXPOSED -> Way.OPEN
    Phase.CONNECTING, Phase.BLOCKED -> Way.HELD
    Phase.ON -> if (past.something) Way.SPLIT else Way.THROUGH
}

/** One of the places the traffic comes by: who it is, and what they see. */
class Stop(val name: String, val sees: String, val bad: Boolean = false, val idle: Boolean = false, val act: (() -> Unit)? = null)

@Composable
fun stops(model: Model, actions: Actions): List<Stop> {
    val phase = model.status.phase
    val connection = model.connection
    val past = if (model.status.lockdown == true) connection.past.held() else connection.past
    val server = connection.server
    val target = target(connection)
    return when (way(phase, past)) {
        Way.OPEN -> listOf(
            Stop("This phone", "Not protected"),
            Stop("Your provider", "Sees every site you open", bad = true),
            Stop(if (connection.ready) target else "VPN server", if (phase == Phase.OFF) "Not in use" else "Not connected", idle = true),
            Stop("Websites", "See your own address", bad = true),
        )
        Way.HELD -> listOf(
            // The tunnel holds nothing of what was let past it.
            Stop("This phone", if (model.status.partly) "Only what you let past the VPN leaves it" else "Nothing leaves it until there is a connection"),
            Stop("Your provider", if (model.status.partly) "Sees that you are connecting, and what goes directly" else "Sees only that you are connecting"),
            Stop(target, if (phase == Phase.CONNECTING) "Connecting…" else "No connection", idle = true),
            Stop("Websites", "Do not open", idle = true),
        )
        else -> listOfNotNull(
            Stop("This phone", if (connection.since > 0) "${if (past.something) "Connected" else "Protected"} for ${elapsed(connection.since)}" else "Connected"),
            Stop("Your provider", provider(connection, past), bad = server?.open == true),
            Stop(
                server?.name ?: model.status.server,
                listOfNotNull(
                    server?.ms?.takeIf { it > 0 }?.let { "$it ms" }, server?.let { protocolName(it.protocol) }, server?.security, server?.network,
                ).filter { it.isNotEmpty() && it != server?.protocol }.joinToString(", "),
            ),
            Stop(
                through(past),
                when {
                    connection.exit != null -> listOf(connection.exit.ip, connection.exit.country).filter { it.isNotEmpty() }.joinToString(", ", "See ")
                    model.askingExit -> "Asking for the address…"
                    else -> "See the server's address. Show it"
                },
                act = { actions.askExit() }.takeIf { connection.exit == null && !model.askingExit },
            ),
            around(past)?.let { Stop(it, "See your own address") },
        )
    }
}

private fun provider(connection: Connection, past: Past): String {
    val traffic = connection.down + connection.up
    return when {
        connection.server?.open == true -> "Sees the sites you open: this server does not encrypt"
        past.something -> "Sees encrypted traffic and the sites opened directly"
        traffic > 0 -> "Sees ${size(traffic)} of encrypted traffic, no sites"
        else -> "Sees encrypted traffic, no sites"
    }
}

/** What the server is for. */
private fun through(past: Past) = when (past.mode) {
    VpnSettings.BLOCKED_RU -> "Sites blocked in Russia"
    VpnSettings.BLOCKED_CN -> "Sites blocked in China"
    VpnSettings.SELECTED -> "Sites on your list"
    else -> "Websites"
} + when (past.only) {
    0 -> ""
    1 -> " in 1 app"
    else -> " in ${past.only} apps"
}

private val countries = mapOf("ru" to "Russia", "cn" to "China", "ir" to "Iran", "kz" to "Kazakhstan")

/** And what goes around it. */
private fun around(past: Past): String? {
    if (!past.something) return null
    if (past.mostly) return "Everything else, directly"
    val what = listOfNotNull(
        "The other apps".takeIf { past.only > 0 },
        past.countries.takeIf { it.isNotEmpty() }?.joinToString(", ", if (past.only > 0) "sites in " else "Sites in ") { countries[it] ?: it },
        past.sites.takeIf { it > 0 }?.let { if (it == 1) "1 site of yours" else "$it sites of yours" },
        past.apps.takeIf { it > 0 }?.let { if (it == 1) "1 app" else "$it apps" },
        "IPv6".takeIf { past.ipv6 },
    )
    return what.joinToString(", ") + ", directly"
}

/** The stops one under another, and beside them the way itself: a pipe is the tunnel, a line of dots what is seen. */
@Composable
fun Path(stops: List<Stop>, way: Way, ink: Color, under: Color, red: Color) {
    var places by remember { mutableStateOf(emptyList<Float>()) }
    val dim = colors.dim
    Layout(
        {
            for (stop in stops) {
                Column(if (stop.act != null) Modifier.clickable(onClick = stop.act) else Modifier) {
                    val color = if (stop.idle) dim else ink
                    Words(stop.name, Type.name, color, lines = 2)
                    Words(stop.sees, if (stop.act != null) Type.small.copy(textDecoration = TextDecoration.Underline) else Type.small, if (stop.bad) red else color)
                }
            }
        },
        Modifier.drawBehind { if (places.size == stops.size) draw(places, way, ink, under, red, dim) },
    ) { texts, room ->
        val left = 70.dp.roundToPx()
        val measured = texts.map { it.measure(room.copy(minWidth = 0, minHeight = 0, maxWidth = max(0, room.maxWidth - left))) }
        val least = 66.dp.roundToPx()
        val gap = 22.dp.roundToPx()
        val tops = measured.runningFold(0) { top, m -> top + max(least, m.height + gap) }
        // A place is level with the middle of its name's first line.
        val middle = 11.dp.toPx()
        places = tops.take(measured.size).map { it + middle }
        layout(room.maxWidth, tops[measured.lastIndex] + measured.last().height) {
            measured.forEachIndexed { i, m -> m.placeRelative(left, tops[i]) }
        }
    }
}

private fun DrawScope.draw(at: List<Float>, way: Way, ink: Color, under: Color, red: Color, dim: Color) {
    val x = 30.dp.toPx()
    fun ring(place: Int, color: Color, fill: Color = under) {
        drawCircle(fill, 8.5.dp.toPx(), Offset(x, at[place]))
        drawCircle(color, 8.5.dp.toPx(), Offset(x, at[place]), style = Stroke(2.5.dp.toPx()))
    }
    fun dots(length: Float, gap: Float, phase: Float = 0f) = PathEffect.dashPathEffect(floatArrayOf(length.dp.toPx(), gap.dp.toPx()), phase)
    fun line(from: Float, to: Float, color: Color, width: Float, effect: PathEffect? = null) =
        drawLine(color, Offset(x, from), Offset(x, to), width.dp.toPx(), StrokeCap.Round, effect)

    /** A server that carries nothing. */
    fun idle(place: Int) {
        drawCircle(under, 16.dp.toPx(), Offset(x, at[place]))
        drawCircle(dim, 12.dp.toPx(), Offset(x, at[place]), style = Stroke(2.dp.toPx(), pathEffect = dots(4f, 4f)))
    }

    /** The provider stands across the way. */
    fun wall() = drawLine(ink, Offset(x - 32.dp.toPx(), at[1]), Offset(x + 28.dp.toPx(), at[1]), 2.5.dp.toPx(), StrokeCap.Round)

    when (way) {
        Way.OPEN -> {
            line(at[0], at[3], red, 2.5f, dots(2f, 7f))
            ring(0, ink, ink)
            ring(1, red)
            idle(2)
            ring(3, red)
        }
        Way.HELD -> {
            line(at[0], at[2], dim, 2.5f, dots(2f, 7f))
            ring(0, ink, ink)
            wall()
            idle(2)
            ring(3, dim)
        }
        else -> {
            val half = 15.dp.toPx()
            val pipe = Size(half * 2, at[2] - at[0] + half * 2)
            drawRoundRect(ink.copy(alpha = 0.13f), Offset(x - half, at[0] - half), pipe, CornerRadius(half))
            drawRoundRect(ink, Offset(x - half, at[0] - half), pipe, CornerRadius(half), Stroke(2.dp.toPx()))
            line(at[0], at[3], ink, 3.5f)
            if (way == Way.SPLIT && at.size > 4) {
                val side = x - 28.dp.toPx()
                val bend = 24.dp.toPx()
                val around = Path().apply {
                    moveTo(x - half, at[0])
                    cubicTo(side + 2.dp.toPx(), at[0] + 6.dp.toPx(), side, at[0] + 18.dp.toPx(), side, at[0] + 34.dp.toPx())
                    lineTo(side, at[4] - bend)
                    cubicTo(side, at[4] - 8.dp.toPx(), side + 6.dp.toPx(), at[4], x - 6.dp.toPx(), at[4])
                }
                drawPath(around, ink, style = Stroke(2.dp.toPx(), cap = StrokeCap.Round, pathEffect = dots(2f, 6f)))
                drawCircle(under, 6.dp.toPx(), Offset(x, at[4]))
                drawCircle(ink, 6.dp.toPx(), Offset(x, at[4]), style = Stroke(2.dp.toPx()))
            }
            ring(0, ink, ink)
            wall()
            drawCircle(ink, 18.dp.toPx(), Offset(x, at[2]))
            val check = Path().apply {
                moveTo(x - 7.5.dp.toPx(), at[2])
                lineTo(x - 2.dp.toPx(), at[2] + 6.dp.toPx())
                lineTo(x + 8.5.dp.toPx(), at[2] - 6.dp.toPx())
            }
            drawPath(check, under, style = Stroke(3.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round))
            ring(3, ink)
        }
    }
}
