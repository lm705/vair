package io.github.lm705.vair.ui.home

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.data.Reasons
import io.github.lm705.vair.data.Server
import io.github.lm705.vair.data.ServerList
import io.github.lm705.vair.data.protocolName
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.Over
import io.github.lm705.vair.ui.parts.Icon
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.settings.Screen
import io.github.lm705.vair.ui.theme.Colors
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors
import java.util.Locale

/** Under this the panel lies: the last row can be scrolled out from behind it. */
val BEHIND_PANEL = 150.dp

/** The lists, each a tab; a press on the one that is open shows what can be done with it. */
@Composable
fun Tabs(lists: List<ServerList>, open: ServerList, model: Model) {
    val c = colors
    Row(
        Modifier.fillMaxWidth().drawBehind { drawRect(c.line, Offset(0f, size.height - 1.dp.toPx()), Size(size.width, 1.dp.toPx())) }
            .padding(start = 8.dp, end = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Row(Modifier.weight(1f).horizontalScroll(rememberScrollState())) {
            for (list in lists) key(list.id) {
                val on = list === open
                Row(
                    Modifier.height(44.dp)
                        .clickable(role = Role.Tab) { if (on) model.over = Over.OfList(list.id) else model.tab = list.id }
                        .semantics { selected = on }
                        .drawBehind { if (on) drawRect(c.accent, Offset(0f, size.height - 2.dp.toPx()), Size(size.width, 2.dp.toPx())) }
                        .padding(horizontal = 9.dp),
                    Arrangement.spacedBy(3.dp), Alignment.CenterVertically,
                ) {
                    Words("${list.name} ${list.servers.size}", Type.body, if (on) c.accent else c.dim, lines = 1)
                    if (on) Icon(Icon.DOWN, c.accent, size = 14.dp, weight = 2.4f)
                }
            }
        }
        Box(
            Modifier.height(44.dp).clickable(role = Role.Button) { if (open.testing) model.ask { it.stopTest(open.id) } else model.over = Over.Check(open.id) }
                .padding(horizontal = 10.dp),
            Alignment.Center,
        ) { Words(if (open.testing) "Stop" else "Test", Type.body, c.text) }
    }
}

/** What a test is at. */
private fun progress(list: ServerList) = when (list.step) {
    "delay" -> "Testing delay"
    "exit" -> "Testing locations"
    "speed" -> "Testing speed"
    else -> "Testing"
} + if (list.of > 0) ": ${list.done} of ${list.of}" else "…"

/** Why a list did not load, and which of its sources, when there are several. */
@Composable
fun problem(list: ServerList) =
    (if (list.whose.isEmpty()) "" else list.whose + ": ") + Reasons.text(LocalContext.current, list.problem)

/** What there is to know of a list before its servers: how far a test is, that it is loading or did not load, what is left of it. */
@Composable
fun ListInfo(list: ServerList) {
    val left = when {
        list.loading -> "Loading…"
        list.testing -> progress(list)
        else -> limits(list)
    }
    val problem = if (list.problem.isEmpty()) "" else problem(list)
    if (left.isEmpty() && problem.isEmpty()) return
    Column(Modifier.padding(16.dp, 9.dp)) {
        if (problem.isNotEmpty() && !list.loading) Words(problem, Type.small, colors.red)
        if (left.isNotEmpty()) Words(left, Type.small, colors.dim)
    }
}

@Composable
fun Rows(list: ServerList, model: Model, below: Dp) {
    val search = model.search.orEmpty().trim()
    val servers = remember(list, search) { if (search.isEmpty()) list.servers else list.servers.filter { it.matches(search) } }
    if (servers.isEmpty()) {
        val none = when {
            search.isNotEmpty() -> "No server here matches “$search”. Search looks at the name, the protocol and the transport."
            list.loading -> return
            list.hidden > 0 -> "The exclusions of this tab hide all of its servers: ${list.hidden}."
            else -> "There are no servers in this tab."
        }
        Words(none, Type.body, colors.dim, Modifier.padding(22.dp, 28.dp))
        return
    }
    key(list.id, model.order) { // another order is looked at from its beginning
        LazyColumn(Modifier.fillMaxSize(), rememberLazyListState(), PaddingValues(bottom = below)) {
            if (search.isEmpty() && list.pool > 1) {
                item("auto") {
                    ServerRow(
                        list.fastest, "Auto", AnnotatedString(if (list.pools > 1) "picks from ${list.pool} servers in ${list.pools} tabs" else "picks from ${list.pool} servers"),
                        sign = { Icon(Icon.BOLT, colors.accent, size = 28.dp) },
                        hold = { model.screens.add(Screen.Auto) }, click = { model.ask { it.choose(list.id, "") } },
                    )
                }
            }
            items(servers, { it.key }, { "server" }) { server ->
                ServerRow(
                    server.chosen, server.name, configuration(server), answer(server), answerColor(server), speed(server), server.starred,
                    sign = {
                        if (server.flag.isEmpty()) Icon(Icon.GLOBE, colors.dim, size = 26.dp)
                        else Flag(server.flag)
                    },
                    hold = { model.over = Over.OfServer(list.id, server) },
                    click = { if (server.broken) model.over = Over.OfServer(list.id, server) else model.ask { it.choose(list.id, server.key) } },
                )
            }
        }
    }
}

/** A picture, though it is made of letters: it does not grow with the letters of the phone, for its place does not. */
@Composable
private fun Flag(flag: String) = with(LocalDensity.current) {
    Words(flag, Type.name.copy(fontSize = 25.dp.toSp(), lineHeight = 30.dp.toSp(), textAlign = TextAlign.Center), colors.text, lines = 1)
}

@Composable
private fun ServerRow(
    chosen: Boolean,
    name: String,
    about: AnnotatedString,
    answer: String = "",
    answerColor: Color = Color.Unspecified,
    speed: String = "",
    starred: Boolean = false,
    sign: @Composable () -> Unit,
    hold: () -> Unit,
    click: () -> Unit,
) {
    val c = colors
    Row(
        Modifier.fillMaxWidth().background(if (chosen) c.raised else Color.Transparent)
            .combinedClickable(role = Role.RadioButton, onLongClick = hold, onClick = click)
            .semantics { selected = chosen }
            .drawBehind { if (chosen) drawRect(c.accent, size = Size(3.dp.toPx(), size.height)) }
            .heightIn(min = 60.dp).padding(start = 16.dp, end = 18.dp, top = 9.dp, bottom = 9.dp),
        Arrangement.spacedBy(13.dp), Alignment.CenterVertically,
    ) {
        Box(Modifier.width(34.dp), Alignment.Center) { sign() }
        Column(Modifier.weight(1f)) {
            Row(horizontalArrangement = Arrangement.spacedBy(5.dp), verticalAlignment = Alignment.CenterVertically) {
                if (starred) Icon(Icon.STAR, c.accent, Modifier.semantics { contentDescription = "Favourite" }, 14.dp, filled = true)
                Words(name, Type.name, c.text, lines = 1)
            }
            Words(about, Type.small, c.dim, lines = 1)
        }
        if (answer.isNotEmpty()) {
            Column(horizontalAlignment = Alignment.End) {
                Words(answer, Type.number, answerColor, lines = 1)
                if (speed.isNotEmpty()) Words(speed, Type.small, c.dim, lines = 1)
            }
        }
    }
}

/** "VLESS reality, tcp", the protocol in its own colour. */
@Composable
private fun configuration(server: Server) = buildAnnotatedString {
    val c = colors
    withStyle(SpanStyle(color = protocolColor(server.protocol, c))) { append(protocolName(server.protocol)) }
    val rest = listOf(server.security, server.network).filter { it.isNotEmpty() && it != server.protocol }
    if (rest.isNotEmpty()) append(" " + rest.joinToString(", "))
    when {
        server.broken -> withStyle(SpanStyle(color = c.red)) { append(" not supported") }
        server.open -> withStyle(SpanStyle(color = c.red)) { append(" no encryption") }
    }
}

/** The colours of the protocols are the desktop's (style.css, .pb). */
fun protocolColor(protocol: String, c: Colors) = when (protocol) {
    "vless" -> c.accent
    "vmess" -> c.indigo
    "trojan" -> c.red
    "ss" -> c.teal
    "ss2022", "wireguard" -> c.green
    "hysteria2", "hysteria" -> c.orange
    "tuic" -> c.purple
    "anytls" -> c.blue
    else -> c.dim
}

/** How fast a download through it was: "94 Mbps". */
fun speed(server: Server) = when {
    server.speed <= 0 || server.ms <= 0 -> ""
    server.speed < 9.95 -> "%.1f Mbps".format(Locale.ENGLISH, server.speed)
    else -> "%.0f Mbps".format(Locale.ENGLISH, server.speed)
}

fun answer(server: Server) = when {
    server.broken || !server.tested -> ""
    server.ms > 0 -> "${server.ms} ms"
    else -> "no answer"
}

@Composable
fun answerColor(server: Server) = when {
    server.ms <= 0 -> colors.red
    server.ms > 250 -> colors.accent
    else -> colors.green
}
