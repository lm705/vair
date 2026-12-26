package io.github.lm705.vair.ui.home

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Exit
import io.github.lm705.vair.data.Reasons
import io.github.lm705.vair.data.Server
import io.github.lm705.vair.data.ServerList
import io.github.lm705.vair.libvair.Libvair
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.Over
import io.github.lm705.vair.ui.Wanted
import io.github.lm705.vair.ui.parts.ActionRow
import io.github.lm705.vair.ui.parts.Button
import io.github.lm705.vair.ui.parts.Fact
import io.github.lm705.vair.ui.parts.Icon
import io.github.lm705.vair.ui.parts.Tick
import io.github.lm705.vair.ui.parts.Title
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors
import kotlin.math.max

/** What to find out of the servers of a list. The delay is always asked for: the rest is of those that answer. */
@Composable
fun CheckOf(list: ServerList, model: Model) {
    val wanted = model.wanted
    val servers = list.servers.count { !it.broken }
    Title(stringResource(R.string.check_title))
    Asked(R.string.check_delay, stringResource(R.string.check_delay_about), true, null)
    Asked(R.string.check_speed, stringResource(R.string.check_speed_about), wanted.speed) { model.wanted = wanted.copy(speed = it) }
    Asked(R.string.check_exit, stringResource(R.string.check_exit_about), wanted.exit) { model.wanted = wanted.copy(exit = it) }
    Asked(
        R.string.check_services, stringResource(R.string.check_services_about, Libvair.services().trim().lines().joinToString(", ")), wanted.services,
    ) { model.wanted = wanted.copy(services = it) }
    Words(stringResource(R.string.check_seen), Type.small, colors.dim, Modifier.padding(16.dp, 6.dp))
    if (servers > 0) {
        Button(pluralStringResource(R.plurals.check_button, servers, servers), Gold, OnGold, Modifier.fillMaxWidth().padding(16.dp, 10.dp)) {
            model.over = null
            model.check(list.id)
        }
    }
    if (list.dead > 0) {
        ActionRow(
            stringResource(R.string.delete_dead, list.dead), stringResource(if (list.own) R.string.delete_dead_about else R.string.delete_dead_back), color = colors.red,
        ) {
            model.over = Over.Sure({ it.resources.getQuantityString(R.plurals.delete_dead_sure, list.dead, list.dead) }) { it.removeDead(list.id) }
        }
    }
}

@Composable
private fun Asked(name: Int, about: String, on: Boolean, change: ((Boolean) -> Unit)?) =
    ActionRow(stringResource(name), about, role = Role.Checkbox, enabled = change != null, start = { Tick(on) }) { change?.invoke(!on) }

/** All that is known of a server, and what can be done with it. */
@Composable
fun OfServer(list: String, server: Server, model: Model, actions: Actions) {
    val c = colors
    val context = LocalContext.current
    Title(listOf(server.flag, server.name).filter { it.isNotEmpty() }.joinToString(" "))
    if (server.problem.isNotEmpty()) Words(Reasons.text(context, server.problem), Type.small, c.red, Modifier.padding(16.dp, 0.dp, 16.dp, 8.dp))
    if (server.open) Words(stringResource(R.string.open_server), Type.small, c.red, Modifier.padding(16.dp, 0.dp, 16.dp, 8.dp))
    if (server.tested && !server.broken) {
        Fact(stringResource(R.string.check_delay), if (server.ms > 0) stringResource(R.string.ms, server.ms) else stringResource(R.string.no_reply), answerColor(server))
        if (server.speed > 0) Fact(stringResource(R.string.check_speed), stringResource(R.string.mbps, (if (server.speed < 9.95) "%.1f" else "%.0f").format(server.speed)))
        server.exit?.let { Fact(stringResource(R.string.exit), place(it)) }
        Fact(stringResource(R.string.tested), moment(server.at))
        if (server.past.size > 1) Bars(server.past)
        if (server.services.isNotEmpty()) Services(server.services)
    }
    val close = { model.over = null }
    val testing = model.lists?.find { it.id == list }?.testing == true
    if (!server.broken) {
        ActionRow(
            stringResource(if (testing) R.string.check_running else if (server.tested) R.string.check_again else R.string.check_one),
            stringResource(R.string.check_one_about), enabled = !testing,
        ) { model.check(list, server.key, Wanted.ALL) }
    }
    ActionRow(stringResource(if (server.starred) R.string.unstar else R.string.star), stringResource(R.string.star_about)) {
        close()
        model.ask { it.star(list, server.key, !server.starred) }
    }
    ActionRow(stringResource(R.string.edit), stringResource(R.string.edit_about)) { close(); model.edit(list, server) }
    ActionRow(stringResource(R.string.show_code), stringResource(R.string.show_code_about)) { model.showCode(list, server) }
    ActionRow(stringResource(R.string.copy_link), stringResource(R.string.secret)) { close(); actions.copy { it.link(list, server.key) } }
    if (list == Libvair.Own) {
        ActionRow(stringResource(R.string.delete), color = c.red) {
            model.over = Over.Sure({ it.getString(R.string.delete_server, server.name) }) { it.removeServer(server.key) }
        }
    }
}

/** 203.0.113.7, Amsterdam, Netherlands. */
private fun place(exit: Exit) = listOf(exit.ip, exit.city, exit.country).filter { it.isNotEmpty() }.distinct().joinToString(", ")

/** The library keeps so many of them (internal/lists). */
private const val KEPT = 20

/** The delays of the last tests one beside another; one without an answer is a red stump. */
@Composable
private fun Bars(past: List<Long>) {
    val c = colors
    val answered = past.filter { it > 0 }
    val said = when {
        answered.isEmpty() -> stringResource(R.string.past_none, past.size)
        answered.size == past.size -> stringResource(R.string.past_all, past.size, answered.min(), answered.max())
        else -> stringResource(R.string.past_some, past.size, answered.min(), answered.max(), past.size - answered.size)
    }
    Column(Modifier.padding(16.dp, 8.dp), Arrangement.spacedBy(6.dp)) {
        Canvas(Modifier.fillMaxWidth().height(36.dp)) {
            val step = size.width / max(past.size, KEPT)
            val most = max(answered.maxOrNull() ?: 1, 1).toFloat()
            past.forEachIndexed { i, ms ->
                val tall = if (ms > 0) max(size.height * ms / most, 4.dp.toPx()) else 4.dp.toPx()
                drawRoundRect(
                    if (ms <= 0) c.red else if (ms > 250) c.accent else c.green,
                    Offset(i * step, size.height - tall), Size(step - 3.dp.toPx(), tall), CornerRadius(2.dp.toPx()),
                )
            }
        }
        Words(said, Type.small, c.dim)
    }
}

@Composable
private fun Services(said: Map<String, String>) {
    val c = colors
    FlowRow(Modifier.fillMaxWidth().padding(16.dp, 8.dp), Arrangement.spacedBy(8.dp), Arrangement.spacedBy(8.dp)) {
        for (name in Libvair.services().trim().lines()) {
            val (color, sign, text) = when (said[name]) {
                "open" -> Triple(c.green, Icon.CHECK, R.string.service_open)
                "refused" -> Triple(c.red, Icon.CROSS, R.string.service_refused)
                else -> Triple(c.dim, Icon.INFO, R.string.service_unknown)
            }
            val aloud = stringResource(text, name)
            Row(
                Modifier.background(c.panel, CircleShape).padding(10.dp, 6.dp).clearAndSetSemantics { contentDescription = aloud },
                Arrangement.spacedBy(5.dp), Alignment.CenterVertically,
            ) {
                Icon(sign, color, size = 14.dp, weight = 2.6f)
                Words(name, Type.small, c.text, lines = 1)
            }
        }
    }
}
