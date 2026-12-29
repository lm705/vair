package io.github.lm705.vair.ui.settings

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import io.github.lm705.vair.R
import io.github.lm705.vair.data.VpnSettings
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.ActionRow
import io.github.lm705.vair.ui.parts.Tick

private val aboutLists = Explanation(R.string.auto_lists, R.string.auto_lists_text, null)

private val aboutBest = Explanation(
    R.string.auto_best, R.string.auto_best_text, R.string.check_delay,
    R.string.check_delay to R.string.auto_delay_text, R.string.check_speed to R.string.auto_speed_text,
)

private val aboutSlow = Explanation(
    R.string.auto_slow, R.string.auto_slow_text, R.string.auto_slow_never,
    R.string.auto_slow_never to R.string.auto_slow_never_text, R.string.auto_slow_above to R.string.auto_slow_above_text,
)

/** How Auto picks a server, and when it goes over to another. */
@Composable
fun ColumnScope.Auto(settings: VpnSettings, model: Model, explain: (Explanation) -> Unit) {
    val auto = settings.auto
    fun set(change: VpnSettings.Auto.() -> VpnSettings.Auto) = model.set { copy(auto = this.auto.change()) }
    Group(R.string.auto_best, aboutBest, explain)
    Option(stringResource(R.string.check_delay), stringResource(R.string.auto_delay_about), !auto.bySpeed) { set { copy(bySpeed = false) } }
    Option(stringResource(R.string.check_speed), stringResource(R.string.auto_speed_about), auto.bySpeed) { set { copy(bySpeed = true) } }
    Group(R.string.auto_slow, aboutSlow, explain)
    Option(stringResource(R.string.auto_slow_never), stringResource(R.string.by_default), auto.slow == 0) { set { copy(slow = 0) } }
    for (ms in (listOf(300, 500, 1000) + auto.slow).filter { it > 0 }.distinct().sorted()) {
        Option(stringResource(R.string.auto_slower, ms), "", auto.slow == ms) { set { copy(slow = ms) } }
    }
    val lists = model.lists.orEmpty().filter { it.servers.isNotEmpty() }
    if (lists.size < 2) return // there is nothing to put together
    Group(R.string.auto_lists, aboutLists, explain)
    for (list in lists) {
        val on = list.id in auto.lists
        ActionRow(
            if (list.own) stringResource(R.string.my_servers) else list.title,
            pluralStringResource(R.plurals.servers, list.servers.size, list.servers.size), role = Role.Checkbox, start = { Tick(on) },
        ) { set { copy(lists = if (on) this.lists - list.id else this.lists + list.id) } }
    }
}
