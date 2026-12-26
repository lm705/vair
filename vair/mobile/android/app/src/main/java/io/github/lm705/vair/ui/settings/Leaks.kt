package io.github.lm705.vair.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Finding
import io.github.lm705.vair.data.Past
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.home.moment
import io.github.lm705.vair.ui.parts.Button
import io.github.lm705.vair.ui.parts.Icon
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors
import io.github.lm705.vair.vpn.Phase
import java.util.Locale

/** What gets out of the phone around the VPN: looked for when the user asks, and what goes there by the settings. */
@Composable
fun ColumnScope.Leaks(model: Model, actions: Actions) {
    val c = colors
    val on = model.status.phase == Phase.ON
    val leaks = model.connection.leaks.takeIf { on }
    Column(Modifier.padding(16.dp, 16.dp, 16.dp, 6.dp), Arrangement.spacedBy(14.dp)) {
        Words(stringResource(R.string.leaks_text), Type.body, c.text)
        when {
            !on -> Words(stringResource(R.string.leaks_connect), Type.body, c.dim)
            model.checkingLeaks -> Button(stringResource(R.string.leaks_checking), c.panel, c.dim, Modifier.fillMaxWidth(), enabled = false) {}
            else -> Button(stringResource(if (leaks == null) R.string.leaks_check else R.string.check_again), Gold, OnGold, Modifier.fillMaxWidth()) {
                model.checkLeaks()
            }
        }
        if (leaks != null) {
            val (text, color) = when {
                leaks.some -> R.string.leaks_some to c.red
                leaks.whole -> R.string.leaks_none to c.green
                else -> R.string.leaks_partly to c.accent
            }
            Words(stringResource(text, moment(leaks.at)), Type.title, color)
        }
    }
    for (it in leaks?.found.orEmpty()) Found(it, model.status.lockdown == false)
    if (leaks?.found?.any { it.verdict == Finding.OPEN } == true) {
        Button(stringResource(R.string.vpn_settings), Gold, OnGold, Modifier.fillMaxWidth().padding(16.dp, 8.dp)) { actions.vpnSettings() }
    }
    if (on) ByTheSettings(if (model.status.lockdown == true) model.connection.past.held() else model.connection.past, model)
}

@Composable
private fun Found(it: Finding, unblocked: Boolean) {
    val c = colors
    val (icon, color) = when (it.verdict) {
        Finding.HELD -> Icon.CHECK to c.green
        Finding.LEAK -> Icon.CROSS to c.red
        Finding.OPEN, Finding.MEANT -> Icon.WARN to c.accent
        else -> Icon.INFO to c.dim
    }
    Row(Modifier.fillMaxWidth().semantics(mergeDescendants = true) {}.padding(16.dp, 9.dp), Arrangement.spacedBy(13.dp)) {
        Icon(icon, color, size = 20.dp, weight = 2.2f)
        Column(Modifier.weight(1f), Arrangement.spacedBy(2.dp)) {
            Words(stringResource(name(it.what)), Type.body, if (it.verdict == Finding.LEAK) c.red else c.text)
            Words(says(it, unblocked), Type.small, c.dim)
        }
    }
}

private fun name(what: String) = when (what) {
    Finding.SITES -> R.string.leaks_sites
    Finding.CALLS -> R.string.leaks_calls
    Finding.IPV6 -> R.string.ipv6
    Finding.NAMES -> R.string.dns
    else -> R.string.leaks_around
}

/** What it means, in a sentence; unblocked is that Android says it does not block connections without the VPN. */
@Composable
private fun says(it: Finding, unblocked: Boolean): String {
    val country = Locale.Builder().setRegion(it.country.takeIf { code -> code.length == 2 && code.all { c -> c in 'A'..'Z' } }.orEmpty()).build()
        .getDisplayCountry(LocalConfiguration.current.locales[0])
    val at = listOf(it.address, country).filter { part -> part.isNotEmpty() }.joinToString(", ")
    return when (it.verdict) {
        Finding.HELD -> when (it.what) {
            Finding.NAMES -> stringResource(R.string.leaks_names_held)
            Finding.AROUND -> stringResource(R.string.leaks_around_held)
            else -> stringResource(R.string.leaks_held, at)
        }
        Finding.SHUT -> stringResource(if (it.what == Finding.IPV6) R.string.leaks_ipv6_shut else R.string.leaks_calls_shut)
        Finding.MEANT -> stringResource(if (it.what == Finding.NAMES) R.string.leaks_names_meant else R.string.leaks_meant, at)
        Finding.OPEN -> stringResource(if (unblocked) R.string.leaks_around_open else R.string.leaks_around_maybe)
        Finding.LEAK -> if (it.what == Finding.NAMES) stringResource(R.string.leaks_names_leak) else stringResource(R.string.leaks_leak, at)
        else -> stringResource(if (it.why == Finding.VARIES) R.string.leaks_varies else R.string.leaks_unknown)
    }
}

/** What the user has let past the VPN, each with a way to where it is set. */
@Composable
private fun ColumnScope.ByTheSettings(past: Past, model: Model) {
    Group(R.string.leaks_settings)
    if (!past.something) {
        Words(stringResource(R.string.leaks_settings_none), Type.body, colors.dim, Modifier.padding(16.dp, 4.dp))
        return
    }
    val go = { screen: Screen -> model.screens.add(screen); Unit }
    if (past.mostly || past.countries.isNotEmpty()) {
        Leads(Icon.ROUTE, stringResource(R.string.routing), stringResource(modeName(past.mode))) { go(Screen.Routing) }
    }
    if (past.sites > 0) Leads(Icon.GLOBE, stringResource(R.string.leaks_settings_sites), past.sites.toString()) { go(Screen.OwnSites(Sites.DIRECT)) }
    if (past.apps > 0) Leads(Icon.APPS, stringResource(R.string.apps), stringResource(R.string.apps_past, past.apps)) { go(Screen.Apps) }
    if (past.only > 0) Leads(Icon.APPS, stringResource(R.string.apps), stringResource(R.string.apps_only_so_many, past.only)) { go(Screen.Apps) }
    if (past.ipv6) Leads(Icon.NET, stringResource(R.string.ipv6), stringResource(R.string.ipv6_direct_about)) { go(Screen.Network) }
}
