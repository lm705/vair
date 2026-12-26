package io.github.lm705.vair.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Look
import io.github.lm705.vair.data.VpnSettings
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.Button
import io.github.lm705.vair.ui.parts.Icon
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors
import io.github.lm705.vair.vpn.Phase

/** The first screen of the settings: each row says how the thing behind it stands. */
@Composable
fun ColumnScope.Root(settings: VpnSettings, model: Model, actions: Actions) {
    val go = { screen: Screen -> model.screens.add(screen); Unit }
    if (model.status.phase != Phase.OFF && model.connection.outdated) {
        Column(Modifier.padding(16.dp, 14.dp, 16.dp, 0.dp), Arrangement.spacedBy(10.dp)) {
            Words(stringResource(R.string.outdated), Type.body, colors.text)
            Button(stringResource(R.string.connect_again), Gold, OnGold, Modifier.fillMaxWidth()) { actions.connect() }
        }
    }
    Group(R.string.connection)
    Leads(Icon.ROUTE, stringResource(R.string.routing), stringResource(modeName(settings.mode))) { go(Screen.Routing) }
    Leads(Icon.APPS, stringResource(R.string.apps), appsState(settings)) { go(Screen.Apps) }
    Leads(Icon.GLOBE, stringResource(R.string.dns), tunnelDnsName(settings.tunnelDns)) { go(Screen.Dns) }
    Leads(Icon.NET, stringResource(R.string.network), stringResource(ipv6Name(settings.ipv6).second)) { go(Screen.Network) }
    Leads(
        Icon.BOLT, stringResource(R.string.auto), stringResource(if (settings.auto.bySpeed) R.string.auto_by_speed else R.string.auto_by_delay),
    ) { go(Screen.Auto) }
    Leads(
        Icon.LOCK, stringResource(R.string.tls),
        if (settings.mux == 0) settings.fingerprint else stringResource(R.string.tls_and_mux, settings.fingerprint, settings.mux),
    ) { go(Screen.Tls) }
    Leads(
        Icon.SHARE, stringResource(R.string.share),
        stringResource(if (!settings.share.on) R.string.guard_off else if (settings.share.open) R.string.share_is_open else R.string.share_is_on),
    ) { go(Screen.Share) }
    Leads(Icon.SHIELD, stringResource(R.string.guard), stringResource(guardState(model.status))) { go(Screen.Guard) }
    Group(R.string.program)
    Leads(Icon.FILE, stringResource(R.string.transfer), stringResource(R.string.transfer_about)) { go(Screen.Transfer) }
    val look = Look(LocalContext.current)
    Leads(Icon.SUN, stringResource(R.string.theme), stringResource(themeName(look.theme))) { go(Screen.Theme) }
    Leads(Icon.TALK, stringResource(R.string.language), languageName(look.language)) { go(Screen.Language) }
    Leads(Icon.LOG, stringResource(R.string.journal), stringResource(R.string.journal_about)) { go(Screen.Log) }
    Leads(Icon.WARN, stringResource(R.string.report), stringResource(R.string.report_about)) { go(Screen.Report) }
    Leads(Icon.INFO, stringResource(R.string.about), "Vair " + version()) { go(Screen.About) }
}
