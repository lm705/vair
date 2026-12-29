package io.github.lm705.vair.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Packed
import io.github.lm705.vair.data.VpnSettings
import io.github.lm705.vair.libvair.Libvair
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.Transfer
import io.github.lm705.vair.ui.home.moment
import io.github.lm705.vair.ui.parts.ActionRow
import io.github.lm705.vair.ui.parts.Button
import io.github.lm705.vair.ui.parts.Fact
import io.github.lm705.vair.ui.parts.Field
import io.github.lm705.vair.ui.parts.QuietButton
import io.github.lm705.vair.ui.parts.Tick
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors

/** Makes a file with all that is in Vair for another phone, or takes one that was made there. */
@Composable
fun ColumnScope.Transfer(transfer: Transfer, actions: Actions) {
    val c = colors
    Group(R.string.transfer_make)
    Column(Modifier.padding(16.dp, 0.dp, 16.dp, 10.dp), Arrangement.spacedBy(12.dp)) {
        Words(stringResource(R.string.transfer_text), Type.body, c.text)
        Password(transfer.password, R.string.transfer_password) { transfer.password = it }
        if (transfer.short) Words(stringResource(R.string.transfer_short, Libvair.ShortestPassword), Type.small, c.red)
        else Words(stringResource(R.string.transfer_keep), Type.small, c.accent)
        Do(R.string.transfer_save, transfer.busy, !transfer.short) { actions.saveFile() }
        QuietButton(stringResource(R.string.transfer_copy), c.text, Modifier.fillMaxWidth()) { actions.copy { transfer.password.trim() } }
    }
    Group(R.string.transfer_from)
    Column(Modifier.padding(16.dp, 0.dp, 16.dp, 10.dp), Arrangement.spacedBy(12.dp)) {
        Words(stringResource(R.string.transfer_from_text), Type.body, c.text)
        QuietButton(stringResource(R.string.transfer_choose), c.text, Modifier.fillMaxWidth()) { if (!transfer.busy) actions.openFile() }
    }
}

/** What is in the file that came: nothing of it is taken before the user has seen it. */
@Composable
fun ColumnScope.Brought(model: Model) {
    val transfer = model.transfer
    val inside = transfer.inside
    if (inside == null) {
        Column(Modifier.padding(16.dp, 16.dp), Arrangement.spacedBy(12.dp)) {
            Words(stringResource(R.string.brought_password), Type.body, colors.text)
            Password(transfer.typed, R.string.transfer_password) { transfer.typed = it }
            Do(R.string.brought_open, transfer.busy, transfer.typed.isNotBlank()) { transfer.open() }
        }
        return
    }
    // In a Vair that is used already other settings are not to come by the way.
    val fresh = remember { model.lists?.all { it.own && it.servers.isEmpty() } == true }
    var lists by remember { mutableStateOf(true) }
    var settings by remember { mutableStateOf(fresh) }
    Words(stringResource(R.string.brought_made, moment(inside.made)), Type.small, colors.dim, Modifier.padding(16.dp, 16.dp, 16.dp, 8.dp))
    ActionRow(stringResource(R.string.brought_lists), counted(inside), role = Role.Checkbox, start = { Tick(lists) }) { lists = !lists }
    ActionRow(stringResource(R.string.brought_settings), stringResource(R.string.brought_settings_about), role = Role.Checkbox, start = { Tick(settings) }) {
        settings = !settings
    }
    Told(inside.settings)
    Do(R.string.brought_take, transfer.busy, lists || settings, Modifier.padding(16.dp, 14.dp)) { transfer.take(lists, settings) }
}

@Composable
private fun counted(inside: Packed) =
    stringResource(R.string.brought_servers, inside.servers, inside.newServers) + "\n" +
        stringResource(R.string.brought_subscriptions, inside.subscriptions, inside.newSubscriptions) + "\n" + stringResource(R.string.brought_lists_about)

/** The settings of the file that matter the most; what lets something past the VPN stands out. */
@Composable
private fun Told(settings: VpnSettings) {
    @Composable
    fun fact(name: Int, value: String, past: Boolean) = Fact(stringResource(name), value, if (past) colors.accent else colors.text)
    fact(R.string.routing, stringResource(modeName(settings.mode)), settings.mode != VpnSettings.EVERYTHING)
    if (settings.direct.isNotEmpty()) fact(R.string.leaks_settings_sites, settings.direct.size.toString(), true)
    fact(R.string.apps, appsState(settings), if (settings.onlyChosen) settings.chosen.isNotEmpty() else settings.apps.isNotEmpty())
    fact(R.string.dns, tunnelDnsName(settings.tunnelDns), false)
    fact(R.string.ipv6, stringResource(ipv6Name(settings.ipv6).first), settings.ipv6 == VpnSettings.IPV6_DIRECT)
}

@Composable
private fun Do(name: Int, busy: Boolean, ready: Boolean, modifier: Modifier = Modifier, what: () -> Unit) {
    val can = ready && !busy
    Button(
        stringResource(if (busy) R.string.wait else name), if (can) Gold else colors.panel, if (can) OnGold else colors.dim, modifier.fillMaxWidth(), can, what,
    )
}

/** It is seen as it is typed: it has to be right, and to be copied to another phone by hand. */
@Composable
private fun Password(now: String, name: Int, change: (String) -> Unit) {
    var typed by remember { mutableStateOf(TextFieldValue(now, TextRange(now.length))) }
    Field(
        typed, { typed = it; change(it.text) }, stringResource(name),
        // A keyboard is asked not to learn it.
        keys = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password, imeAction = ImeAction.Done),
    )
}
