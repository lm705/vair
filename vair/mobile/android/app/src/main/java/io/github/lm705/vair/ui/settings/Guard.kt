package io.github.lm705.vair.ui.settings

import android.os.Build
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.Button
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors
import io.github.lm705.vair.vpn.Phase
import io.github.lm705.vair.vpn.Status

fun guardState(status: Status) = when {
    status.lockdown == true -> R.string.guard_on
    status.lockdown == false -> R.string.guard_off
    status.phase == Phase.OFF && Build.VERSION.SDK_INT >= 29 -> R.string.guard_later
    else -> R.string.guard_unknown
}

/** What Android itself can do for the VPN, and only the user can switch on. */
@Composable
fun ColumnScope.Guard(model: Model, actions: Actions) {
    val c = colors
    val state = model.status.lockdown
    Column(Modifier.padding(16.dp, 16.dp), Arrangement.spacedBy(14.dp)) {
        Words(
            stringResource(guardState(model.status)), Type.title,
            when (state) {
                true -> c.green
                false -> c.red
                null -> c.text
            },
        )
        Words(stringResource(if (state == true) R.string.lockdown_on else R.string.lockdown_off), Type.body, c.text)
        Words(stringResource(R.string.lockdown_apps), Type.body, c.text)
        Words(stringResource(R.string.comeback_text), Type.body, c.text)
        Button(stringResource(R.string.vpn_settings), Gold, OnGold, Modifier.fillMaxWidth()) { actions.vpnSettings() }
        if (model.autostart == false) {
            Words(stringResource(R.string.autostart_off), Type.title, c.red, Modifier.padding(top = 14.dp))
            Words(stringResource(R.string.autostart_text), Type.body, c.text)
            Button(stringResource(R.string.autostart_open), Gold, OnGold, Modifier.fillMaxWidth()) { actions.autostart() }
        }
    }
}
