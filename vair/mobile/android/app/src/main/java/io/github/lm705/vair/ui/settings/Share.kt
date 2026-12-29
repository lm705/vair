package io.github.lm705.vair.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameMillis
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Reasons
import io.github.lm705.vair.data.Sharing
import io.github.lm705.vair.data.VpnSettings
import io.github.lm705.vair.ui.Actions
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.ActionRow
import io.github.lm705.vair.ui.parts.Button
import io.github.lm705.vair.ui.parts.Fact
import io.github.lm705.vair.ui.parts.Field
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.scan.ShownCode
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors
import io.github.lm705.vair.vpn.Phase
import kotlinx.coroutines.delay

private val aboutShare = Explanation(
    R.string.share_others, R.string.share_text, R.string.disabled,
    R.string.enabled to R.string.share_on_text, R.string.disabled to R.string.share_off_text,
)

private val aboutPassword = Explanation(
    R.string.share_password, R.string.share_password_text, R.string.enabled,
    R.string.enabled to R.string.share_password_on_text, R.string.disabled to R.string.share_password_off_text,
)

/** The VPN of the phone for the other devices of its network. */
@Composable
fun ColumnScope.Share(settings: VpnSettings, model: Model, actions: Actions, explain: (Explanation) -> Unit) {
    val share = settings.share
    fun set(change: VpnSettings.Share.() -> VpnSettings.Share) = model.set { copy(share = this.share.change()) }
    // The addresses come and go with the networks.
    LaunchedEffect(Unit) {
        while (true) {
            withFrameMillis { }
            model.readConnection()
            delay(2000)
        }
    }
    Group(R.string.share_others, aboutShare, explain)
    Switch(stringResource(R.string.share_switch), stringResource(R.string.share_switch_about), share.on) { set { copy(on = it) } }
    val now = model.connection.sharing
    if (!share.on && now == null) return
    if (model.status.phase != Phase.OFF && model.connection.outdated) {
        Column(Modifier.padding(16.dp, 8.dp), Arrangement.spacedBy(10.dp)) {
            Words(stringResource(R.string.outdated), Type.body, colors.text)
            Button(stringResource(R.string.connect_again), Gold, OnGold, Modifier.fillMaxWidth()) { actions.connect() }
        }
    }
    if (now != null) Where(now) else Words(stringResource(R.string.share_when), Type.body, colors.text, Modifier.padding(16.dp, 8.dp))
    if (!share.on) return
    Group(R.string.share_password, aboutPassword, explain)
    Switch(stringResource(R.string.share_ask), "", !share.open) { set { copy(open = !it) } }
    if (!share.open) ActionRow(stringResource(R.string.share_new_password), stringResource(R.string.share_new_password_about)) { set { copy(pass = "") } }
    Group(R.string.share_port)
    Port(share.port) { set { copy(port = it) } }
}

/** What to enter in the other device, or to show to its camera. */
@Composable
private fun Where(now: Sharing) {
    if (now.problem.isNotEmpty()) Words(Reasons.text(LocalContext.current, now.problem), Type.body, colors.red, Modifier.padding(16.dp, 8.dp))
    if (now.addresses.isEmpty()) {
        if (now.problem.isEmpty()) Words(stringResource(R.string.share_nowhere), Type.body, colors.text, Modifier.padding(16.dp, 8.dp))
        return
    }
    Fact(stringResource(R.string.share_kind), "HTTP, SOCKS5")
    Fact(stringResource(R.string.share_address), now.addresses.joinToString("\n"))
    Fact(stringResource(R.string.share_port), now.port.toString())
    if (now.user.isNotEmpty()) {
        Fact(stringResource(R.string.share_user), now.user)
        Fact(stringResource(R.string.share_password), now.pass)
    }
    val who = if (now.user.isEmpty()) "" else "${now.user}:${now.pass}@"
    ShownCode("socks5://$who${now.addresses.first()}:${now.port}#Vair")
    Words(stringResource(R.string.share_how), Type.small, colors.dim, Modifier.padding(16.dp, 4.dp))
}

@Composable
private fun Port(now: Int, choose: (Int) -> Unit) {
    var typed by remember(now) { mutableStateOf(TextFieldValue(now.toString())) }
    var wrong by remember { mutableStateOf(false) }
    fun take() {
        val port = typed.text.trim().toIntOrNull()
        wrong = port == null || port !in 1024..65535
        if (port != null && !wrong) choose(port)
    }
    Column(Modifier.padding(16.dp, 4.dp, 16.dp, 8.dp), Arrangement.spacedBy(10.dp)) {
        Field(
            typed, { typed = it; wrong = false }, stringResource(R.string.share_port),
            keys = KeyboardOptions(keyboardType = KeyboardType.Number, imeAction = ImeAction.Done), actions = KeyboardActions { take() },
        )
        Words(stringResource(R.string.share_port_about), Type.small, if (wrong) colors.red else colors.dim)
        if (typed.text.trim() != now.toString()) Button(stringResource(R.string.save), Gold, OnGold, Modifier.fillMaxWidth()) { take() }
    }
}
