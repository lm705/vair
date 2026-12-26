package io.github.lm705.vair.ui.settings

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import io.github.lm705.vair.R
import io.github.lm705.vair.data.VpnSettings
import io.github.lm705.vair.ui.Model

private val ipv6 = listOf(
    Triple(VpnSettings.IPV6_BLOCKED, R.string.ipv6_blocked, R.string.by_default),
    Triple(VpnSettings.IPV6_TUNNEL, R.string.ipv6_tunnel, R.string.ipv6_tunnel_about),
    Triple(VpnSettings.IPV6_DIRECT, R.string.ipv6_direct, R.string.ipv6_direct_about),
)

/** What the choice is called in its own list, and in the list of the settings. */
fun ipv6Name(id: String) = when (id) {
    VpnSettings.IPV6_TUNNEL -> R.string.ipv6_tunnel to R.string.ipv6_is_tunnel
    VpnSettings.IPV6_DIRECT -> R.string.ipv6_direct to R.string.ipv6_is_direct
    else -> R.string.ipv6_blocked to R.string.ipv6_is_blocked
}

private val aboutIpv6 = Explanation(
    R.string.ipv6, R.string.ipv6_text, R.string.ipv6_blocked,
    R.string.ipv6_blocked to R.string.ipv6_blocked_text,
    R.string.ipv6_tunnel to R.string.ipv6_tunnel_text,
    R.string.ipv6_direct to R.string.ipv6_direct_text,
)

private val aboutLan = Explanation(
    R.string.lan, R.string.lan_text, R.string.disabled,
    R.string.enabled to R.string.lan_closed_text, R.string.disabled to R.string.lan_open_text,
)

@Composable
fun ColumnScope.Network(settings: VpnSettings, model: Model, explain: (Explanation) -> Unit) {
    Group(R.string.ipv6, aboutIpv6, explain)
    for ((id, name, about) in ipv6) {
        Option(stringResource(name), stringResource(about), settings.ipv6 == id) { model.set { copy(ipv6 = id) } }
    }
    Group(R.string.lan, aboutLan, explain)
    Switch(stringResource(R.string.lan_close), "", settings.closeLan) { model.set { copy(closeLan = it) } }
}
