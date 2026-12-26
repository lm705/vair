package io.github.lm705.vair.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Reasons
import io.github.lm705.vair.data.VpnSettings
import io.github.lm705.vair.libvair.Libvair
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.Button
import io.github.lm705.vair.ui.parts.Field
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors

/** A server one can choose by name: the address the library keeps, and what it leaves out of its answers. */
private class DnsServer(val address: String, val name: String, val about: Int)

/** The desktop's. The names of these are looked up inside the tunnel. */
private val tunnelServers = listOf(
    DnsServer("https://1.1.1.1/dns-query", "Cloudflare", R.string.dns_plain),
    DnsServer("https://dns.google/dns-query", "Google", R.string.dns_plain),
    DnsServer("https://dns.quad9.net/dns-query", "Quad9", R.string.dns_malware),
    DnsServer("https://dns.adguard-dns.com/dns-query", "AdGuard", R.string.dns_ads),
    DnsServer("https://family.adguard-dns.com/dns-query", "AdGuard Family", R.string.dns_family),
)

/** By address only: there is nobody to ask for a name before them. */
private val directServers = listOf(
    DnsServer("https://9.9.9.9/dns-query", "Quad9", R.string.dns_malware_default),
    DnsServer("https://1.1.1.1/dns-query", "Cloudflare", R.string.dns_plain),
    DnsServer("https://8.8.8.8/dns-query", "Google", R.string.dns_plain),
    DnsServer("https://94.140.14.14/dns-query", "AdGuard", R.string.dns_ads),
)

/** Who looks up the names of what goes through the VPN. */
@Composable
fun tunnelDnsName(address: String) = when (address) {
    VpnSettings.DNS_AUTO -> stringResource(R.string.dns_auto)
    else -> stringResource(R.string.dns_through, tunnelServers.find { it.address == address }?.name ?: address)
}

private val aboutTunnel = Explanation(
    R.string.dns_tunnel, R.string.dns_tunnel_text, R.string.dns_auto,
    R.string.dns_auto to R.string.dns_auto_text, R.string.dns_chosen to R.string.dns_chosen_text,
)
private val aboutDirect = Explanation(
    R.string.dns_direct, R.string.dns_direct_text, null,
    R.string.dns_named to R.string.dns_named_text, R.string.dns_network to R.string.dns_network_text,
)

/** The choice that is not a server of the list: the VPN server itself, or the network's. */
private class Special(val id: String, val name: Int, val about: Int)

@Composable
fun ColumnScope.Dns(settings: VpnSettings, model: Model, explain: (Explanation) -> Unit) {
    Group(R.string.dns_tunnel, aboutTunnel, explain)
    val auto = Special(VpnSettings.DNS_AUTO, R.string.dns_auto, R.string.dns_auto_about)
    Servers(settings.tunnelDns, listOf(auto), tunnelServers, emptyList(), "https://…/dns-query, tls://…, 192.0.2.1", Libvair::checkTunnelDNS) { model.set { copy(tunnelDns = it) } }
    Group(R.string.dns_direct, aboutDirect, explain)
    val network = Special(VpnSettings.DNS_OF_NETWORK, R.string.dns_network, R.string.dns_network_about)
    Servers(settings.directDns, emptyList(), directServers, listOf(network), "https://192.0.2.1/dns-query", Libvair::checkDirectDNS) { model.set { copy(directDns = it) } }
}

@Composable
private fun Servers(
    now: String, first: List<Special>, servers: List<DnsServer>, last: List<Special>, hint: String, check: (String) -> String, choose: (String) -> Unit,
) {
    val context = LocalContext.current
    val known = (first + last).any { it.id == now } || servers.any { it.address == now }
    var own by remember { mutableStateOf(!known) }
    var asked by remember { mutableStateOf(false) }
    val option = @Composable { id: String, name: String, about: String ->
        Option(name, about, !own && id == now) { own = false; choose(id) }
    }
    for (it in first) option(it.id, stringResource(it.name), stringResource(it.about))
    for (it in servers) option(it.address, it.name, stringResource(it.about))
    for (it in last) option(it.id, stringResource(it.name), stringResource(it.about))
    Option(stringResource(R.string.dns_own), if (known) stringResource(R.string.dns_own_about) else now, own) { own = true; asked = true }
    if (!own) return
    var typed by remember { mutableStateOf(TextFieldValue(if (known) "" else now)) }
    var wrong by remember { mutableStateOf("") }
    fun take() {
        try {
            choose(check(typed.text.trim()))
            wrong = ""
        } catch (e: Exception) {
            wrong = Reasons.text(context, e.message.orEmpty())
        }
    }
    val place = remember { BringIntoViewRequester() }
    val focus = remember { FocusRequester() }
    LaunchedEffect(asked) { if (asked) focus.requestFocus() }
    LaunchedEffect(asked, wrong, WindowInsets.ime.getBottom(LocalDensity.current)) { if (asked) place.bringIntoView() }
    Column(Modifier.bringIntoViewRequester(place).padding(16.dp, 4.dp, 16.dp, 8.dp), Arrangement.spacedBy(10.dp)) {
        Field(
            typed, { typed = it; wrong = "" }, hint, Modifier.focusRequester(focus),
            keys = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
            actions = KeyboardActions { take() },
        )
        if (wrong.isNotEmpty()) Words(wrong, Type.small, colors.red)
        Button(stringResource(R.string.save), Gold, OnGold, Modifier.fillMaxWidth()) { take() }
    }
}
