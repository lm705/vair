package io.github.lm705.vair.ui.settings

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.VpnSettings
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.ActionRow
import io.github.lm705.vair.ui.parts.Tick

private class Mode(val id: String, val name: Int, val about: Int, val explained: Int)

private val modes = listOf(
    Mode(VpnSettings.EVERYTHING, R.string.mode_all, R.string.by_default, R.string.mode_all_text),
    Mode(VpnSettings.COUNTRIES, R.string.mode_countries, R.string.mode_countries_about, R.string.mode_countries_text),
    Mode(VpnSettings.BLOCKED_RU, R.string.mode_ru, R.string.mode_rest_direct, R.string.mode_ru_text),
    Mode(VpnSettings.BLOCKED_CN, R.string.mode_cn, R.string.mode_rest_direct, R.string.mode_cn_text),
    Mode(VpnSettings.SELECTED, R.string.mode_selected, R.string.mode_rest_direct, R.string.mode_selected_text),
)

fun modeName(id: String) = (modes.find { it.id == id } ?: modes[0]).name

private val countries = listOf("ru" to R.string.russia, "cn" to R.string.china, "ir" to R.string.iran, "kz" to R.string.kazakhstan)

private val aboutModes = Explanation(R.string.mode, R.string.mode_text, R.string.mode_all, *modes.map { it.name to it.explained }.toTypedArray())

private val aboutSites = Explanation(
    R.string.own_sites, R.string.own_sites_text, null,
    R.string.sites_block to R.string.sites_block_text,
    R.string.sites_direct to R.string.sites_direct_text,
    R.string.sites_proxy to R.string.sites_proxy_text,
)

@Composable
fun ColumnScope.Routing(settings: VpnSettings, model: Model, explain: (Explanation) -> Unit) {
    Group(R.string.mode, aboutModes, explain)
    for (mode in modes) {
        Option(stringResource(mode.name), stringResource(mode.about), settings.mode == mode.id) {
            // The first choice of the mode has something to go by; the desktop begins with the same country.
            model.set { copy(mode = mode.id, countries = if (mode.id == VpnSettings.COUNTRIES) countries.ifEmpty { listOf("ru") } else countries) }
        }
        if (mode.id != VpnSettings.COUNTRIES || settings.mode != mode.id) continue
        for ((code, name) in countries) {
            val on = code in settings.countries
            ActionRow(stringResource(name), role = Role.Checkbox, start = { Spacer(Modifier.width(18.dp)); Tick(on) }) {
                model.set { copy(countries = if (on) countries - code else countries + code) }
            }
        }
    }
    Group(R.string.own_sites, aboutSites, explain)
    for (sites in listOf(Sites.BLOCK, Sites.DIRECT, Sites.PROXY)) {
        val count = settings.of(sites).size
        Leads(null, stringResource(sites.title), if (count == 0) stringResource(R.string.empty) else count.toString()) {
            model.screens.add(Screen.OwnSites(sites))
        }
    }
}

fun VpnSettings.of(sites: Sites) = when (sites) {
    Sites.BLOCK -> block
    Sites.DIRECT -> direct
    Sites.PROXY -> proxy
}

fun VpnSettings.with(sites: Sites, list: List<String>) = when (sites) {
    Sites.BLOCK -> copy(block = list)
    Sites.DIRECT -> copy(direct = list)
    Sites.PROXY -> copy(proxy = list)
}
