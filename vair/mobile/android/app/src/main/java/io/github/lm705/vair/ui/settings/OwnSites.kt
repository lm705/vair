package io.github.lm705.vair.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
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
import io.github.lm705.vair.ui.parts.Icon
import io.github.lm705.vair.ui.parts.IconButton
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors

private val about = mapOf(
    Sites.BLOCK to R.string.sites_block_text, Sites.DIRECT to R.string.sites_direct_text, Sites.PROXY to R.string.sites_proxy_text,
)

/** One of the user's lists of sites. A text of several lines is several sites. */
@Composable
fun OwnSites(sites: Sites, settings: VpnSettings, model: Model) {
    val c = colors
    val context = LocalContext.current
    val list = settings.of(sites)
    var typed by remember { mutableStateOf(TextFieldValue()) }
    var wrong by remember { mutableStateOf("") }
    fun add() {
        val (good, bad) = check(typed.text.lines().map { it.trim() }.filter { it.isNotEmpty() })
        if (good.isNotEmpty()) model.set { with(sites, (of(sites) + good).distinct()) }
        // What was not taken stays to be corrected.
        typed = TextFieldValue(bad.joinToString("\n") { it.first })
        wrong = bad.joinToString("\n") { (line, why) -> "$line: ${Reasons.text(context, why)}" }
    }
    LazyColumn(Modifier.fillMaxSize().navigationBarsPadding()) {
        item("field") {
            Column(Modifier.padding(16.dp, 14.dp), Arrangement.spacedBy(10.dp)) {
                Words(stringResource(about.getValue(sites)), Type.small, c.dim)
                Field(
                    typed, { typed = it; wrong = "" }, "example.com", lines = 2,
                    keys = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Default),
                    actions = KeyboardActions { add() },
                )
                if (wrong.isNotEmpty()) Words(wrong, Type.small, c.red)
                Button(stringResource(R.string.add_button), Gold, OnGold, Modifier.fillMaxWidth()) { add() }
                Words(stringResource(R.string.sites_how), Type.small, c.dim)
            }
        }
        items(list, { it }) { site ->
            Row(Modifier.fillMaxWidth().heightIn(min = 46.dp).padding(start = 16.dp, end = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                Words(site, Type.body, c.text, Modifier.weight(1f))
                IconButton(Icon.CROSS, stringResource(R.string.remove, site)) { model.set { with(sites, of(sites) - site) } }
            }
        }
    }
}

/** The lines the library takes, as it writes them, and the others with what is wrong with them. */
private fun check(lines: List<String>): Pair<List<String>, List<Pair<String, String>>> {
    val good = mutableListOf<String>()
    val bad = mutableListOf<Pair<String, String>>()
    for (line in lines) {
        try {
            good += Libvair.checkSite(line)
        } catch (e: Exception) {
            bad += line to e.message.orEmpty()
        }
    }
    return good to bad
}
