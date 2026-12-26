package io.github.lm705.vair.ui.settings

import android.content.Context
import android.os.Build
import android.text.format.Formatter
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Used
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.Field
import io.github.lm705.vair.ui.parts.Icon
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Why a connection goes its way (engine/connections.go). */
private val reasons = mapOf(
    "mode" to R.string.used_by_mode, "user" to R.string.used_by_user, "lan" to R.string.used_by_lan,
    "check" to R.string.used_by_check, "rest" to R.string.used_by_rest,
)

/** Who has a connection: an app that can be seen has an icon. */
private class Owner(val name: String, val id: String?)

/** The connections of the apps and of the other devices: where each goes, why, and how much there was. */
@Composable
fun Connections(model: Model) {
    val c = colors
    val context = LocalContext.current
    var all by remember { mutableStateOf<List<Used>?>(null) }
    val owners = remember { mutableStateMapOf<Int, Owner>() }
    var typed by remember { mutableStateOf(TextFieldValue()) }
    LaunchedEffect(Unit) {
        model.watchConnections { now -> all = now }
    }
    LaunchedEffect(all) {
        for (app in all.orEmpty().filter { it.device.isEmpty() }.map { it.app }.distinct()) {
            if (app !in owners) owners[app] = withContext(Dispatchers.IO) { owner(context, app) }
        }
    }
    val find = typed.text.trim().lowercase()
    val shown = all.orEmpty().filter { find in it.host.lowercase() || find in it.device || find in owners[it.app]?.name.orEmpty().lowercase() }
    LazyColumn(Modifier.fillMaxSize().navigationBarsPadding()) {
        item("about") {
            Column(Modifier.padding(16.dp, 14.dp, 16.dp, 8.dp), Arrangement.spacedBy(12.dp)) {
                Words(stringResource(R.string.used_text), Type.small, c.dim)
                if (Build.VERSION.SDK_INT < 29) Words(stringResource(R.string.used_no_apps), Type.small, c.dim)
                Field(typed, { typed = it }, stringResource(R.string.used_find), keys = KeyboardOptions(autoCorrectEnabled = false))
                val open = all.orEmpty().filter { it.ended == 0L }
                Words(stringResource(R.string.used_now, open.size, open.count { it.direct }), Type.small, c.text)
            }
        }
        items(shown, { it.id }) { Row(it, if (it.device.isEmpty()) owners[it.app] else null) }
    }
}

@Composable
private fun Row(it: Used, owner: Owner?) {
    val c = colors
    Row(
        Modifier.fillMaxWidth().alpha(if (it.ended > 0) 0.55f else 1f).heightIn(min = 60.dp).padding(16.dp, 8.dp),
        Arrangement.spacedBy(13.dp), Alignment.CenterVertically,
    ) {
        Box(Modifier.size(34.dp), Alignment.Center) {
            if (owner?.id != null) AppIcon(owner.id) else Icon(if (it.device.isEmpty()) Icon.APPS else Icon.SHARE, c.dim)
        }
        Column(Modifier.weight(1f)) {
            Words(if (':' in it.host) "[${it.host}]:${it.port}" else "${it.host}:${it.port}", Type.body, c.text, lines = 2)
            val who = if (it.device.isEmpty()) owner?.name.orEmpty() else stringResource(R.string.used_device, it.device)
            val way = stringResource(if (it.direct) R.string.app_past else R.string.app_through)
            val why = reasons[it.reason]?.let { why -> stringResource(why) }.orEmpty()
            Words(
                buildAnnotatedString {
                    if (who.isNotEmpty()) append("$who, ")
                    withStyle(SpanStyle(color = if (it.direct) c.orange else c.green)) { append(way) }
                    if (why.isNotEmpty()) append(": $why")
                },
                Type.small, c.dim,
            )
            val traffic = stringResource(
                R.string.used_traffic, Formatter.formatShortFileSize(LocalContext.current, it.down), Formatter.formatShortFileSize(LocalContext.current, it.up),
                it.network.uppercase(),
            )
            Words(if (it.ended > 0) "$traffic, ${stringResource(R.string.used_ended)}" else traffic, Type.small, c.dim)
        }
    }
}

/** Android tells the names only of the apps one can open. */
private fun owner(context: Context, app: Int): Owner {
    val packages = context.packageManager
    for (id in packages.getPackagesForUid(app).orEmpty()) {
        val name = runCatching { packages.getApplicationInfo(id, 0).loadLabel(packages).toString() }.getOrNull() ?: continue
        return Owner(name, id)
    }
    return Owner(context.getString(if (app in 0 until FIRST_APP) R.string.used_android else R.string.used_unknown), null)
}

/** The numbers below are the system's own. */
private const val FIRST_APP = 10000
