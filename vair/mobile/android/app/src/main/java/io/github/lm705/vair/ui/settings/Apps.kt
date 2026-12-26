package io.github.lm705.vair.ui.settings

import android.content.Context
import android.content.Intent
import android.graphics.drawable.Drawable
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import io.github.lm705.vair.R
import io.github.lm705.vair.data.VpnSettings
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.ActionRow
import io.github.lm705.vair.ui.parts.Field
import io.github.lm705.vair.ui.parts.Toggle
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors
import java.text.Collator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext

private class App(val id: String, val name: String)

@Composable
fun appsState(settings: VpnSettings) = when {
    settings.onlyChosen && settings.chosen.isNotEmpty() -> stringResource(R.string.apps_only_so_many, settings.chosen.size)
    settings.onlyChosen || settings.apps.isEmpty() -> stringResource(R.string.apps_all)
    else -> stringResource(R.string.apps_past, settings.apps.size)
}

private val aboutApps = Explanation(
    R.string.apps_which, R.string.apps_text, R.string.apps_but,
    R.string.apps_but to R.string.apps_but_text, R.string.apps_only to R.string.apps_only_text,
)

/** The apps that go through the VPN: all of them but the ones switched off here, or only the ones switched on. */
@Composable
fun Apps(settings: VpnSettings, model: Model, explain: (Explanation) -> Unit) {
    val context = LocalContext.current
    val only = settings.onlyChosen
    // Those on the list come first, as they were when the screen was opened: a row must not jump from under the finger.
    val listed = remember(only) { (if (only) settings.chosen else settings.apps).toSet() }
    val apps by produceState<List<App>?>(null, listed) { value = withContext(Dispatchers.IO) { installed(context, listed) } }
    var typed by remember { mutableStateOf(TextFieldValue()) }
    val shown = apps?.filter { typed.text.trim().lowercase() in it.name.lowercase() }.orEmpty()
    LazyColumn(Modifier.fillMaxSize().navigationBarsPadding()) {
        item("which") {
            Column {
                Group(R.string.apps_which, aboutApps, explain)
                Option(stringResource(R.string.apps_but), stringResource(R.string.apps_but_about), !only) { model.set { copy(onlyChosen = false) } }
                Option(stringResource(R.string.apps_only), stringResource(R.string.apps_only_about), only) { model.set { copy(onlyChosen = true) } }
            }
        }
        item("find") {
            Column(Modifier.padding(16.dp, 14.dp, 16.dp, 8.dp), Arrangement.spacedBy(12.dp)) {
                if (only && settings.chosen.isEmpty()) Words(stringResource(R.string.apps_none), Type.body, colors.accent)
                Field(typed, { typed = it }, stringResource(R.string.apps_find), keys = KeyboardOptions(autoCorrectEnabled = false))
            }
        }
        if (apps == null) item("wait") { Words(stringResource(R.string.apps_loading), Type.body, colors.dim, Modifier.padding(16.dp, 8.dp)) }
        items(shown, { it.id }) { app ->
            val through = if (only) app.id in settings.chosen else app.id !in settings.apps
            ActionRow(
                app.name,
                when {
                    only && settings.chosen.isEmpty() -> "" // all of them go through it, as it says above
                    through -> stringResource(R.string.app_through)
                    else -> stringResource(R.string.app_past)
                },
                role = Role.Switch,
                start = { AppIcon(app.id) }, end = { Toggle(through) },
            ) {
                model.set {
                    if (only) copy(chosen = if (through) chosen - app.id else chosen + app.id)
                    else copy(apps = if (through) this.apps + app.id else this.apps - app.id)
                }
            }
        }
    }
}

@Composable
fun AppIcon(id: String) {
    val context = LocalContext.current
    val picture by produceState<ImageBitmap?>(null, id) {
        value = withContext(Dispatchers.IO) { icon(context, id)?.toBitmap(96, 96)?.asImageBitmap() }
    }
    Box(Modifier.size(34.dp)) { picture?.let { Image(it, null, Modifier.fillMaxSize()) } }
}

private fun icon(context: Context, id: String): Drawable? = runCatching { context.packageManager.getApplicationIcon(id) }.getOrNull()

/** Works for other apps in its own name, and is not one to be opened. */
private const val PLAY_SERVICES = "com.google.android.gms"

/** The apps one can open. For these Android asks no permission to see all that is installed. */
private suspend fun installed(context: Context, first: Set<String>): List<App> = coroutineScope {
    val packages = context.packageManager
    val opens = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    val services = runCatching { packages.getApplicationInfo(PLAY_SERVICES, 0) }.getOrNull()
    val found = (packages.queryIntentActivities(opens, 0).map { it.activityInfo.applicationInfo } + listOfNotNull(services))
        .distinctBy { it.packageName }.filter { it.packageName != context.packageName }
        .map { async { App(it.packageName, it.loadLabel(packages).toString()) } }.awaitAll() // each name takes a while to read
    // One that is on the list and cannot be seen can still be taken off it.
    val hidden = (first - found.mapTo(HashSet()) { it.id }).map { App(it, it) }
    val order = Collator.getInstance()
    (found + hidden).sortedWith(compareBy<App> { it.id !in first }.thenComparator { a, b -> order.compare(a.name, b.name) })
}
