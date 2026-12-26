package io.github.lm705.vair.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.ContentTransform
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.ui.home.ConnectionBeside
import io.github.lm705.vair.ui.home.ConnectionSheet
import io.github.lm705.vair.ui.home.Home
import io.github.lm705.vair.ui.home.Overs
import io.github.lm705.vair.ui.parts.Glide
import io.github.lm705.vair.ui.parts.isWide
import io.github.lm705.vair.ui.scan.Scan
import io.github.lm705.vair.ui.settings.Page
import io.github.lm705.vair.ui.theme.VairTheme
import io.github.lm705.vair.ui.theme.colors

/** The whole window. A wide one has the connection beside the servers and the settings, another one a panel below them. */
@Composable
fun App(model: Model, actions: Actions, dark: Boolean) = VairTheme(dark) {
    // On its side a phone has its camera, and sometimes its buttons, at one of these edges.
    BoxWithConstraints(Modifier.fillMaxSize().background(colors.back).windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal))) {
        val wide = isWide(maxWidth, maxHeight)
        Row {
            Box(Modifier.weight(1f)) {
                Home(model, actions, wide)
                if (wide) Pages(model, actions)
            }
            if (wide) ConnectionBeside(model, actions, Modifier.statusBarsPadding().navigationBarsPadding().padding(8.dp).width(372.dp))
        }
        if (!wide) ConnectionSheet(model, actions)
        Overs(model, actions)
        if (!wide) Pages(model, actions)
    }
    if (model.scanning) Scan(model::offer) { model.scanning = false }
}

/** The screens of the settings come from the right, over the main one. */
@Composable
private fun Pages(model: Model, actions: Actions) {
    val kept = rememberSaveableStateHolder()
    AnimatedContent(
        model.screens.toList(), Modifier.clipToBounds(),
        transitionSpec = {
            if (targetState.size > initialState.size) {
                ContentTransform(slideInHorizontally(tween(300, easing = Glide)) { it }, ExitTransition.KeepUntilTransitionsFinished, 1f)
            } else {
                ContentTransform(EnterTransition.None, slideOutHorizontally(tween(300, easing = Glide)) { it }, -1f)
            }
        },
        contentKey = { it.size to it.lastOrNull() },
        label = "screens",
    ) { screens ->
        val screen = screens.lastOrNull() ?: return@AnimatedContent
        val place = "${screens.size} $screen"
        // Whoever comes back to a screen finds it scrolled as it was left; one that was closed begins anew.
        kept.SaveableStateProvider(place) { Page(screen, model, actions) }
        DisposableEffect(place) { onDispose { if (model.screens.size < screens.size) kept.removeState(place) } }
    }
    BackHandler(model.screens.isNotEmpty()) { model.back() }
}
