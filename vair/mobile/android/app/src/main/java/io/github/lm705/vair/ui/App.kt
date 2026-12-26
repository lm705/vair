package io.github.lm705.vair.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.ContentTransform
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import io.github.lm705.vair.ui.home.ConnectionSheet
import io.github.lm705.vair.ui.home.Home
import io.github.lm705.vair.ui.home.Overs
import io.github.lm705.vair.ui.parts.Glide
import io.github.lm705.vair.ui.scan.Scan
import io.github.lm705.vair.ui.settings.Page
import io.github.lm705.vair.ui.theme.VairTheme

/** The whole window. The screens of the settings come from the right, over the main one. */
@Composable
fun App(model: Model, actions: Actions, dark: Boolean) = VairTheme(dark) {
    Box(Modifier.fillMaxSize()) {
        Home(model, actions)
        ConnectionSheet(model, actions)
        Overs(model, actions)
        AnimatedContent(
            model.screens.toList(),
            transitionSpec = {
                if (targetState.size > initialState.size) {
                    ContentTransform(slideInHorizontally(tween(300, easing = Glide)) { it }, ExitTransition.KeepUntilTransitionsFinished, 1f)
                } else {
                    ContentTransform(EnterTransition.None, slideOutHorizontally(tween(300, easing = Glide)) { it }, -1f)
                }
            },
            contentKey = { it.size to it.lastOrNull() },
            label = "screens",
        ) { screens -> screens.lastOrNull()?.let { Page(it, model, actions) } }
        if (model.scanning) Scan(model::offer) { model.scanning = false }
        BackHandler(model.screens.isNotEmpty()) { model.back() }
    }
}
