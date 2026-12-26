package io.github.lm705.vair.ui.parts

import androidx.activity.compose.BackHandler
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.gestures.draggable
import androidx.compose.foundation.gestures.rememberDraggableState
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.nestedscroll.NestedScrollConnection
import androidx.compose.ui.input.nestedscroll.NestedScrollSource
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Velocity
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

val Glide = CubicBezierEasing(0.3f, 0.7f, 0.2f, 1f)

/**
 * What comes up from below while there is something to show, and goes down by a swipe, the back key, or a press
 * beside it. What it shows stays the same while it goes.
 */
@Composable
fun <T : Any> Sheet(
    what: T?,
    close: () -> Unit,
    closeSays: String,
    fill: (T) -> Color,
    ink: (T) -> Color,
    whole: Boolean = false,
    content: @Composable ColumnScope.(T) -> Unit,
) {
    var last by remember { mutableStateOf(what) }
    if (what != null) last = what
    val shown = last ?: return
    val out = remember { Animatable(0f) } // 0 is down, 1 is up
    var height by remember { mutableIntStateOf(1) }
    val scope = rememberCoroutineScope()
    val open = what != null

    suspend fun settle() = out.animateTo(if (open) 1f else 0f, tween(380, easing = Glide))
    fun drag(by: Float) = scope.launch { out.snapTo((out.value - by / height).coerceIn(0f, 1f)) }
    fun release(speed: Float) {
        if (speed > 900 || speed > -900 && out.value < 0.7f) close() else scope.launch { settle() }
    }
    LaunchedEffect(open) {
        settle()
        if (!open) last = null
    }
    BackHandler(open, close)

    // The sheet goes down when what is in it cannot be scrolled any further.
    val follow = remember(height, close) {
        object : NestedScrollConnection {
            override fun onPreScroll(available: Offset, source: NestedScrollSource): Offset {
                if (out.value >= 1f || available.y >= 0) return Offset.Zero
                drag(available.y)
                return available
            }

            override fun onPostScroll(consumed: Offset, available: Offset, source: NestedScrollSource): Offset {
                if (source != NestedScrollSource.UserInput || available.y <= 0) return Offset.Zero
                drag(available.y)
                return available
            }

            override suspend fun onPreFling(available: Velocity): Velocity {
                if (out.value >= 1f) return Velocity.Zero
                release(available.y)
                return available
            }
        }
    }

    Box(Modifier.fillMaxSize(), Alignment.BottomCenter) {
        Box(
            Modifier.fillMaxSize().graphicsLayer { alpha = out.value * 0.5f }.background(Color.Black)
                .clickable(remember { MutableInteractionSource() }, null, enabled = open, onClick = close),
        )
        Column(
            Modifier.widthIn(max = Readable).fillMaxWidth().statusBarsPadding().then(if (whole) Modifier.fillMaxSize() else Modifier.imePadding())
                .onSizeChanged { height = it.height.coerceAtLeast(1) }
                .graphicsLayer { translationY = (1 - out.value) * height }
                .clip(RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp))
                .background(fill(shown))
                .draggable(rememberDraggableState { drag(it) }, Orientation.Vertical, onDragStopped = { release(it) })
                .nestedScroll(follow),
        ) {
            Box(
                Modifier.fillMaxWidth().height(36.dp).clickable(onClick = close).semantics { contentDescription = closeSays },
                Alignment.Center,
            ) { Icon(Icon.DOWN, ink(shown)) }
            // One of the whole height lays its content out itself.
            Column((if (whole) Modifier else Modifier.verticalScroll(rememberScrollState())).navigationBarsPadding()) { content(shown) }
        }
    }
}
