package io.github.lm705.vair.ui.scan

import android.annotation.SuppressLint
import android.util.Size
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.AndroidExternalSurface
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.RoundRect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import io.github.lm705.vair.R
import io.github.lm705.vair.ui.parts.Icon
import io.github.lm705.vair.ui.parts.IconButton
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.vpn.EventLog
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.max
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

/** The camera over the whole window. A code is looked for in all of the picture; the frame only says how near to come. */
@Composable
fun Scan(found: (String) -> Unit, close: () -> Unit) {
    BackHandler(onBack = close)
    val context = LocalContext.current
    var failed by remember { mutableStateOf(false) }
    val fail = { e: Exception ->
        EventLog.add("error the camera: ${e.message}")
        failed = true
    }
    val camera = remember {
        try {
            Camera.of(context)
        } catch (e: Exception) { // each maker's cameras fail in ways of their own
            fail(e)
            null
        }
    }
    Box(Modifier.fillMaxSize().background(Color.Black).pointerInput(Unit) {}) {
        if (camera != null && !failed) {
            Seen(camera, found, fail)
            Frame()
        }
        Row(Modifier.fillMaxWidth().statusBarsPadding().heightIn(min = 50.dp).padding(end = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            IconButton(Icon.BACK, stringResource(R.string.back), Color.White, click = close)
            Words(stringResource(R.string.scan), Type.title, Color.White, Modifier.weight(1f).padding(start = 4.dp), lines = 1)
        }
        Words(
            stringResource(if (failed) R.string.scan_failed else R.string.scan_hint), Type.body.copy(textAlign = TextAlign.Center), Color.White,
            Modifier.align(if (failed) Alignment.Center else Alignment.BottomCenter).navigationBarsPadding().padding(32.dp, 40.dp),
        )
    }
}

/** What the camera sees, over all of the window: what does not fit is beyond its edges. */
@SuppressLint("MissingPermission") // it is asked for before this is shown (MainActivity.scan)
@Composable
private fun Seen(camera: Camera, found: (String) -> Unit, fail: (Exception) -> Unit) {
    val main = rememberCoroutineScope()
    val window = LocalLifecycleOwner.current
    val once = remember { AtomicBoolean() }
    val quarters = LocalView.current.display?.rotation ?: 0
    BoxWithConstraints(Modifier.fillMaxSize(), Alignment.Center) {
        val upright = camera.size.let { if ((camera.turned / 90 + quarters) % 2 == 0) it else Size(it.height, it.width) }
        val by = max(constraints.maxWidth / upright.width.toFloat(), constraints.maxHeight / upright.height.toFloat())
        val (width, height) = with(LocalDensity.current) { (upright.width * by).toDp() to (upright.height * by).toDp() }
        AndroidExternalSurface(Modifier.requiredSize(width, height), surfaceSize = IntSize(camera.size.width, camera.size.height)) {
            onSurface { surface, _, _ ->
                var inverted = false
                try {
                    // Android stops a window a second after it is left; the camera does not wait for that.
                    window.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                        camera.watch(surface) { picture ->
                            // A code light on dark is looked for in every second picture.
                            val text = QrCode.read(if (inverted) picture.invert() else picture)
                            inverted = !inverted
                            if (text != null && once.compareAndSet(false, true)) main.launch { found(text) }
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    fail(e)
                }
            }
        }
    }
}

@Composable
private fun Frame() = Canvas(Modifier.fillMaxSize()) {
    val side = minOf(size.minDimension * 0.7f, 320.dp.toPx())
    val corner = CornerRadius(24.dp.toPx())
    val frame = RoundRect(Rect(Offset((size.width - side) / 2, (size.height - side) / 2), androidx.compose.ui.geometry.Size(side, side)), corner)
    drawPath(
        Path().apply {
            addRect(Rect(Offset.Zero, size))
            addRoundRect(frame)
            fillType = PathFillType.EvenOdd
        },
        Color.Black.copy(alpha = 0.55f),
    )
    drawPath(Path().apply { addRoundRect(frame) }, Gold, style = Stroke(2.dp.toPx()))
}
