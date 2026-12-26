package io.github.lm705.vair.ui.parts

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** The line icons, on a square of 24. */
enum class Icon(val path: String) {
    PLUS("M12 5v14M5 12h14"),
    CROSS("M6 6l12 12M18 6L6 18"),
    FIND("M17 11a6 6 0 1 1-12 0a6 6 0 0 1 12 0M16 16l4 4"),
    SORT("M7 5v14M4 16l3 3l3-3M13 7h7M13 12h5M13 17h3"),
    TUNE("M4 7h10M18.2 7h1.8M4 17h1.8M10.2 17h9.8M18.2 7a2.2 2.2 0 1 1-4.4 0a2.2 2.2 0 0 1 4.4 0M10.2 17a2.2 2.2 0 1 1-4.4 0a2.2 2.2 0 0 1 4.4 0"),
    POWER("M12 3v8M6.3 7a8 8 0 1 0 11.4 0"),
    BACK("M19 12H5M11 6l-6 6l6 6"),
    DOWN("M6 9l6 6l6-6"),
    RIGHT("M9 6l6 6l-6 6"),
    WARN("M12 4L3 19h18zM12 10v4M12 16.7v.01"),
    INFO("M20.5 12a8.5 8.5 0 1 1-17 0a8.5 8.5 0 0 1 17 0M12 11v5M12 8v.01"),
    BOLT("M13 3L5 13.5h6L10 21l9-11h-6z"),
    ROUTE("M5 19h9a4 4 0 0 0 0-8h-4a4 4 0 0 1 0-8h9M16 1l3 2l-3 3"),
    APPS("M5 5h5v5H5zM14 5h5v5h-5zM5 14h5v5H5zM14 14h5v5h-5z"),
    GLOBE("M20.5 12a8.5 8.5 0 1 1-17 0a8.5 8.5 0 0 1 17 0M3.5 12h17M12 3.5c5 5 5 12 0 17M12 3.5c-5 5-5 12 0 17"),
    NET("M12 9V5M12 15v4M6 12H3M21 12h-3M9 9h6v6H9z"),
    SHIELD("M12 3l7 3v5c0 5-3 8-7 10c-4-2-7-5-7-10V6z"),
    SUN("M16 12a4 4 0 1 1-8 0a4 4 0 0 1 8 0M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6L7 7M17 17l1.4 1.4M18.4 5.6L17 7M7 17l-1.4 1.4"),
    TALK("M4 5h16v11H9l-5 4z"),
    LOG("M6 3h12v18H6zM9 8h6M9 12h6M9 16h3"),
    CHECK("M5 12l5 5l9-10"),
    STAR("M12 3.6l2.6 5.3l5.8.8l-4.2 4.1l1 5.8L12 16.9l-5.2 2.7l1-5.8L3.600 9.700l5.8-.8z"),
    SHARE("M12 19v.01M8.500 15.500a5 5 0 0 1 7 0M5.500 12.200a9.500 9.500 0 0 1 13 0M2.500 9a14 14 0 0 1 19 0"),
    LOCK("M6 11h12v9H6zM8.500 11V8a3.500 3.500 0 0 1 7 0v3"),
    FILE("M6 3h8l4 4v14H6zM14 3v4h4M12 17v-6M9.500 13.500L12 11l2.500 2.500"),
    FLOW("M4 8h14M14 4l4 4l-4 4M20 16H6M10 12l-4 4l4 4"),
}

@Composable
fun Icon(icon: Icon, color: Color, modifier: Modifier = Modifier, size: Dp = 22.dp, weight: Float = 1.7f, filled: Boolean = false) {
    val path = remember(icon) { PathParser().parsePathString(icon.path).toPath() }
    Canvas(modifier.size(size)) {
        scale(this.size.width / 24f, pivot = Offset.Zero) {
            if (filled) drawPath(path, color)
            drawPath(path, color, style = Stroke(weight, cap = StrokeCap.Round, join = StrokeJoin.Round))
        }
    }
}
