package io.github.lm705.vair.ui.scan

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.google.zxing.WriterException
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.google.zxing.qrcode.encoder.ByteMatrix
import com.google.zxing.qrcode.encoder.Encoder
import io.github.lm705.vair.R
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors
import kotlin.math.floor

/** A text as a QR code: black on white in either theme, or some programs do not read it. */
@Composable
fun ShownCode(text: String) {
    val code = remember(text) { encode(text) }
    if (code == null) {
        Words(stringResource(R.string.code_too_long), Type.body, colors.red, Modifier.padding(16.dp, 8.dp))
        return
    }
    val says = stringResource(R.string.show_code)
    Box(Modifier.fillMaxWidth().padding(16.dp, 8.dp), Alignment.Center) {
        Canvas(
            Modifier.widthIn(max = 320.dp).fillMaxWidth().aspectRatio(1f).background(Color.White, RoundedCornerShape(12.dp))
                .semantics { contentDescription = says },
        ) {
            // Whole pixels, or there would be thin lines between the squares; and four squares of nothing around.
            val square = floor(size.width / (code.width + 8)).coerceAtLeast(1f)
            val from = floor((size.width - square * code.width) / 2)
            for (y in 0 until code.height) for (x in 0 until code.width) {
                if (code.get(x, y).toInt() == 1) drawRect(Color.Black, Offset(from + x * square, from + y * square), Size(square, square))
            }
        }
    }
}

/** Null for a text that is longer than a code can hold. */
private fun encode(text: String): ByteMatrix? = try {
    Encoder.encode(text, ErrorCorrectionLevel.L).matrix
} catch (_: WriterException) {
    null
}
