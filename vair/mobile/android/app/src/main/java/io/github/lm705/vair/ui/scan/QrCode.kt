package io.github.lm705.vair.ui.scan

import android.content.ContentResolver
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import kotlin.math.max

/** Reads QR codes, here on the phone. */
object QrCode {
    private val hints = mapOf(DecodeHintType.TRY_HARDER to true, DecodeHintType.CHARACTER_SET to "UTF-8")

    /** The text of the code there is in a picture, or null. */
    fun read(picture: LuminanceSource): String? = try {
        QRCodeReader().decode(BinaryBitmap(HybridBinarizer(picture)), hints).text.trim().ifEmpty { null }
    } catch (_: ReaderException) {
        null
    }

    /**
     * The same of a picture in the phone. A small code in a screenshot is found in the whole of it, and one that fills
     * a photo in a smaller copy, without the grain; a program with a dark theme may draw it light on dark.
     */
    fun read(files: ContentResolver, picture: Uri): String? {
        val whole = load(files, picture) ?: return null
        val side = max(whole.width, whole.height)
        return listOf(LARGEST, 1600, 800).filter { it == LARGEST || it < side }.firstNotNullOfOrNull { most ->
            val source = brightness(if (side > most) whole.scaled(most.toFloat() / side) else whole)
            read(source) ?: read(source.invert())
        }
    }

    /** Never larger than twice [LARGEST], or a photo would take all the memory. */
    private fun load(files: ContentResolver, picture: Uri): Bitmap? {
        val size = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        files.openInputStream(picture)?.use { BitmapFactory.decodeStream(it, null, size) }
        val options = BitmapFactory.Options()
        while (max(size.outWidth, size.outHeight) / options.inSampleSize.coerceAtLeast(1) >= 2 * LARGEST) {
            options.inSampleSize = options.inSampleSize.coerceAtLeast(1) * 2
        }
        return files.openInputStream(picture)?.use { BitmapFactory.decodeStream(it, null, options) }
    }

    private fun Bitmap.scaled(by: Float) = Bitmap.createScaledBitmap(this, max(1, (width * by).toInt()), max(1, (height * by).toInt()), true)

    private fun brightness(of: Bitmap): LuminanceSource {
        val pixels = IntArray(of.width * of.height)
        of.getPixels(pixels, 0, of.width, 0, 0, of.width, of.height)
        // What is transparent is seen as white, not as the black its colour says.
        for (i in pixels.indices) if (pixels[i] ushr 24 < 128) pixels[i] = -1
        return RGBLuminanceSource(of.width, of.height, pixels)
    }

    private const val LARGEST = 3000
}
