package io.github.lm705.vair.ui.home

import android.text.format.DateFormat
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.withFrameMillis
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import io.github.lm705.vair.data.ServerList
import java.text.SimpleDateFormat
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.delay

// Numbers and dates of the main screen, which is in English.

/** 203 MB, by thousands, as the providers count. */
fun size(bytes: Long): String {
    var left = bytes.toDouble()
    for (unit in listOf("B", "KB", "MB", "GB")) {
        if (left < 999.5) return if (left < 9.95 && unit != "B" && left != 0.0) "%.1f %s".format(Locale.ENGLISH, left, unit) else "%.0f %s".format(Locale.ENGLISH, left, unit)
        left /= 1000
    }
    return "%.1f TB".format(Locale.ENGLISH, left)
}

/** The end of the year 9999: java.time throws at what is far beyond it. */
private const val LAST = 253402300799L

private val day = DateTimeFormatter.ofPattern("d MMM yyyy", Locale.ENGLISH)

private fun date(at: Long): String = day.format(Instant.ofEpochSecond(at.coerceIn(0, LAST)).atZone(ZoneId.systemDefault()))

/** The day and the time, in the language of the window; the year only if it is another one. */
@Composable
fun moment(at: Long): String {
    val years = listOf(Instant.ofEpochSecond(at.coerceIn(0, LAST)), Instant.now()).map { it.atZone(ZoneId.systemDefault()).year }.distinct()
    return written(at, (if (years.size > 1) "yMMMd" else "MMMd") + if (DateFormat.is24HourFormat(LocalContext.current)) "Hm" else "hm")
}

/** The day alone, in the language of the window. */
@Composable
fun dayOf(at: Long): String = written(at, "yMMMd")

/** DateUtils would write it in the language of the phone, which the app may not be in. */
@Composable
private fun written(at: Long, parts: String): String {
    val language = LocalConfiguration.current.locales[0]
    return SimpleDateFormat(DateFormat.getBestDateTimePattern(language, parts), language).format(Date(at * 1000))
}

/** What a subscription says of itself: "12 GB of 100 GB used, until 5 Jan 2027". */
fun limits(list: ServerList) = listOfNotNull(
    when {
        list.total > 0 -> "${size(list.used)} of ${size(list.total)} used"
        list.used > 0 -> "${size(list.used)} used"
        else -> null
    },
    list.expires.takeIf { it > 0 }?.let { "until ${date(it)}" },
).joinToString(", ")

/** How long it has been since then, second by second: 2:05, 1:02:05. */
@Composable
fun elapsed(since: Long): String {
    val now by produceState(System.currentTimeMillis(), since) {
        while (true) {
            // No frame comes while nobody looks, and nothing wakes the phone then.
            withFrameMillis { }
            value = System.currentTimeMillis()
            delay(1000 - (value - since * 1000).mod(1000L))
        }
    }
    val seconds = (now / 1000 - since).coerceAtLeast(0)
    val (hours, minutes) = seconds / 3600 to seconds / 60 % 60
    return if (hours > 0) "%d:%02d:%02d".format(Locale.ENGLISH, hours, minutes, seconds % 60) else "%d:%02d".format(Locale.ENGLISH, minutes, seconds % 60)
}
