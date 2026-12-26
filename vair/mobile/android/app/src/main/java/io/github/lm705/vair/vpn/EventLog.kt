package io.github.lm705.vair.vpn

import java.time.LocalTime
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.flow.asStateFlow

/** The last lines of the log. In memory only: an error can name a site. */
object EventLog {
    private const val KEPT = 200
    private val kept = MutableStateFlow(emptyList<String>())
    val lines: StateFlow<List<String>> = kept.asStateFlow()

    fun add(line: String) {
        val now = LocalTime.now().truncatedTo(ChronoUnit.SECONDS).format(DateTimeFormatter.ISO_LOCAL_TIME)
        kept.update { (it + "$now $line").takeLast(KEPT) }
    }

    fun clear() = kept.update { emptyList() }
}
