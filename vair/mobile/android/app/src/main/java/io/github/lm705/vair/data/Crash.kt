package io.github.lm705.vair.data

import android.content.Context
import android.os.Process
import io.github.lm705.vair.libvair.Libvair
import io.github.lm705.vair.vpn.Phase
import io.github.lm705.vair.vpn.Status
import java.io.File
import java.io.IOException

/** Keeps where the app crashed, for the report. A crash of the library is kept by the library (internal/crash). */
object Crash {
    private const val MOST = 6000

    private fun file(context: Context) = File(context.noBackupFilesDir, "crash-app.txt")

    fun keep(context: Context) {
        val android = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, e ->
            try {
                file(context).writeText(e.stackTraceToString().take(MOST))
            } catch (_: IOException) {
                // then there is no telling
            }
            // Android's window "Vair has stopped" would hold the process, with a tunnel that nobody can turn off, and there
            // would be no VPN once it is closed. A process that is just gone is started again, each time after a longer wait.
            if (Status.now.phase != Phase.OFF) Process.killProcess(Process.myPid())
            android?.uncaughtException(thread, e)
        }
    }

    /** When the last one was, and its text. */
    fun last(context: Context): Pair<Long, String>? {
        val file = file(context)
        return try {
            if (file.exists()) file.lastModified() to file.readLines().joinToString("\n", transform = ::nameless) else null
        } catch (_: IOException) {
            null
        }
    }

    private val head = Regex("""(\s*(?:Caused by: |Suppressed: )?[\w.$]+)(?:: (.*))?""")

    /** Where it was is Vair's own code; what is wrong may name a site. */
    private fun nameless(line: String): String {
        if (line.trimStart().startsWith("at ") || line.trimStart().startsWith("... ")) return line
        val (what, why) = head.matchEntire(line)?.destructured ?: return Libvair.nameless(line)
        return if (why.isEmpty()) what else what + ": " + Libvair.nameless(why)
    }
}
