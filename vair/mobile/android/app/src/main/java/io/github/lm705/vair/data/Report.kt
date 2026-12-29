package io.github.lm705.vair.data

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build
import android.os.PowerManager
import io.github.lm705.vair.libvair.Libvair
import io.github.lm705.vair.libvair.Vair
import io.github.lm705.vair.vpn.Autostart
import io.github.lm705.vair.vpn.EventLog
import io.github.lm705.vair.vpn.Status
import java.time.Instant
import java.time.LocalDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/**
 * What somebody who looks for a fault has to know, as a text the user reads and sends. In English, for it is not
 * the user who has to make it out. It has no names and no addresses of servers, subscriptions and sites in it.
 */
object Report {
    private val time = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")

    fun text(context: Context, vair: Vair): String = buildString {
        val app = context.packageManager.getPackageInfo(context.packageName, 0)
        appendLine("Vair ${app.versionName} for Android, ${LocalDateTime.now().format(time)}")
        appendLine("phone: ${Build.MANUFACTURER} ${Build.MODEL}, Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}), ${Build.DISPLAY}, ${Build.SUPPORTED_ABIS.firstOrNull()}")
        val look = Look(context)
        appendLine("window: theme ${look.theme.ifEmpty { "of the phone" }}, language ${look.language.ifEmpty { "of the phone" }}, font ${context.resources.configuration.fontScale}")
        val status = Status.now
        appendLine("VPN service: ${status.phase}, Android's own block ${status.lockdown ?: "unknown"}")
        val power = context.getSystemService(PowerManager::class.java)
        val limited = Build.VERSION.SDK_INT >= 28 && context.getSystemService(ActivityManager::class.java).isBackgroundRestricted
        appendLine("battery: saver ${power.isPowerSaveMode}, Vair spared ${power.isIgnoringBatteryOptimizations(context.packageName)}, limited in the background $limited, autostart ${Autostart.allowed(context) ?: "unknown"}")
        append(vair.report())
        for (line in ends(context)) appendLine(line)
        Crash.last(context)?.let { (at, text) -> appendLine("last crash of the app: ${at(at)}\n$text") }
        val log = EventLog.lines.value
        appendLine(if (log.isEmpty()) "log: empty" else "log:")
        for (line in log) appendLine(Libvair.nameless(line))
    }

    private fun at(ms: Long) = Instant.ofEpochMilli(ms).atZone(ZoneId.systemDefault()).format(time)

    /** How Vair ended the last times, as Android saw it: some phones stop a VPN to save the battery. */
    private fun ends(context: Context): List<String> {
        if (Build.VERSION.SDK_INT < 30) return emptyList()
        return context.getSystemService(ActivityManager::class.java).getHistoricalProcessExitReasons(null, 0, 5).map {
            val why = reasons[it.reason] ?: "reason ${it.reason}"
            "ended: ${at(it.timestamp)}, $why, importance ${it.importance}, ${Libvair.nameless(it.description.orEmpty())}"
        }
    }

    private val reasons = if (Build.VERSION.SDK_INT < 30) emptyMap() else mapOf(
        ApplicationExitInfo.REASON_EXIT_SELF to "by itself",
        ApplicationExitInfo.REASON_SIGNALED to "killed by a signal",
        ApplicationExitInfo.REASON_LOW_MEMORY to "low memory",
        ApplicationExitInfo.REASON_CRASH to "crash",
        ApplicationExitInfo.REASON_CRASH_NATIVE to "crash of the library",
        ApplicationExitInfo.REASON_ANR to "did not respond",
        ApplicationExitInfo.REASON_PERMISSION_CHANGE to "a permission was changed",
        ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE to "used too much",
        ApplicationExitInfo.REASON_USER_REQUESTED to "by the user",
        ApplicationExitInfo.REASON_USER_STOPPED to "the user was stopped",
        ApplicationExitInfo.REASON_OTHER to "by the system",
        ApplicationExitInfo.REASON_FREEZER to "frozen by the system",
        ApplicationExitInfo.REASON_PACKAGE_STATE_CHANGE to "turned off or on in Android's settings",
        ApplicationExitInfo.REASON_PACKAGE_UPDATED to "updated",
    )
}
