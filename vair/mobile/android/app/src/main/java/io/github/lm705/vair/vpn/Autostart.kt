package io.github.lm705.vair.vpn

import android.app.AppOpsManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Process

/**
 * "Autostart" of HyperOS and MIUI (Xiaomi, Redmi, POCO). Unless the user has turned it on for Vair, a service that has
 * died is not started again there, and there is no more VPN. Other makers' phones have no way to ask about theirs.
 */
object Autostart {
    /** The number Xiaomi gave it among the permissions of Android. */
    private const val OP = 10008

    /** Whether it is on; null when the phone has none, or does not say. */
    fun allowed(context: Context): Boolean? {
        if (!Build.MANUFACTURER.equals("Xiaomi", ignoreCase = true)) return null
        return try {
            val int = Int::class.javaPrimitiveType
            AppOpsManager::class.java.getMethod("checkOpNoThrow", int, int, String::class.java)
                .invoke(context.getSystemService(AppOpsManager::class.java), OP, Process.myUid(), context.packageName) == AppOpsManager.MODE_ALLOWED
        } catch (_: ReflectiveOperationException) { // another Android on a phone of theirs, or a later one of their own
            null
        }
    }

    /** Where it is turned on. */
    val settings: Intent
        get() = Intent().setComponent(ComponentName("com.miui.securitycenter", "com.miui.permcenter.autostart.AutoStartManagementActivity"))
}
