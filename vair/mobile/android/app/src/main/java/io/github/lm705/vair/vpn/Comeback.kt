package io.github.lm705.vair.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.edit

/**
 * Turns the VPN on again after the phone was restarted, or Vair updated, unless the user had turned it off. Android
 * tells of a restart once the phone is unlocked for the first time: before that Vair cannot read its servers.
 */
class Comeback : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action !in EVENTS) return // the class can be called by its name, the events come from Android alone
        if (!wanted(context) || VairVpn.running != null) return // Android itself starts an always-on VPN
        if (VpnService.prepare(context) != null) {
            EventLog.add("error the VPN is not turned on again: Android asks the user first")
            return
        }
        EventLog.add("info the VPN was not turned off, turning it on again")
        VairVpn.start(context)
    }

    companion object {
        private val EVENTS = listOf(Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED)
        private const val WANTED = "wanted"

        private fun kept(context: Context) = context.getSharedPreferences("vpn", Context.MODE_PRIVATE)

        private fun wanted(context: Context) = kept(context).getBoolean(WANTED, false)

        /** The user has turned the VPN on, or off. */
        fun wants(context: Context, on: Boolean) = kept(context).edit { putBoolean(WANTED, on) }
    }
}
