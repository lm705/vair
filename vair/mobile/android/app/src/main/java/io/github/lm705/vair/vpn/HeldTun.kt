package io.github.lm705.vair.vpn

import android.app.PendingIntent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Reasons
import io.github.lm705.vair.data.strings
import org.json.JSONArray
import org.json.JSONObject

/**
 * The tunnel's descriptor. While it is open the phone's traffic goes into the tunnel, whether or not an
 * engine is there to carry it. The engines ask for it from threads of their own.
 */
class HeldTun(private val service: VpnService, private val settings: PendingIntent) {
    private var tun: ParcelFileDescriptor? = null
    private var spec = ""

    val held: Boolean @Synchronized get() = tun != null

    /** Some apps, or IPv6, go around it. */
    @Volatile
    var partly = false
        private set

    /** Puts up the tunnel of a description (phone.Tun, in JSON), or leaves it up. */
    @Synchronized
    fun open(wanted: String): Int {
        tun?.let { if (wanted == spec) return it.fd }
        val wants = JSONObject(wanted)
        val builder = service.Builder()
            .setSession(service.getString(R.string.app_name))
            .setConfigureIntent(settings)
            .setMtu(wants.getInt("mtu"))
        for ((address, length) in wants.getJSONArray("addresses").prefixes()) builder.addAddress(address, length)
        for ((address, length) in wants.getJSONArray("routes").prefixes()) builder.addRoute(address, length)
        for (server in wants.getJSONArray("dns").strings()) builder.addDnsServer(server)
        // Without an address and a route of its own Android would refuse IPv6, and not let it by.
        if (wants.getBoolean("pastIpv6")) builder.allowFamily(OsConstants.AF_INET6)
        val outside = wants.optJSONArray("apps")?.strings().orEmpty()
        val inside = wants.optJSONArray("only")?.strings().orEmpty()
        fun each(apps: List<String>, what: (String) -> Unit) = apps.forEach {
            try {
                what(it)
            } catch (_: PackageManager.NameNotFoundException) {
                // The user has removed it since.
            }
        }
        // Android takes the one or the other. With none let in it would let in all, so Vair itself is always
        // there, as it is without a choice: what it asks as an app does (the search for leaks) goes inside.
        if (inside.isEmpty()) each(outside, builder::addDisallowedApplication)
        else each(inside + service.packageName + DOWNLOADS, builder::addAllowedApplication)
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false) // as the network under it is
        val fresh = builder.establish() ?: throw IllegalStateException(Reasons.NOT_ALLOWED)
        // Android moves the traffic over to the new one at once, and then the old one can go.
        tun?.close()
        tun = fresh
        spec = wanted
        partly = wants.getBoolean("pastIpv6") || outside.isNotEmpty() || inside.isNotEmpty()
        return fresh.fd
    }

    /** Lets the traffic go by. */
    @Synchronized
    fun close() {
        tun?.close()
        tun = null
        spec = ""
    }
}

/** Android's own, which downloads files for the apps in its own name: one let in must not leave this way. */
private const val DOWNLOADS = "com.android.providers.downloads"

private fun JSONArray.prefixes() = strings().map { it.substringBefore('/') to it.substringAfter('/').toInt() }
