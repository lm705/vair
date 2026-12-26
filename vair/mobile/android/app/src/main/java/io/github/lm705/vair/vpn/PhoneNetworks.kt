package io.github.lm705.vair.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.system.OsConstants
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface

/** The networks under the VPN, and which of them the phone is on. For as long as the process lives. */
class PhoneNetworks(
    context: Context,
    /** The network's number, and the name and the index of its interface; an index of -1 is no network. */
    private val changed: (Long, String, Int) -> Unit,
) {
    private val manager = context.getSystemService(ConnectivityManager::class.java)
    private val thread = HandlerThread("networks").apply { start() }
    private var current: Network? = null

    private val callback = object : ConnectivityManager.NetworkCallback() {
        // Follows onAvailable at once, and comes again when the addresses or the DNS change.
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            val name = properties.interfaceName ?: return
            val index = index(name) ?: return
            current = network
            changed(network.networkHandle, name, index)
        }

        override fun onLost(network: Network) {
            if (network != current) return
            current = null
            changed(0, "", -1)
        }
    }

    fun start() {
        // A request leaves VPNs out unless told otherwise, so this is the best network under ours. The
        // default network would be the VPN itself.
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        val handler = Handler(thread.looper)
        if (Build.VERSION.SDK_INT >= 31) {
            manager.registerBestMatchingNetworkCallback(request, callback, handler)
        } else {
            manager.requestNetwork(request, callback, handler)
        }
    }

    /** All of them, in JSON, as libvair reads them (phone.Info). */
    fun describe(): String {
        val out = JSONArray()
        @Suppress("DEPRECATION") // no other call lists the networks there are now
        for (network in manager.allNetworks) {
            val capabilities = manager.getNetworkCapabilities(network) ?: continue
            if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            val properties = manager.getLinkProperties(network) ?: continue
            val name = properties.interfaceName ?: continue
            val index = index(name) ?: continue
            out.put(
                JSONObject()
                    .put("name", name)
                    .put("index", index)
                    .put("mtu", runCatching { NetworkInterface.getByName(name).mtu }.getOrDefault(1500))
                    .put("type", type(capabilities))
                    .put("metered", !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED))
                    .put("addresses", JSONArray(properties.linkAddresses.map { "${text(it.address)}/${it.prefixLength}" }))
                    .put("dns", JSONArray(properties.dnsServers.map { it.hostAddress }))
                    .put("privateDns", if (Build.VERSION.SDK_INT >= 28) properties.privateDnsServerName.orEmpty() else "")
                    .put("gateways", JSONArray(properties.routes.filter { it.isDefaultRoute }.mapNotNull { it.gateway?.let(::text) })),
            )
        }
        return out.toString()
    }

    /**
     * The phone's IPv4 addresses where other devices can reach it, in JSON: a Wi-Fi or a cable it is on, and the
     * networks it makes itself, which Android tells an app nothing of but their interfaces. Never a mobile operator's.
     */
    fun local(): String {
        val out = LinkedHashSet<InetAddress>()
        val mobile = HashSet<String>()
        @Suppress("DEPRECATION")
        for (network in manager.allNetworks) {
            val capabilities = manager.getNetworkCapabilities(network) ?: continue
            val properties = manager.getLinkProperties(network) ?: continue
            if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            when (type(capabilities)) {
                "wifi", "ethernet" -> properties.linkAddresses.mapTo(out) { it.address }
                else -> properties.interfaceName?.let(mobile::add)
            }
        }
        for (i in runCatching { NetworkInterface.getNetworkInterfaces()?.toList() }.getOrNull().orEmpty()) {
            if (i.name !in mobile && OWN.matches(i.name)) i.inetAddresses.toList().mapTo(out) { it }
        }
        return JSONArray(out.filterIsInstance<Inet4Address>().map(::text)).toString()
    }

    /** The number of the app that has a connection, -1 when Android does not say. It says so to the VPN app alone. */
    fun owner(network: String, from: String, to: String): Int {
        if (Build.VERSION.SDK_INT < 29) return -1
        return try {
            manager.getConnectionOwnerUid(if (network == "udp") OsConstants.IPPROTO_UDP else OsConstants.IPPROTO_TCP, socket(from), socket(to))
        } catch (_: RuntimeException) { // it is not the one there is any more
            -1
        }
    }

    /** From "192.0.2.1:80" or "[2001:db8::1]:80": nothing is looked up. */
    private fun socket(text: String) =
        InetSocketAddress(InetAddress.getByName(text.substringBeforeLast(':').trim('[', ']')), text.substringAfterLast(':').toInt())

    private fun index(name: String): Int? = runCatching { NetworkInterface.getByName(name)?.index }.getOrNull()

    private fun text(address: InetAddress) = address.hostAddress.orEmpty().substringBefore('%')

    private fun type(c: NetworkCapabilities) = when {
        c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
        c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
        c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
        else -> "other"
    }

    private companion object {
        /** Interfaces of a network the phone makes: over Wi-Fi, a USB cable or Bluetooth. */
        val OWN = Regex("(wlan|swlan|softap|ap|ap_br_[a-z]+|wifi_ap|wifi|usb|rndis|ncm|bt-pan|eth)\\d*")
    }
}
