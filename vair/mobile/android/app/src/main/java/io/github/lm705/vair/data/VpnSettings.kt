package io.github.lm705.vair.data

import io.github.lm705.vair.libvair.Vair
import org.json.JSONArray
import org.json.JSONObject

/** The settings of the connection, which the library keeps (internal/settings). */
data class VpnSettings(
    val mode: String = EVERYTHING,
    val countries: List<String> = emptyList(),
    val block: List<String> = emptyList(),
    val direct: List<String> = emptyList(),
    val proxy: List<String> = emptyList(),
    /** The packages kept out of the VPN, or with onlyChosen the only ones that go through it: chosen. */
    val apps: List<String> = emptyList(),
    val onlyChosen: Boolean = false,
    val chosen: List<String> = emptyList(),
    val tunnelDns: String = "",
    val directDns: String = "",
    val ipv6: String = IPV6_BLOCKED,
    val closeLan: Boolean = false,
    /** The browser a TLS connection to the server looks like. */
    val fingerprint: String = "",
    /** Connections of the apps in one with the server; 0 is off. */
    val mux: Int = 0,
    val auto: Auto = Auto(),
    val share: Share = Share(),
) {
    /** How Auto picks a server. */
    data class Auto(
        /** The lists it takes for one. */
        val lists: List<String> = emptyList(),
        val bySpeed: Boolean = false,
        /** A server slower than so many milliseconds is changed for a faster one; 0 is never. */
        val slow: Int = 0,
    )

    /** The proxy for the other devices of the network. */
    data class Share(
        val on: Boolean = false,
        val port: Int = 0,
        /** No password is asked. */
        val open: Boolean = false,
        val pass: String = "",
    )

    constructor(json: JSONObject) : this(
        json.getString("mode"), json.list("countries"), json.list("block"), json.list("direct"), json.list("proxy"),
        json.list("apps"), json.optBoolean("onlyChosen"), json.list("chosen"),
        json.getString("tunnelDns"), json.getString("directDns"), json.getString("ipv6"), json.optBoolean("closeLan"),
        json.getString("fingerprint"), json.optInt("mux"),
        (json.optJSONObject("auto") ?: JSONObject()).let { Auto(it.list("lists"), it.optBoolean("bySpeed"), it.optInt("slow")) },
        (json.optJSONObject("share") ?: JSONObject()).let { Share(it.optBoolean("on"), it.optInt("port"), it.optBoolean("open"), it.optString("pass")) },
    )

    fun json() = JSONObject()
        .put("mode", mode).put("countries", JSONArray(countries))
        .put("block", JSONArray(block)).put("direct", JSONArray(direct)).put("proxy", JSONArray(proxy))
        .put("apps", JSONArray(apps)).put("onlyChosen", onlyChosen).put("chosen", JSONArray(chosen))
        .put("tunnelDns", tunnelDns).put("directDns", directDns).put("ipv6", ipv6).put("closeLan", closeLan)
        .put("fingerprint", fingerprint).put("mux", mux)
        .put("auto", JSONObject().put("lists", JSONArray(auto.lists)).put("bySpeed", auto.bySpeed).put("slow", auto.slow))
        .put("share", JSONObject().put("on", share.on).put("port", share.port).put("open", share.open).put("pass", share.pass))
        .toString()

    companion object {
        const val EVERYTHING = "proxy_all"
        const val COUNTRIES = "bypass_countries"
        const val BLOCKED_RU = "only_blocked"
        const val BLOCKED_CN = "only_blocked_cn"
        const val SELECTED = "only_selected"
        val MOSTLY_DIRECT = setOf(BLOCKED_RU, BLOCKED_CN, SELECTED)

        const val IPV6_BLOCKED = "blocked"
        const val IPV6_TUNNEL = "tunnel"
        const val IPV6_DIRECT = "direct"

        /** The VPN server looks the names up itself, for tunnelDns. */
        const val DNS_AUTO = "auto"

        /** The resolver of the network the phone is on, for directDns. */
        const val DNS_OF_NETWORK = "system"
    }
}

private fun JSONObject.list(name: String) = optJSONArray(name)?.strings().orEmpty()

fun Vair.readSettings() = VpnSettings(JSONObject(settings()))
