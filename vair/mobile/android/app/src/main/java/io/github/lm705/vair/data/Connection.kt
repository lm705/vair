package io.github.lm705.vair.data

import io.github.lm705.vair.libvair.Vair
import org.json.JSONObject

/** How the connection stands, as the library shows it (client/connection.go). */
data class Connection(
    /** The server in use; without a connection the one Connect would connect to, if it is known. */
    val server: Server? = null,
    /** It is the fastest one of its list, and not the user's choice. */
    val auto: Boolean = false,
    /** Unix time of the first answer after Connect; 0 before it. */
    val since: Long = 0,
    val down: Long = 0,
    val up: Long = 0,
    val exit: Exit? = null,
    /** Null until the user has looked for them in this connection and on this network. */
    val leaks: Leaks? = null,
    /** Where another device finds the phone's proxy; null when the connection has none. */
    val sharing: Sharing? = null,
    /** The settings were changed after Connect. */
    val outdated: Boolean = false,
    val past: Past = Past(),
    /** There is something to connect to. */
    val ready: Boolean = false,
)

/** The address the sites see. */
data class Exit(val ip: String, val country: String, val city: String, val code: String) {
    constructor(json: JSONObject) : this(json.getString("ip"), json.optString("country"), json.optString("city"), json.optString("country_code"))
}

/** The proxy for the other devices of the network. */
data class Sharing(val addresses: List<String>, val port: Int, val user: String, val pass: String, val problem: String) {
    constructor(json: JSONObject) : this(
        json.getJSONArray("addresses").strings(), json.getInt("port"), json.optString("user"), json.optString("pass"), json.optString("problem"),
    )
}

/** What goes around the VPN. */
data class Past(
    val mode: String = VpnSettings.EVERYTHING,
    val countries: List<String> = emptyList(),
    val sites: Int = 0,
    val apps: Int = 0,
    /** Only so many apps go through the VPN, and all the others around it; 0 is not so. */
    val only: Int = 0,
    val ipv6: Boolean = false,
) {
    /** What no list names goes around it too. */
    val mostly get() = mode in VpnSettings.MOSTLY_DIRECT

    /** With Android's own block there is no way around the VPN: an app or IPv6 let past it goes nowhere. */
    fun held() = copy(apps = 0, only = 0, ipv6 = false)

    val something get() = mostly || countries.isNotEmpty() || sites > 0 || apps > 0 || only > 0 || ipv6
}

fun Vair.readConnection(): Connection {
    val json = JSONObject(connection())
    val past = json.getJSONObject("past")
    return Connection(
        server = (json.optJSONObject("server") ?: chosen().takeIf { it.isNotEmpty() }?.let(::JSONObject))?.let(::Server),
        auto = json.getBoolean("auto"),
        since = json.optLong("since"),
        down = json.getLong("down"),
        up = json.getLong("up"),
        exit = json.optJSONObject("exit")?.let(::Exit),
        leaks = json.optJSONObject("leaks")?.let(::Leaks),
        sharing = sharing().takeIf { it.isNotEmpty() }?.let { Sharing(JSONObject(it)) },
        outdated = json.getBoolean("outdated"),
        past = Past(
            mode = past.getString("mode"),
            countries = past.optJSONArray("countries")?.strings().orEmpty(),
            sites = past.getInt("sites"),
            apps = past.getInt("apps"),
            only = past.getInt("only"),
            ipv6 = past.getBoolean("ipv6"),
        ),
        ready = ready(),
    )
}
