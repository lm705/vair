package io.github.lm705.vair.data

import org.json.JSONObject

/** What a search for what gets out around the VPN has found (internal/leaks). */
data class Leaks(val at: Long, val found: List<Finding>) {
    constructor(json: JSONObject) : this(json.getLong("at"), json.getJSONArray("found").let { all -> List(all.length()) { Finding(all.getJSONObject(it)) } })

    val some get() = found.any { it.verdict == Finding.LEAK }

    /** Everything could be found out. */
    val whole get() = found.none { it.verdict == Finding.UNKNOWN }
}

data class Finding(
    val what: String,
    val verdict: String,
    /** The one seen; for the names the server that is asked. */
    val address: String = "",
    /** Of the address, by its code. */
    val country: String = "",
    val why: String = "",
) {
    constructor(json: JSONObject) : this(
        json.getString("what"), json.getString("verdict"), json.optString("address"), json.optString("country"), json.optString("why"),
    )

    companion object {
        const val SITES = "sites"
        const val CALLS = "calls"
        const val IPV6 = "ipv6"
        const val NAMES = "names"
        const val AROUND = "around"

        const val HELD = "held"
        const val SHUT = "shut"

        /** It goes around the VPN because the user has set it so. */
        const val MEANT = "meant"

        /** An app can go around the VPN. */
        const val OPEN = "open"
        const val LEAK = "leak"
        const val UNKNOWN = "unknown"

        /** The server showed one address and another. */
        const val VARIES = "varies"
    }
}
