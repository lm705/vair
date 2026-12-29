package io.github.lm705.vair.data

import org.json.JSONObject

/** What is in a file for another phone (client/transfer.go), before anything of it is taken. */
class Packed(json: JSONObject) {
    /** Unix time. */
    val made = json.getLong("made")

    /** Of the user's own list, and how many of them are not here. */
    val servers = json.getInt("servers")
    val newServers = json.getInt("newServers")
    val subscriptions = json.getInt("subscriptions")
    val newSubscriptions = json.getInt("newSubscriptions")
    val settings = VpnSettings(json.getJSONObject("settings"))
}
