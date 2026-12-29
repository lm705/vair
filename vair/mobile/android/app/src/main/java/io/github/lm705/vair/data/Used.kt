package io.github.lm705.vair.data

import io.github.lm705.vair.libvair.Vair
import org.json.JSONArray
import org.json.JSONObject

/** A connection an app or another device has through Vair (client/around.go). */
data class Used(
    val id: Long,
    val network: String,
    /** The site's name, or its address when there is none. */
    val host: String,
    val port: Int,
    /** A real address the app itself knows, when there is a name too. */
    val address: String,
    /** It goes around the VPN. */
    val direct: Boolean,
    val reason: String,
    /** The address of the other device it is of; empty for the phone's own. */
    val device: String,
    /** The app's number in the system; -1 is not known. */
    val app: Int,
    /** Unix time; 0 for one that is there. */
    val ended: Long,
    val down: Long,
    val up: Long,
) {
    constructor(json: JSONObject) : this(
        json.getLong("id"), json.getString("network"), json.getString("host"), json.getInt("port"), json.optString("address"),
        json.getBoolean("direct"), json.getString("reason"), json.optString("device"), json.getInt("app"),
        json.optLong("ended"), json.getLong("down"), json.getLong("up"),
    )
}

fun Vair.readConnections(): List<Used> = JSONArray(connections()).objects().map(::Used)
