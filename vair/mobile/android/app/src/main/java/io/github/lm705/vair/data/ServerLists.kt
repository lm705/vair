package io.github.lm705.vair.data

import io.github.lm705.vair.libvair.Vair
import org.json.JSONArray
import org.json.JSONObject

/** A list of servers as the library shows it (client/view.go): the user's own, or a subscription. */
class ServerList(json: JSONObject, val servers: List<Server>) {
    val id: String = json.getString("id")
    val title: String = json.getString("title")
    val site: String = json.optString("site")
    val own = json.getBoolean("own")

    /** Connect picks the fastest server of it. */
    val fastest = json.getBoolean("fastest")
    val loading = json.getBoolean("loading")
    val testing = json.getBoolean("testing")

    /** What the test asks for now ("delay", "exit", "speed"), and of how many servers it has been told; empty between them. */
    val step: String = json.optString("step")
    val done = json.optInt("done")
    val of = json.optInt("of")

    /** Servers that did not answer the last time or that no engine takes. */
    val dead = json.optInt("dead")

    /** Auto picks from so many servers, in so many lists. */
    val pool = json.getInt("pool")
    val pools = json.getInt("pools")

    /** Servers that the user has left out. */
    val hidden = json.optInt("hidden")

    /** Why it did not load, and which of its sources, when there are several. */
    val problem: String = json.optString("problem")
    val whose: String = json.optString("whose")

    /** Unix time; 0 is never. */
    val updated = json.optLong("updated")
    val expires = json.optLong("expires")

    /** Bytes; a total of 0 is no limit. */
    val used = json.optLong("used")
    val total = json.optLong("total")

    /** What the window calls it. */
    val name = if (own) "Mine" else title
}

data class Server(
    val key: String,
    val name: String,
    val flag: String,
    val protocol: String,
    /** The transport, and what encrypts it; empty when there is nothing to say. */
    val network: String,
    val security: String,
    /** It encrypts nothing. */
    val open: Boolean,
    val chosen: Boolean,
    val tested: Boolean,
    /** The round trip; 0 is no answer. */
    val ms: Long,
    val problem: String,
    /** No engine takes it. */
    val broken: Boolean,
    val starred: Boolean,
    /** Unix time of the last test. */
    val at: Long,
    /** The round trips of the last tests, the latest at the end. */
    val past: List<Long>,
    /** Mbps; 0 is not known. */
    val speed: Double,
    val exit: Exit?,
    /** What a site says to those who come through it: "open", "refused", "unknown". */
    val services: Map<String, String>,
) {
    constructor(json: JSONObject) : this(
        json.getString("key"), json.getString("name"), json.optString("flag"), json.getString("protocol"),
        json.optString("network"), json.optString("security"), json.optBoolean("open"),
        json.getBoolean("chosen"), json.getBoolean("tested"), json.optLong("ms"), json.optString("problem"), json.getBoolean("broken"),
        json.optBoolean("starred"), json.optLong("at"), json.optJSONArray("past")?.let { a -> (0 until a.length()).map(a::getLong) }.orEmpty(),
        json.optDouble("speed", 0.0), json.optJSONObject("exit")?.let(::Exit),
        json.optJSONObject("services")?.let { o -> o.keys().asSequence().associateWith(o::getString) }.orEmpty(),
    )

    /** What the search looks at. */
    private val words = "$name $protocol ${protocolName(protocol)} $network $security".lowercase()

    fun matches(text: String) = text.lowercase().split(' ').all { it in words }
}

/** The orders the servers of a list are shown in (client/order.go). */
enum class Order(val id: String) { GIVEN(""), DELAY("delay"), SPEED("speed"), NAME("name"), COUNTRY("country") }

/** Short names, as on the desktop. */
fun protocolName(protocol: String) = when (protocol) {
    "hysteria2" -> "HY2"
    "hysteria" -> "HY1"
    "wireguard" -> "WG"
    else -> protocol.uppercase()
}

/** All the lists. There may be thousands of servers. */
fun Vair.readLists(): List<ServerList> = JSONArray(lists()).objects().map { list ->
    ServerList(list, JSONArray(servers(list.getString("id"))).objects().map(::Server))
}

fun Vair.readOrder(): Order = order().let { id -> Order.entries.find { it.id == id } } ?: Order.GIVEN

fun JSONArray.objects() = (0 until length()).map(::getJSONObject)
fun JSONArray.strings() = (0 until length()).map(::getString)
