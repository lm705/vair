package io.github.lm705.vair.data

import io.github.lm705.vair.libvair.Vair
import org.json.JSONObject

/** The settings of a list, which the window shows as a tab (client/tab.go). */
data class TabSettings(
    val id: String,
    /** The user's; empty for the one the subscription has. */
    val name: String,
    val usual: String,
    val loading: Boolean,
    val sources: List<Source>,
    val refresh: Refresh,
    /** The rules hide servers. */
    val excluding: Boolean,
    val rules: List<Rule>,
    /** How many servers they hide. */
    val hidden: Int,
    /** What there is among the servers of the columns that are matched whole. */
    val found: Map<Column, List<Found>>,
) {
    /** Where servers of a subscription come from. */
    data class Source(
        val id: Long,
        val title: String,
        val site: String,
        val on: Boolean,
        /** It is asked without encryption. */
        val plain: Boolean,
        val servers: Int,
        val problem: String,
        /** Unix time; 0 is never. */
        val updated: Long,
        val expires: Long,
        /** Bytes; a total of 0 is no limit. */
        val used: Long,
        val total: Long,
        val notes: List<String>,
    ) {
        constructor(json: JSONObject) : this(
            json.getLong("id"), json.getString("title"), json.getString("site"), json.getBoolean("on"), json.optBoolean("plain"),
            json.getInt("servers"), json.optString("problem"), json.optLong("updated"), json.optLong("expires"),
            json.optLong("used"), json.optLong("total"), json.optJSONArray("notes")?.strings().orEmpty(),
        )
    }

    /** How the list is loaded anew by itself: every so many minutes, 0 for as often as its sources say. */
    data class Refresh(val on: Boolean, val minutes: Int, val test: String) {
        constructor(json: JSONObject) : this(!json.optBoolean("off"), json.optInt("minutes"), json.optString("test"))
    }

    /** What a rule looks at (internal/exclude). */
    enum class Column(val id: String, val whole: Boolean) {
        NAME("name", false), HOST("host", false), TYPE("type", true), TRANSPORT("transport", true), SECURITY("security", true)
    }

    data class Rule(val column: Column, val value: String) {
        override fun toString() = "${column.id}:$value"

        fun same(other: Rule) = column == other.column && value.equals(other.value, ignoreCase = true)
    }

    data class Found(val value: String, val servers: Int)

    constructor(id: String, json: JSONObject) : this(
        id, json.optString("name"), json.getString("usual"), json.getBoolean("loading"), json.getJSONArray("sources").objects().map(::Source),
        Refresh(json.getJSONObject("refresh")), !json.getJSONObject("exclude").optBoolean("off"),
        json.getJSONObject("exclude").optJSONArray("rules")?.strings().orEmpty().mapNotNull(::rule), json.getInt("hidden"),
        Column.entries.filter { it.whole }.associateWith { column ->
            json.getJSONObject("found").getJSONArray(column.id).objects().map { Found(it.getString("value"), it.getInt("servers")) }
        },
    )

    fun has(rule: Rule) = rules.any(rule::same)

    /** With a rule more, or with one less. */
    fun with(rule: Rule, there: Boolean) = copy(rules = if (there) rules + rule else rules.filterNot(rule::same))

    fun with(source: Long, on: Boolean) = copy(sources = sources.map { if (it.id == source) it.copy(on = on) else it })
}

private fun rule(line: String) =
    TabSettings.Column.entries.find { it.id == line.substringBefore(':') }?.let { TabSettings.Rule(it, line.substringAfter(':')) }

/** Null when the list is not there any more. */
fun Vair.readTab(id: String): TabSettings? = tab(id).takeIf { it.isNotEmpty() }?.let { TabSettings(id, JSONObject(it)) }

fun Vair.keep(tab: TabSettings.Refresh, id: String) = setRefresh(id, tab.on, tab.minutes.toLong(), tab.test)

/** The rules go over one a line. */
fun Vair.keepRules(tab: TabSettings) = exclude(tab.id, tab.excluding, tab.rules.joinToString("\n"))
