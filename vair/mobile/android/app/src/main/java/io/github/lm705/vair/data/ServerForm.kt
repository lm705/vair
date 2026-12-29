package io.github.lm705.vair.data

import io.github.lm705.vair.libvair.Libvair
import org.json.JSONObject

/** A server as the user edits it: what is filled in, and what the library says of that (internal/form). */
class ServerForm private constructor(private val filled: JSONObject) {
    constructor(json: String) : this(JSONObject(json))

    val groups: List<Group>

    /** Why it is no server yet, and why Vair could not connect to the one it is. */
    val problem: String
    val useless: String

    init {
        val shape = JSONObject(Libvair.formFields(filled.toString()))
        groups = shape.getJSONArray("groups").let { all -> List(all.length()) { Group(all.getJSONObject(it)) } }
        problem = shape.optString("problem")
        useless = shape.optString("useless")
    }

    val json get() = filled.toString()

    fun text(key: String): String = filled.opt(key)?.toString().orEmpty().let { if (it == "0") "" else it }
    fun on(key: String) = filled.optBoolean(key)

    fun with(key: String, value: Any) = ServerForm(JSONObject(json).put(key, value))

    /** An empty field is as one that is not there. */
    fun same(other: ServerForm) = values() == other.values()
    private fun values() = filled.keys().asSequence().associateWith { filled.get(it).toString() }.filterValues { it !in setOf("", "0", "false") }

    class Group(json: JSONObject) {
        val name: String = json.getString("name")
        val fields = json.getJSONArray("fields").let { all -> List(all.length()) { Field(all.getJSONObject(it)) } }
    }

    data class Field(
        val key: String,
        /** What it is: some keys are of one thing or another. */
        val name: String,
        val kind: String,
        val options: List<String>,
        val example: String,
    ) {
        constructor(json: JSONObject) : this(
            json.getString("key"), json.getString("name"), json.getString("kind"), json.optJSONArray("options")?.strings().orEmpty(), json.optString("example"),
        )
    }

    companion object {
        const val NUMBER = "number"
        const val CHOICE = "choice"
        const val SWITCH = "switch"
        const val LINES = "lines"
    }
}
