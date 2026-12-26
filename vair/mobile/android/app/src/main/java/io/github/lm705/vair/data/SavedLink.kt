package io.github.lm705.vair.data

import android.content.Context

/** Where Vair 0.2 kept its only server. */
object SavedLink {
    /** Hands the link over, and forgets it once it is taken. */
    fun take(context: Context, to: (String) -> Unit) {
        val preferences = context.getSharedPreferences("vair", Context.MODE_PRIVATE)
        val link = preferences.getString("link", "").orEmpty()
        if (link.isEmpty()) return
        to(link)
        preferences.edit().clear().apply()
    }
}
