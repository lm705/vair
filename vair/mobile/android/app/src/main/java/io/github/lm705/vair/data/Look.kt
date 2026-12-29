package io.github.lm705.vair.data

import android.app.UiModeManager
import android.content.Context
import android.content.res.Configuration
import android.os.Build
import androidx.core.content.edit
import java.util.Locale

/** How the app looks: the theme and the language. "" is as the phone has it. */
class Look(private val context: Context) {
    private val kept = context.getSharedPreferences("look", Context.MODE_PRIVATE)

    var theme: String
        get() = kept.getString("theme", "").orEmpty()
        set(value) {
            kept.edit { putString("theme", value) }
            // For what Android itself draws while the window opens.
            if (Build.VERSION.SDK_INT >= 31) {
                context.getSystemService(UiModeManager::class.java).setApplicationNightMode(
                    when (value) {
                        DARK -> UiModeManager.MODE_NIGHT_YES
                        LIGHT -> UiModeManager.MODE_NIGHT_NO
                        else -> UiModeManager.MODE_NIGHT_AUTO
                    },
                )
            }
        }

    var language: String
        get() = kept.getString("language", "").orEmpty()
        set(value) = kept.edit { putString("language", value) }

    /** Android was asked whether Vair may show notifications. */
    var askedToNotify: Boolean
        get() = kept.getBoolean("askedToNotify", false)
        set(value) = kept.edit { putBoolean("askedToNotify", value) }

    companion object {
        const val DARK = "dark"
        const val LIGHT = "light"
        val LANGUAGES = listOf("ru", "en")

        /** The context with the texts in the language the user has set. */
        fun speaking(context: Context): Context {
            val language = Look(context).language.ifEmpty { return context }
            val settings = Configuration(context.resources.configuration).apply { setLocale(Locale.forLanguageTag(language)) }
            return context.createConfigurationContext(settings)
        }
    }
}
