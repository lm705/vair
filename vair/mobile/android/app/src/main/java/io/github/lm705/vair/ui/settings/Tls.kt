package io.github.lm705.vair.ui.settings

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import io.github.lm705.vair.R
import io.github.lm705.vair.data.VpnSettings
import io.github.lm705.vair.ui.Model

/** What a connection to the server looks like: the names are the library's, and the engines' (settings.Fingerprints). */
private val fingerprints = listOf(
    "chrome" to R.string.by_default, "firefox" to null, "safari" to null, "ios" to null, "android" to null, "edge" to null,
    "360" to R.string.tls_360, "qq" to R.string.tls_qq, "random" to R.string.tls_random, "randomized" to R.string.tls_randomized,
)

private val aboutFingerprint = Explanation(
    R.string.tls_fingerprint, R.string.tls_text, R.string.tls_name_chrome,
    R.string.tls_name_chrome to R.string.tls_chrome_text, R.string.tls_name_other to R.string.tls_other_text,
    R.string.tls_name_random to R.string.tls_random_text, R.string.tls_name_randomized to R.string.tls_randomized_text,
)

private val aboutMux = Explanation(
    R.string.mux, R.string.mux_text, R.string.disabled,
    R.string.disabled to R.string.mux_off_text, R.string.mux_some to R.string.mux_some_text,
)

@Composable
fun ColumnScope.Tls(settings: VpnSettings, model: Model, explain: (Explanation) -> Unit) {
    Group(R.string.tls_fingerprint, aboutFingerprint, explain)
    for ((name, about) in fingerprints) {
        Option(name, about?.let { stringResource(it) }.orEmpty(), settings.fingerprint == name) { model.set { copy(fingerprint = name) } }
    }
    Group(R.string.mux, aboutMux, explain)
    Option(stringResource(R.string.disabled), stringResource(R.string.by_default), settings.mux == 0) { model.set { copy(mux = 0) } }
    for (some in (listOf(4, 8, 16, 32) + settings.mux).filter { it > 0 }.distinct().sorted()) {
        Option(stringResource(R.string.mux_of, some), "", settings.mux == some) { model.set { copy(mux = some) } }
    }
}
