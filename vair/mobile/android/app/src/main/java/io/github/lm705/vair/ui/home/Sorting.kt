package io.github.lm705.vair.ui.home

import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Order
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.Title
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.settings.Option
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors

/** In what order the servers are shown, in all the lists. */
@Composable
fun Sorting(model: Model) {
    Title(stringResource(R.string.sort))
    for (order in Order.entries) {
        val (name, about) = when (order) {
            Order.GIVEN -> R.string.sort_given to R.string.sort_given_about
            Order.DELAY -> R.string.sort_delay to R.string.sort_delay_about
            Order.SPEED -> R.string.sort_speed to R.string.sort_speed_about
            Order.NAME -> R.string.sort_name to null
            Order.COUNTRY -> R.string.sort_country to R.string.sort_country_about
        }
        Option(stringResource(name), about?.let { stringResource(it) }.orEmpty(), order == model.order) {
            model.over = null
            model.ask { it.sort(order.id) }
        }
    }
    Words(stringResource(R.string.sort_text), Type.small, colors.dim, Modifier.padding(16.dp, 6.dp, 16.dp, 18.dp))
}
