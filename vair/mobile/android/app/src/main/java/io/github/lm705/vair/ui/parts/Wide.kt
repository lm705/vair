package io.github.lm705.vair.ui.parts

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.runtime.Composable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

// Tablets, and phones turned on their side.

/** Whether the connection has a place of its own beside the servers. Of a phone on its side it would cover half the height. */
fun isWide(width: Dp, height: Dp) = width >= if (height < 480.dp) 720.dp else 840.dp

/** How wide a text and its rows are at the most: the eye loses a longer line. */
val Readable = 640.dp

/** What a screen leaves empty on either side of [Readable]. */
val LocalSides = compositionLocalOf { 0.dp }

/** A whole screen that is a list. It is scrolled by its empty sides too. */
@Composable
fun Listed(inset: Dp = 0.dp, content: LazyListScope.() -> Unit) = LazyColumn(
    Modifier.fillMaxSize().navigationBarsPadding(), contentPadding = PaddingValues(horizontal = LocalSides.current + inset), content = content,
)
