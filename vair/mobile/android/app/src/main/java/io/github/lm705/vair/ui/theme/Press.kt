package io.github.lm705.vair.ui.theme

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.IndicationNodeFactory
import androidx.compose.foundation.interaction.FocusInteraction
import androidx.compose.foundation.interaction.InteractionSource
import androidx.compose.foundation.interaction.PressInteraction
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.ContentDrawScope
import androidx.compose.ui.node.DelegatableNode
import androidx.compose.ui.node.DrawModifierNode
import kotlinx.coroutines.launch

/** What is pressed, or has the focus of a keyboard, gets a little lighter or darker. */
class Press(private val color: Color) : IndicationNodeFactory {
    override fun create(interactionSource: InteractionSource): DelegatableNode = Node(interactionSource, color)
    override fun equals(other: Any?) = other is Press && other.color == color
    override fun hashCode() = color.hashCode()

    private class Node(private val source: InteractionSource, private val color: Color) : Modifier.Node(), DrawModifierNode {
        private val shade = Animatable(0f)

        override fun onAttach() {
            coroutineScope.launch {
                source.interactions.collect {
                    when (it) {
                        is PressInteraction.Press -> launch { shade.animateTo(0.1f, tween(60)) }
                        is FocusInteraction.Focus -> launch { shade.animateTo(0.12f, tween(60)) }
                        is PressInteraction.Release, is PressInteraction.Cancel, is FocusInteraction.Unfocus ->
                            launch { shade.animateTo(0f, tween(220)) }
                    }
                }
            }
        }

        override fun ContentDrawScope.draw() {
            drawContent()
            if (shade.value > 0f) drawRect(color, alpha = shade.value)
        }
    }
}
