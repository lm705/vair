package io.github.lm705.vair.vpn

import android.content.Context
import io.github.lm705.vair.R
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class Phase {
    OFF, CONNECTING, ON,

    /** Not connected, and nothing leaves the phone. */
    BLOCKED,

    /** Not connected, and Android gave no tunnel to hold the traffic. */
    EXPOSED,
}

/** What the VPN is doing, for the window, the notification and the tile. */
data class Status(
    val phase: Phase = Phase.OFF,
    /** The server it is about; empty when none is picked yet. */
    val server: String = "",
    /** The round trip to the server and back; null when that is not known. */
    val ms: Long? = null,
    /** What is wrong, if anything. */
    val problem: String? = null,
    /** Android itself blocks connections without the VPN; null when it does not say. */
    val lockdown: Boolean? = null,
    /** Some apps, or IPv6, go around the tunnel by the user's settings, and are not held with the rest. */
    val partly: Boolean = false,
) {
    fun title(context: Context): String = when (phase) {
        Phase.OFF -> context.getString(R.string.off)
        Phase.CONNECTING -> context.getString(R.string.connecting)
        Phase.ON -> if (ms == null) context.getString(R.string.on) else context.getString(R.string.on_ms, ms)
        Phase.BLOCKED -> context.getString(if (partly) R.string.blocked_partly else R.string.blocked)
        Phase.EXPOSED -> context.getString(R.string.exposed)
    }

    companion object {
        private val current = MutableStateFlow(Status())
        val flow: StateFlow<Status> = current.asStateFlow()

        var now: Status
            get() = current.value
            set(value) {
                current.value = value
            }

        /** The same status with something else in it, whoever sets another one meanwhile. */
        fun change(what: (Status) -> Status) = current.update(what)
    }
}
