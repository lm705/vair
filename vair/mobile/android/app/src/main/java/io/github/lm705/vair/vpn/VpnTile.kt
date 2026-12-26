package io.github.lm705.vair.vpn

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import io.github.lm705.vair.Library
import io.github.lm705.vair.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** The switch in the panel Android has above everything. */
class VpnTile : TileService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var following: Job? = null

    /** The panel is open. */
    override fun onStartListening() {
        following = scope.launch { Status.flow.collect(::show) }
    }

    override fun onStopListening() {
        following?.cancel()
    }

    override fun onDestroy() = scope.cancel()

    override fun onClick() {
        if (Status.now.phase != Phase.OFF) {
            // Whoever finds the phone must not take the protection off.
            if (isLocked) unlockAndRun { VairVpn.stop(this) } else VairVpn.stop(this)
            return
        }
        scope.launch {
            val ready = runCatching { Library.ask { it.ready() } }.getOrDefault(false)
            // Android's own question, and the choice of a server, have to be in the window.
            if (ready && VpnService.prepare(this@VpnTile) == null) VairVpn.start(this@VpnTile) else window()
        }
    }

    private fun show(status: Status) {
        val tile = qsTile ?: return
        tile.state = if (status.phase == Phase.OFF) Tile.STATE_INACTIVE else Tile.STATE_ACTIVE
        val says = status.title(this)
        if (Build.VERSION.SDK_INT >= 29) tile.subtitle = says
        tile.contentDescription = "Vair, $says"
        tile.updateTile()
    }

    @SuppressLint("StartActivityAndCollapseDeprecated") // the other way is there from Android 14 on
    private fun window() {
        val open = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION") startActivityAndCollapse(open)
        }
    }

    companion object {
        /** Android looks at the tile only while its panel is open, or when it is asked to. */
        fun changed(context: Context) = requestListeningState(context, ComponentName(context, VpnTile::class.java))
    }
}
