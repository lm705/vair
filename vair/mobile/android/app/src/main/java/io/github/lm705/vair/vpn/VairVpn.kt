package io.github.lm705.vair.vpn

import android.app.KeyguardManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.ServiceConnection
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.widget.Toast
import io.github.lm705.vair.Library
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Look
import io.github.lm705.vair.data.Reasons
import io.github.lm705.vair.libvair.Libvair
import io.github.lm705.vair.ui.MainActivity

/**
 * The VPN connection. From Connect to Disconnect the tunnel stays up and holds the phone's traffic: while
 * the engine connects, after it fails, and between its attempts. Only the user lets the traffic go by.
 * What to connect to, and when to do it again, is the library's to know (internal/client, internal/keeper).
 */
class VairVpn : VpnService() {
    private lateinit var notification: VpnNotification
    private lateinit var tun: HeldTun

    /** The last order. Another one that came while this one was carried out keeps the service. */
    @Volatile
    private var order = 0

    /** The screen came on: time to see whether the server is still there. */
    private val screen = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = wake()
    }

    /**
     * Android binds to the service while there is a tunnel. When the process dies, the tunnel goes first: Android lets go
     * of the service, cannot reach it, and does not start it again, though it is to (START_STICKY). It does if somebody
     * else is bound with the same intent, and that is the service itself.
     */
    private val hold = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) = Unit
        override fun onServiceDisconnected(name: ComponentName) = Unit
    }

    override fun onCreate() {
        super.onCreate()
        bindService(Intent(SERVICE_INTERFACE).setClass(this, VairVpn::class.java), hold, 0) // which does not keep it running
        val window = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 0, intent(this, DISCONNECT_UNLOCKED), PendingIntent.FLAG_IMMUTABLE)
        notification = VpnNotification(this, window, stop)
        tun = HeldTun(this, window)
        registerReceiver(screen, IntentFilter(Intent.ACTION_SCREEN_ON)) // only the system can send this one
        running = this
    }

    /** Connect and Disconnect; Android itself starts the service for an always-on VPN, and after stopping it. */
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        order = startId
        notification.show(Status.now)
        if (intent?.action == DISCONNECT_UNLOCKED && getSystemService(KeyguardManager::class.java).isDeviceLocked) {
            Toast.makeText(this, Look.speaking(this).getString(R.string.unlock_first), Toast.LENGTH_LONG).show()
            return START_STICKY
        }
        if (intent?.action == DISCONNECT || intent?.action == DISCONNECT_UNLOCKED) {
            disconnect(startId)
            return START_NOT_STICKY
        }
        Comeback.wants(this, true)
        Library.later { if (running === this) it.connect() }
        return START_STICKY
    }

    private fun disconnect(order: Int) {
        Comeback.wants(this, false)
        Library.later {
            it.disconnect()
            tun.close()
            Status.now = Status()
            if (stopSelfResult(order)) stopForeground(STOP_FOREGROUND_REMOVE)
        }
    }

    /** The user turned the VPN off in Android's settings, or gave it to another app. */
    override fun onRevoke() = disconnect(order)

    override fun onDestroy() {
        unbindService(hold)
        unregisterReceiver(screen)
        running = null // from here on nobody connects
        // First the engines and then the tunnel, so that nothing they had open goes on without it.
        Library.finish { it.disconnect() }
        tun.close()
        Status.now = Status()
        super.onDestroy()
    }

    /** Puts up the tunnel the library describes, or leaves it up, and gives its descriptor. */
    fun openTun(spec: String): Int = tun.open(spec)

    /** The library tells how the connection goes. */
    fun show(state: String, server: String, ms: Long, detail: String) {
        val texts = Look.speaking(this)
        val why = Reasons.text(texts, detail)
        val status = when (state) {
            Libvair.StateConnected -> Status(Phase.ON, server, ms = ms.takeIf { it > 0 })
            Libvair.StateConnecting -> Status(Phase.CONNECTING, server)
            Libvair.StateOffline -> stopped(server, texts.getString(R.string.no_network))
            Libvair.StateSilent ->
                stopped(server, if (why.isEmpty()) texts.getString(R.string.no_answer) else texts.getString(R.string.no_answer_why, why))
            else -> stopped(server, why)
        }.copy(lockdown = lockdown, partly = tun.partly && lockdown != true)
        Status.now = status
        notification.show(status)
    }

    /** Not connected. The traffic is blocked as long as there is a tunnel to hold it. */
    private fun stopped(server: String, problem: String) =
        Status(if (tun.held) Phase.BLOCKED else Phase.EXPOSED, server, problem = problem)

    /** Whether Android itself blocks connections without the VPN. Before Android 10 it does not say. */
    private val lockdown: Boolean? get() = if (Build.VERSION.SDK_INT >= 29) isLockdownEnabled else null

    companion object {
        private const val DISCONNECT = "disconnect"

        /** From the notification, which is on the locked screen too. */
        private const val DISCONNECT_UNLOCKED = "disconnect if unlocked"

        @Volatile
        var running: VairVpn? = null
            private set

        private fun intent(context: Context, action: String? = null) = Intent(context, VairVpn::class.java).setAction(action)

        fun start(context: Context) {
            context.startForegroundService(intent(context))
        }

        fun stop(context: Context) {
            context.startService(intent(context, DISCONNECT))
        }

        /** The user has taken the phone, or looks at Vair. */
        fun wake() {
            val service = running ?: return
            Library.later { it.wake() }
            // Android tells nobody when the user changes this, and they may come from its settings.
            val lockdown = service.lockdown
            val partly = service.tun.partly && lockdown != true
            Status.change { if (it.phase == Phase.OFF) it else it.copy(lockdown = lockdown, partly = partly) }
        }
    }
}
