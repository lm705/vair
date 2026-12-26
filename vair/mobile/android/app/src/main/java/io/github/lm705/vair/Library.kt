package io.github.lm705.vair

import android.content.Context
import io.github.lm705.vair.data.Reasons
import io.github.lm705.vair.data.SavedLink
import io.github.lm705.vair.libvair.Libvair
import io.github.lm705.vair.libvair.Platform
import io.github.lm705.vair.libvair.Vair
import io.github.lm705.vair.vpn.EventLog
import io.github.lm705.vair.vpn.PhoneNetworks
import io.github.lm705.vair.vpn.VairVpn
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext

/**
 * The library, one for the process: the lists of servers are there with and without a VPN connection. What the
 * library asks of the app is answered here, by the VPN service while it runs.
 */
object Library {
    private const val PATIENCE = 4L

    private lateinit var context: Context
    private lateinit var networks: PhoneNetworks
    private val work = Executors.newSingleThreadExecutor()
    private val turn = work.asCoroutineDispatcher()

    /** Counts the changes of the lists. */
    val changes: StateFlow<Int> get() = changed
    private val changed = MutableStateFlow(0)

    /** Opened by the first who needs it, from the disk: not on the main thread. */
    val vair: Vair by lazy(::open)

    fun start(context: Context) {
        this.context = context.applicationContext
        networks = PhoneNetworks(this.context) { id, name, index -> later { it.networkChanged(id, name, index) } }
        networks.start()
    }

    /** Does something with the library, one thing after another and not on the main thread. */
    fun later(what: (Vair) -> Unit) {
        work.execute {
            try {
                what(vair)
            } catch (e: Exception) {
                EventLog.add("error ${e.message}")
            }
        }
    }

    /** The same, and gives what comes of it. */
    suspend fun <T> ask(what: (Vair) -> T): T = withContext(turn) { what(vair) }

    /** Does something after all that was asked for before, and waits for it, but not until Android takes the app for a stuck one. */
    fun finish(what: (Vair) -> Unit) {
        try {
            work.submit { what(vair) }.get(PATIENCE, TimeUnit.SECONDS)
        } catch (e: ExecutionException) {
            EventLog.add("error ${e.cause?.message}")
        } catch (_: TimeoutException) {
            EventLog.add("error the engines are still being stopped")
        }
    }

    private fun open(): Vair {
        val version = context.packageManager.getPackageInfo(context.packageName, 0).versionName.orEmpty()
        val vair = Libvair.open(context.noBackupFilesDir.path, version, platform)
        // Vair 0.2 had one server and kept its link in the preferences.
        SavedLink.take(context) { vair.add(it) }
        return vair
    }

    private val platform = object : Platform {
        // Without the service there is no tunnel to keep a socket out of.
        override fun protect(fd: Int): Boolean = VairVpn.running?.protect(fd) ?: true

        override fun openTun(spec: String): Int =
            VairVpn.running?.openTun(spec) ?: throw IllegalStateException(Reasons.NOT_ALLOWED)

        override fun networks(): String = networks.describe()

        override fun localAddresses(): String = networks.local()

        override fun owner(network: String, from: String, to: String): Int = networks.owner(network, from, to)

        override fun state(state: String, server: String, ms: Long, detail: String) {
            VairVpn.running?.show(state, server, ms, detail)
        }

        override fun changed() = changed.update { it + 1 }

        override fun log(level: String, line: String) = EventLog.add("$level $line")
    }
}
