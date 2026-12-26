package io.github.lm705.vair.ui

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameMillis
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.github.lm705.vair.Library
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Connection
import io.github.lm705.vair.data.Order
import io.github.lm705.vair.data.Reasons
import io.github.lm705.vair.data.Report
import io.github.lm705.vair.data.Server
import io.github.lm705.vair.data.ServerForm
import io.github.lm705.vair.data.ServerList
import io.github.lm705.vair.data.TabSettings
import io.github.lm705.vair.data.Used
import io.github.lm705.vair.data.VpnSettings
import io.github.lm705.vair.data.readConnection
import io.github.lm705.vair.data.readConnections
import io.github.lm705.vair.data.readLists
import io.github.lm705.vair.data.readOrder
import io.github.lm705.vair.data.readSettings
import io.github.lm705.vair.data.readTab
import io.github.lm705.vair.libvair.Libvair
import io.github.lm705.vair.libvair.Vair
import io.github.lm705.vair.ui.scan.QrCode
import io.github.lm705.vair.ui.settings.Screen
import io.github.lm705.vair.ui.settings.TabQuestion
import io.github.lm705.vair.vpn.EventLog
import io.github.lm705.vair.vpn.Status
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** What is asked for over the main screen, in a sheet from below. */
sealed interface Over {
    data object Add : Over

    /** The text may have come from another app: nothing of it is taken before the user says so. */
    data class Enter(val text: String = "") : Over
    data class OfList(val id: String) : Over

    /** In what order the servers are shown. */
    data object Sort : Over
    data class OfServer(val list: String, val server: Server) : Over

    /** What to find out of the servers of a list. */
    data class Check(val id: String) : Over

    /** A server's link as a QR code, for another phone. */
    data class Code(val name: String, val link: String) : Over

    /** A question before something that cannot be undone. */
    data class Sure(val question: (Context) -> String, val what: (Vair) -> Unit) : Over
}

/** What a check of servers finds out besides their delay. */
data class Wanted(val speed: Boolean = false, val exit: Boolean = false, val services: Boolean = false) {
    companion object {
        val ALL = Wanted(speed = true, exit = true, services = true)
    }
}

/** A server that is being edited. */
class Editing(
    val list: String,
    val key: String,
    /** The subscription it is of; empty for the user's own server. */
    val subscription: String,
    private val before: ServerForm,
) {
    var form by mutableStateOf(before)
        private set

    /** The field whose options are shown. */
    var choosing by mutableStateOf<ServerForm.Field?>(null)

    /** The user goes back, and is asked whether to leave the server as it was. */
    var leaving by mutableStateOf(false)

    val changed get() = !form.same(before)

    fun put(key: String, value: Any) {
        form = form.with(key, value)
    }
}

/** What the window shows, and what its buttons do. It outlives a turn of the phone. */
class Model : ViewModel() {
    /** Null until they are read. */
    var lists by mutableStateOf<List<ServerList>?>(null)
        private set

    /** The order they are in. */
    var order by mutableStateOf(Order.GIVEN)
        private set
    var status by mutableStateOf(Status.now)
        private set
    var connection by mutableStateOf(Connection())
        private set
    var settings by mutableStateOf<VpnSettings?>(null)
        private set

    /** The list looked at, and what is searched for in it; null for no search. */
    var tab by mutableStateOf<String?>(null)
    var search by mutableStateOf<String?>(null)

    /** What the user had checked the last time. */
    var wanted by mutableStateOf(Wanted())

    /** Whether the phone starts Vair again after a failure, where it says so ([Autostart]). */
    var autostart by mutableStateOf<Boolean?>(null)

    /** The panel below is raised. */
    var raised by mutableStateOf(false)
    var over by mutableStateOf<Over?>(null)

    /** The camera looks for a QR code. */
    var scanning by mutableStateOf(false)

    /** The screens of the settings, one over another. */
    val screens = mutableStateListOf<Screen>()

    /** A link, a key or a password can be read in the window. */
    val hasSecrets
        get() = over is Over.Code || over is Over.Enter || asking is TabQuestion.Code ||
            screens.any { it == Screen.Edit || it == Screen.Share || it == Screen.Transfer }

    /** The server is being asked for its address. */
    var askingExit by mutableStateOf(false)
        private set

    /** Another server is being looked for in the place of the one Auto picked. */
    var switching by mutableStateOf(false)
        private set

    /** The phone is looked over for leaks. */
    var checkingLeaks by mutableStateOf(false)
        private set

    /** The file for another phone, or from it. */
    val transfer by lazy { Transfer(this) }

    /** The settings of a list that the screen for them shows, and what is asked over it. */
    var tabSettings by mutableStateOf<TabSettings?>(null)
        private set
    var asking by mutableStateOf<TabQuestion?>(null)
    private var changes = 0 // of tabSettings by the user

    /** The server that the screen for it shows. */
    var editing by mutableStateOf<Editing?>(null)
        private set

    private val said = Channel<(Context) -> String>(Channel.BUFFERED)

    /** What is to be said in passing, in the language of the window. */
    val sayings = said.receiveAsFlow()

    /** Keeps what is shown up to date for as long as it is looked at. */
    suspend fun follow() = coroutineScope {
        launch { Library.changes.collect { read() } }
        launch {
            Status.flow.collect {
                status = it
                readConnection()
            }
        }
    }

    private suspend fun read() {
        val (read, by, now) = asked { Triple(it.readLists(), it.readOrder(), it.readConnection()) } ?: return
        lists = read
        order = by
        connection = now
        if (read.none { it.id == tab }) tab = (read.find { l -> l.fastest || l.servers.any { it.chosen } } ?: read.lastOrNull())?.id
    }

    suspend fun readConnection() {
        connection = asked { it.readConnection() } ?: return
    }

    /** What the library says, on its own thread; null when it cannot, which must not bring the window down. */
    private suspend fun <T : Any> asked(what: (Vair) -> T): T? = try {
        Library.ask(what)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        EventLog.add("error ${e.message}")
        null
    }

    fun say(what: (Context) -> String) {
        said.trySend(what)
    }

    /** Does something with the library, and says what is wrong with it. */
    fun ask(what: (Vair) -> Unit) {
        viewModelScope.launch {
            try {
                Library.ask(what)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                say { Reasons.text(it, e.message.orEmpty()) }
            }
        }
    }

    /** A text came from another app or a QR code: it is shown on the main screen, to be added or not. */
    fun offer(text: String) {
        scanning = false
        editing?.takeIf { it.changed && Screen.Edit in screens }?.let {
            offered = text // it is shown when the server is saved or left
            it.leaving = true
            return
        }
        screens.clear()
        raised = false
        over = Over.Enter(text)
    }

    /** What came while a server was being edited. */
    private var offered: String? = null

    private fun leaveEditing() {
        screens.remove(Screen.Edit)
        offered?.let(::offer)
        offered = null
    }

    /** Reads the QR code in a picture. */
    fun offer(files: ContentResolver, picture: Uri) {
        viewModelScope.launch {
            val text = withContext(Dispatchers.Default) {
                try {
                    QrCode.read(files, picture)
                } catch (e: IOException) {
                    null // it is not there any more
                }
            }
            if (text != null) offer(text) else say { it.getString(R.string.no_code) }
        }
    }

    /** Takes the servers and the subscriptions out of a text. */
    fun add(text: String) = ask { vair ->
        val added = JSONObject(vair.add(text))
        val servers = added.getInt("servers")
        val subscriptions = added.optJSONArray("subscriptions")
        when {
            servers > 0 -> {
                viewModelScope.launch { tab = Libvair.Own }
                say { it.resources.getQuantityString(R.plurals.servers_added, servers, servers) }
            }
            // The list shows how it loads.
            subscriptions != null -> viewModelScope.launch { tab = subscriptions.getString(0) }
            added.getInt("known") > 0 -> say { it.getString(R.string.known_already) }
            else -> say { it.getString(R.string.nothing_found) }
        }
    }

    /** Checks the servers of a list, or the one with the key. */
    fun check(list: String, key: String = "", what: Wanted = wanted) = ask { it.check(list, key, what.speed, what.exit, what.services) }

    /** Shows the link of a server as a QR code. */
    fun showCode(list: String, server: Server) {
        viewModelScope.launch { over = Over.Code(server.name, asked { it.link(list, server.key) } ?: return@launch) }
    }

    /** Reads the settings of a list. With the list gone their screens are left. */
    suspend fun readTab(list: String) {
        val before = changes
        val read = try {
            Library.ask { it.readTab(list) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            EventLog.add("error ${e.message}")
            return
        }
        if (read == null) screens.removeAll { it is Screen.Tab || it is Screen.Exclusions }
        if (before == changes) tabSettings = read // or the user is ahead of what was read
    }

    /** Shows the settings of a list as they will be, and has them so. */
    fun change(now: TabSettings, what: (Vair) -> Unit) {
        changes++
        tabSettings = now
        ask(what)
    }

    /** Adds the addresses to a list. What cannot be added stays in its place, to be corrected. */
    fun addSource(list: String, addresses: String) = ask {
        it.addSource(list, addresses)
        viewModelScope.launch { asking = null }
    }

    /** Shows the address of a source as a QR code. */
    fun showCode(list: String, source: TabSettings.Source) {
        viewModelScope.launch { asking = TabQuestion.Code(source.title, asked { it.address(list, source.id) } ?: return@launch) }
    }

    /** The connections there are, for as long as somebody looks at them: what has ended is forgotten afterwards. */
    suspend fun watchConnections(show: (List<Used>) -> Unit) {
        try {
            asked { it.watchConnections(true) }
            while (true) {
                withFrameMillis { } // not while the window is hidden
                asked { it.readConnections() }?.let(show)
                delay(1000)
            }
        } finally {
            Library.later { it.watchConnections(false) }
        }
    }

    /** Asks for the address the sites see, through the server. */
    fun askExit() {
        if (!askingExit) long({ askingExit = it }) { it.askExit() }
    }

    /** Has Auto go over to another server. The one there is stays until another has answered. */
    fun switchServer() {
        if (!switching) long({ switching = it }) { it.switchServer() }
    }

    /** Looks for what gets out of the phone around the VPN. */
    fun checkLeaks() {
        val blocked = status.lockdown == true
        if (!checkingLeaks) long({ checkingLeaks = it }) { it.checkLeaks(blocked) }
    }

    /** Does what takes the library some seconds, beside the rest, and then the rest of it if nothing went wrong. */
    fun long(busy: (Boolean) -> Unit, then: () -> Unit = {}, what: (Vair) -> Unit) {
        busy(true)
        viewModelScope.launch {
            try {
                val vair = Library.ask { it }
                withContext(Dispatchers.IO) { what(vair) }
                then()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                say { Reasons.text(it, e.message.orEmpty()) }
            } finally {
                busy(false)
            }
            readConnection()
        }
    }

    /** Shows the fields of a server. */
    fun edit(list: String, server: Server) {
        val subscription = if (list == Libvair.Own) "" else lists?.find { it.id == list }?.title.orEmpty()
        viewModelScope.launch {
            try {
                editing = Editing(list, server.key, subscription, ServerForm(Library.ask { it.form(list, server.key) }))
                screens.add(Screen.Edit)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                say { Reasons.text(it, e.message.orEmpty()) }
            }
        }
    }

    /** Puts the edited server in the place of the old one. */
    fun saveServer() {
        val it = editing ?: return
        ask { vair ->
            val list = vair.edit(it.list, it.key, it.form.json)
            viewModelScope.launch {
                tab = list
                if (editing === it) leaveEditing()
            }
        }
    }

    /** One screen back. A server that was changed and not saved is asked about first. */
    fun back() {
        val it = editing.takeIf { screens.lastOrNull() == Screen.Edit }
        when {
            it == null -> screens.removeLastOrNull()
            it.changed && !it.leaving -> it.leaving = true
            else -> leaveEditing()
        }
    }

    suspend fun readSettings() {
        settings = asked { it.readSettings() } ?: return
    }

    suspend fun report(context: Context): String? = asked { Report.text(context, it) }

    /** Keeps other settings; they are the next connection's. */
    fun set(change: VpnSettings.() -> VpnSettings) {
        val now = settings?.change() ?: return
        settings = now
        viewModelScope.launch {
            // As the library keeps them: it makes up a password, and corrects what cannot be.
            val kept = asked { vair ->
                try {
                    vair.set(now.json())
                } catch (e: Exception) {
                    say { Reasons.text(it, e.message.orEmpty()) }
                }
                vair.readSettings()
            }
            if (kept != null && settings === now) settings = kept
            readConnection()
        }
    }
}
