package io.github.lm705.vair.ui

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.FileProvider
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Look
import io.github.lm705.vair.libvair.Vair
import io.github.lm705.vair.ui.theme.isDark
import io.github.lm705.vair.vpn.Autostart
import io.github.lm705.vair.vpn.EventLog
import io.github.lm705.vair.vpn.VairVpn
import java.io.File
import java.io.IOException
import java.time.LocalDate
import kotlinx.coroutines.launch

/** The window, and what its screens ask of Android. */
class MainActivity : ComponentActivity(), Actions {
    private val model: Model by viewModels()
    private val look by lazy { Look(this) }
    private var theme by mutableStateOf("")

    /** Android asks the user once whether Vair may make a VPN connection. */
    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) VairVpn.start(this) else model.say { c -> c.getString(R.string.not_allowed) }
    }

    /** Without it the connection is the same, and only has no notification to be seen by. */
    private val notifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) { start() }

    private val camera = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        if (it) model.scanning = true else model.say { c -> c.getString(R.string.camera_not_allowed) }
    }

    /** Android's own window for it: Vair sees the picture chosen, and no other. */
    private val picture = registerForActivityResult(ActivityResultContracts.PickVisualMedia()) {
        if (it != null) model.offer(contentResolver, it)
    }

    /** Android's own windows again: Vair is given the one file, and needs no permission for the others. */
    private val place = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) {
        if (it != null) model.transfer.save(contentResolver, it)
    }
    private val file = registerForActivityResult(ActivityResultContracts.OpenDocument()) {
        if (it != null) model.transfer.bring(contentResolver, it)
    }

    override fun attachBaseContext(base: Context) = super.attachBaseContext(Look.speaking(base))

    override fun onCreate(saved: Bundle?) {
        super.onCreate(saved)
        theme = look.theme
        if (saved == null) take(intent)
        setContent {
            val dark = isDark(theme)
            val darkBars = dark || model.scanning
            LaunchedEffect(darkBars) {
                val clear = android.graphics.Color.TRANSPARENT
                val bars = if (darkBars) SystemBarStyle.dark(clear) else SystemBarStyle.light(clear, clear)
                enableEdgeToEdge(bars, bars)
            }
            // What is a secret is not kept in the pictures of the last apps.
            val secret = model.hasSecrets
            LaunchedEffect(secret) { if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(!secret) }
            App(model, this, dark)
        }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { model.follow() }
                launch { model.sayings.collect { Toast.makeText(this@MainActivity, it(this@MainActivity), Toast.LENGTH_LONG).show() } }
                VairVpn.wake()
                model.autostart = Autostart.allowed(this@MainActivity) // the user may come from where it is turned on
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        take(intent)
    }

    /** A link opened with Vair, or a text shared with it. */
    private fun take(intent: Intent) {
        if (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return // it was taken then
        val text = when (intent.action) {
            Intent.ACTION_VIEW -> intent.dataString
            Intent.ACTION_SEND -> intent.getStringExtra(Intent.EXTRA_TEXT)
            else -> null
        }
        if (!text.isNullOrBlank()) model.offer(text.trim())
    }

    override fun connect() {
        if (!model.connection.ready) return model.say { it.getString(R.string.why_nothing_chosen) }
        val notify = Manifest.permission.POST_NOTIFICATIONS
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(notify) != PackageManager.PERMISSION_GRANTED && !look.askedToNotify) {
            look.askedToNotify = true
            notifications.launch(notify)
        } else {
            start()
        }
    }

    private fun start() {
        val question = VpnService.prepare(this)
        if (question == null) VairVpn.start(this) else consent.launch(question)
    }

    override fun disconnect() = VairVpn.stop(this)

    override fun tryAgain() = VairVpn.wake()

    override fun askExit() = model.askExit()

    override fun vpnSettings() = open(Intent(Settings.ACTION_VPN_SETTINGS))

    override fun autostart() = open(Autostart.settings)

    override fun browse(address: String) = open(Intent(Intent.ACTION_VIEW, address.toUri()))

    private fun open(what: Intent) = try {
        startActivity(what)
    } catch (_: ActivityNotFoundException) {
        model.say { it.getString(R.string.nothing_opens) }
    }

    override fun paste() {
        val clip = getSystemService(ClipboardManager::class.java).primaryClip
        model.add(clip?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty())
    }

    override fun scan() {
        val needed = Manifest.permission.CAMERA
        if (checkSelfPermission(needed) == PackageManager.PERMISSION_GRANTED) model.scanning = true else camera.launch(needed)
    }

    override fun scanPicture() = picture.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))

    override fun saveFile() {
        model.transfer.asked = true
        ask(place, "Vair_${LocalDate.now()}.vair")
    }

    override fun openFile() = ask(file, arrayOf("*/*")) // no phone knows the kind

    private fun <T> ask(window: ActivityResultLauncher<T>, what: T) = try {
        window.launch(what)
    } catch (_: ActivityNotFoundException) {
        model.say { it.getString(R.string.nothing_opens) }
    }

    override fun copy(secret: (Vair) -> String) = model.ask { copy(secret(it), true) }

    override fun copyLog() = copy(EventLog.lines.value.joinToString("\n"), false)

    /** As a file: it is longer than a message may be. */
    override fun sendReport(text: String) {
        val file = File(cacheDir, "report/Vair_report.txt")
        try {
            file.parentFile?.mkdirs()
            file.writeText(text)
        } catch (e: IOException) {
            return model.say { e.message.orEmpty() }
        }
        val uri = FileProvider.getUriForFile(this, "$packageName.shared", file)
        val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        send.clipData = ClipData.newRawUri(null, uri) // or the window that asks where to may not read it
        open(Intent.createChooser(send, null).putExtra(Intent.EXTRA_EXCLUDE_COMPONENTS, arrayOf(componentName)))
    }

    override fun copyReport(text: String) = copy(text, false)

    private fun copy(text: String, secret: Boolean) {
        val clip = ClipData.newPlainText("Vair", text)
        if (secret) {
            val sensitive = if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE else "android.content.extra.IS_SENSITIVE"
            clip.description.extras = PersistableBundle().apply { putBoolean(sensitive, true) }
        }
        getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
        if (Build.VERSION.SDK_INT < 33) model.say { it.getString(R.string.copied) } // later ones say it themselves
    }

    override fun look(theme: String?, language: String?) {
        if (theme != null) {
            look.theme = theme
            this.theme = theme
        }
        if (language != null) {
            look.language = language
            recreate()
        }
    }
}
