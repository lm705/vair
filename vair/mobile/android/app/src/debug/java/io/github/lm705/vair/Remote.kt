package io.github.lm705.vair

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import androidx.activity.ComponentActivity
import androidx.compose.ui.node.RootForTest
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.text.AnnotatedString
import androidx.lifecycle.ViewModelProvider
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.Transfer
import io.github.lm705.vair.ui.scan.QrCode
import io.github.lm705.vair.vpn.EventLog
import java.io.File

/**
 * Presses the buttons of the window for a check over adb, where the phone does not let adb touch the screen:
 *
 *     am broadcast -n io.github.lm705.vair.debug/io.github.lm705.vair.Remote --es press Settings
 *
 * press and hold take the text or the description of what is there, type a text for the field there is or the one
 * called into, to the row to begin the list with, by the points to scroll by, picture a file of the app's to read
 * a QR code in, save and bring one to put the servers and the settings in or to take them from, font how large the letters are, crash what to say when crashing. The answer says what the window
 * shows (show) or the log (log). Of two things with one text the upper one is meant, which is composed last. Only
 * in the debug build.
 */
class Remote : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val nodes = windows().flatMap(::roots).flatMap { all(it.semanticsOwner.rootSemanticsNode) }
            .filter { !it.boundsInWindow.isEmpty }
        fun find(text: String) = if (text.isEmpty()) null else nodes.findLast { text in words(it) } ?: nodes.findLast { node -> words(node).any { text in it } }
        resultData = intent.getStringExtra("press")?.let { act(find(it)) { n -> n.config.getOrNull(SemanticsActions.OnClick)?.action } }
            ?: intent.getStringExtra("hold")?.let { act(find(it)) { n -> n.config.getOrNull(SemanticsActions.OnLongClick)?.action } }
            ?: intent.getStringExtra("type")?.let { text ->
                val into = intent.getStringExtra("into")
                act(nodes.findLast { SemanticsActions.SetText in it.config && (into == null || into in words(it)) }) { n ->
                    n.config.getOrNull(SemanticsActions.SetText)?.action?.let { set -> { set(AnnotatedString(text)) } }
                }
            }
            ?: intent.getStringExtra("to")?.let { row ->
                act(nodes.findLast { SemanticsActions.ScrollToIndex in it.config }) { n ->
                    n.config.getOrNull(SemanticsActions.ScrollToIndex)?.action?.let { to -> { to(row.toInt()) } }
                }
            }
            ?: intent.getStringExtra("by")?.let { points ->
                act(nodes.findLast { SemanticsActions.ScrollBy in it.config }) { n ->
                    n.config.getOrNull(SemanticsActions.ScrollBy)?.action?.let { by -> { by(0f, points.toFloat()) } }
                }
            }
            ?: intent.getStringExtra("picture")?.let { name ->
                val began = System.nanoTime()
                val text = QrCode.read(context.contentResolver, of(context, name))
                "${(System.nanoTime() - began) / 1_000_000} ms: $text"
            }
            ?: intent.getStringExtra("save")?.let { name -> transfer { it.asked = true; it.save(context.contentResolver, of(context, name)) } }
            ?: intent.getStringExtra("bring")?.let { name -> transfer { it.bring(context.contentResolver, of(context, name)) } }
            ?: intent.getStringExtra("font")?.let { scale ->
                for (view in windows()) with(view.context.resources) {
                    val larger = Configuration(configuration).apply { fontScale = scale.toFloat() }
                    @Suppress("DEPRECATION") // for a look at it, until the window is made anew
                    updateConfiguration(larger, displayMetrics)
                    view.dispatchConfigurationChanged(larger)
                }
                "done"
            }
            ?: intent.getStringExtra("crash")?.let { why ->
                Handler(Looper.getMainLooper()).post { throw IllegalStateException(why) }
                "soon"
            }
            ?: if (intent.hasExtra("log")) EventLog.lines.value.joinToString("\n") else
                nodes.map { words(it).joinToString(" | ") }.filter { it.isNotBlank() }.joinToString("\n")
    }

    /** The windows of the app. Before Android 10 there was no asking for them. */
    @SuppressLint("PrivateApi", "DiscouragedPrivateApi")
    private fun windows(): List<View> {
        if (Build.VERSION.SDK_INT >= 29) return WindowInspector.getGlobalWindowViews()
        val all = Class.forName("android.view.WindowManagerGlobal")
        @Suppress("UNCHECKED_CAST")
        return all.getDeclaredField("mViews").apply { isAccessible = true }.get(all.getMethod("getInstance").invoke(null)) as List<View>
    }

    private fun of(context: Context, name: String) = Uri.fromFile(File(context.filesDir, name))

    /** Does with a file of the app's what is done with one the user has chosen in Android's window. */
    private fun transfer(what: (Transfer) -> Unit): String {
        val window = windows().firstNotNullOfOrNull { it.findViewById<View>(android.R.id.content)?.context as? ComponentActivity } ?: return "no window"
        what(ViewModelProvider(window)[Model::class.java].transfer)
        return "done"
    }

    private fun act(found: SemanticsNode?, action: (SemanticsNode) -> (() -> Boolean)?): String {
        val does = generateSequence(found ?: return "not there") { it.parent }.firstNotNullOfOrNull(action)
        return if (does == null) "nothing to press" else if (does()) "done" else "refused"
    }

    private fun words(node: SemanticsNode): List<String> = with(node.config) {
        getOrNull(SemanticsProperties.ContentDescription).orEmpty() + getOrNull(SemanticsProperties.Text).orEmpty().map { it.text } +
            listOfNotNull(getOrNull(SemanticsProperties.EditableText)?.text)
    }

    private fun roots(view: View): List<RootForTest> =
        listOfNotNull(view as? RootForTest) + if (view is ViewGroup) (0 until view.childCount).flatMap { roots(view.getChildAt(it)) } else emptyList()

    private fun all(node: SemanticsNode): List<SemanticsNode> = listOf(node) + node.children.flatMap(::all)
}
