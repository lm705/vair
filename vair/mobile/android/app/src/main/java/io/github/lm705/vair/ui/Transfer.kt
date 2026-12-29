package io.github.lm705.vair.ui

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Packed
import io.github.lm705.vair.libvair.Libvair
import io.github.lm705.vair.ui.settings.Screen
import java.io.ByteArrayOutputStream
import java.io.IOException
import org.json.JSONObject

/** The file with the servers and the settings: one that is made for another phone, and one that came from it. */
class Transfer(private val model: Model) {
    /** What the file is sealed with; made up, and the user may have another one. */
    var password by mutableStateOf(Libvair.password())
    val short get() = password.trim().codePointCount(0, password.trim().length) < Libvair.ShortestPassword

    var busy by mutableStateOf(false)
        private set

    /** The user has been asked where to put the file. The password they saw is this one, and not of a Vair started since. */
    var asked = false

    private var file = ByteArray(0)

    /** The password of the file that came, as it is typed. */
    var typed by mutableStateOf("")

    /** What is in it, once it is open. */
    var inside by mutableStateOf<Packed?>(null)
        private set

    fun save(files: ContentResolver, to: Uri) {
        val seen = asked
        asked = false
        model.long({ busy = it }, { model.say { it.getString(R.string.transfer_saved) } }) { vair ->
            try {
                if (!seen) throw IOException("Vair was closed meanwhile")
                val made = vair.pack(password)
                (files.openOutputStream(to, "wt") ?: throw IOException(LOST)).use { it.write(made) }
                if (!read(files, to).contentEquals(made)) throw IOException("the file was not written whole")
            } catch (e: Exception) {
                runCatching { DocumentsContract.deleteDocument(files, to) } // none is better than one that does not open
                throw e
            }
        }
    }

    fun bring(files: ContentResolver, from: Uri) = model.long({ busy = it }, { model.screens.add(Screen.Brought) }) {
        val came = read(files, from)
        Libvair.checkFile(came)
        file = came
        typed = ""
        inside = null
    }

    fun open() = model.long({ busy = it }) { inside = Packed(JSONObject(it.unpack(file, typed))) }

    fun take(lists: Boolean, settings: Boolean) = model.long({ busy = it }, {
        model.say { it.getString(R.string.transfer_taken) }
        model.screens.clear()
        file = ByteArray(0)
        typed = ""
        inside = null
    }) { it.take(file, typed, lists, settings) }

    private fun read(files: ContentResolver, from: Uri): ByteArray = (files.openInputStream(from) ?: throw IOException(LOST)).use { input ->
        val out = ByteArrayOutputStream()
        val part = ByteArray(1 shl 16)
        while (out.size() <= Libvair.LargestFile) { // of one that is larger the library says that it is not Vair's
            val n = input.read(part)
            if (n < 0) break
            out.write(part, 0, n)
        }
        out.toByteArray()
    }

    private companion object {
        const val LOST = "the file could not be opened"
    }
}
