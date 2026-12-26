package io.github.lm705.vair.ui

import io.github.lm705.vair.libvair.Vair

/** What the screens ask of Android: MainActivity does it. */
interface Actions {
    fun connect()
    fun disconnect()

    /** Makes the try that was put off. */
    fun tryAgain()
    fun vpnSettings()
    fun autostart()

    /** Adds what is in the clipboard. */
    fun paste()

    /** Reads a QR code: with the camera, or in a picture the user chooses. */
    fun scan()
    fun scanPicture()

    /** Copies a link or an address: a secret, which Android does not show as it is copied. */
    fun copy(secret: (Vair) -> String)
    fun copyLog()

    /** Gives a report to the app the user picks for it, or copies it. */
    fun sendReport(text: String)
    fun copyReport(text: String)
    fun askExit()

    /** Asks the user where to put the file for another phone, and which one to take. */
    fun saveFile()
    fun openFile()

    fun browse(address: String)

    /** Another theme or language. */
    fun look(theme: String? = null, language: String? = null)
}
