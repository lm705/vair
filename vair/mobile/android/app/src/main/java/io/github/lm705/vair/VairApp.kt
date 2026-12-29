package io.github.lm705.vair

import android.app.Application
import io.github.lm705.vair.data.Crash
import io.github.lm705.vair.vpn.Status
import io.github.lm705.vair.vpn.VpnTile
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

class VairApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Crash.keep(this)
        Library.start(this)
        MainScope().launch { Status.flow.map { it.phase }.distinctUntilChanged().collect { VpnTile.changed(this@VairApp) } }
    }
}
