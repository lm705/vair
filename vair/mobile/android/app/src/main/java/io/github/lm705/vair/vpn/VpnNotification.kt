package io.github.lm705.vair.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.pm.ServiceInfo
import android.os.Build
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Look

/** The notification Android requires of a service that runs without a window. It shows the status. */
class VpnNotification(private val service: Service, private val open: PendingIntent, private val disconnect: PendingIntent) {
    fun show(status: Status) {
        // Whoever finds the phone must not take the protection off. Before Android 12 the service sees to it.
        val stop = Notification.Action.Builder(null, service.getString(R.string.disconnect), disconnect)
        if (Build.VERSION.SDK_INT >= 31) stop.setAuthenticationRequired(true)
        service.getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, Look.speaking(service).getString(R.string.channel), NotificationManager.IMPORTANCE_LOW),
        )
        val notification = Notification.Builder(service, CHANNEL)
            .setSmallIcon(R.drawable.ic_bird)
            .setContentTitle(status.title(service))
            .setContentText(status.problem ?: status.server)
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(stop.build())
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            service.startForeground(ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            service.startForeground(ID, notification)
        }
    }

    private companion object {
        const val CHANNEL = "vpn"
        const val ID = 1
    }
}
