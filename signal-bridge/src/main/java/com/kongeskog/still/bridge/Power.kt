package com.kongeskog.still.bridge

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import com.kongeskog.still.bridge.rust.FfiPlatformPower
import java.util.concurrent.atomic.AtomicLong

/**
 * Keeps Still working while the phone sleeps: a reference-counted partial wake lock for
 * short bursts of crypto/network work, and a cancellable [AlarmManager]-backed sleeper
 * whose waits finish on time even in Android Doze. Bridged into `still-core` via [FfiPlatformPower].
 */
internal class Power(private val context: Context) : FfiPlatformPower {
    private val manager = context.getSystemService(PowerManager::class.java)
    private val alarms = context.getSystemService(AlarmManager::class.java)
    private val lock = manager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "still:work").apply {
        setReferenceCounted(true)
    }
    private val alarmLock = manager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "still:alarm").apply {
        setReferenceCounted(false)
    }

    private val monitor = Object()
    private val sleepGeneration = AtomicLong(0)
    private val action = "${context.packageName}.KEEP_ALIVE"
    private val alarmIntent = PendingIntent.getBroadcast(
        context, 0, Intent(action).setPackage(context.packageName),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )

    init {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                // Brief dedicated hold so the sleeper wakes and acquires its own lock cleanly.
                alarmLock.acquire(5_000)
                synchronized(monitor) { monitor.notifyAll() }
            }
        }
        val filter = IntentFilter(action)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            context.registerReceiver(receiver, filter)
        }
    }

    override fun isInteractive(): Boolean = manager.isInteractive

    /** Keeps the CPU on for at most [millis]; matched by [release]. */
    fun hold(millis: Long) = lock.acquire(millis)
    fun release() {
        try {
            if (lock.isHeld) lock.release()
        } catch (_: RuntimeException) {
            // Timeout already released this hold.
        }
    }

    override fun holdWakelock(millis: Long) = hold(millis)
    override fun releaseWakelock() = release()

    /** True once the user has exempted Still from battery optimisation, which Doze needs. */
    fun isUnrestricted(): Boolean = manager.isIgnoringBatteryOptimizations(context.packageName)

    /** The system dialog that asks for that exemption. */
    fun unrestrictedIntent(): Intent =
        Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:${context.packageName}"))

    /**
     * A plain thread sleep does not advance while the CPU is suspended. This one also sets
     * an alarm that wakes the phone at the target time. After Signal's `AlarmSleepTimer`.
     */
    override fun sleepAwake(millis: Long) {
        if (millis <= 0) return
        val gen = sleepGeneration.get()
        val target = SystemClock.elapsedRealtime() + millis
        try {
            if (alarms.canScheduleExactAlarms()) {
                alarms.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, target, alarmIntent)
            } else {
                alarms.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, target, alarmIntent)
            }
        } catch (e: SecurityException) {
            alarms.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, target, alarmIntent)
        }
        synchronized(monitor) {
            while (sleepGeneration.get() == gen) {
                val left = target - SystemClock.elapsedRealtime()
                if (left <= 0) break
                try {
                    monitor.wait(left)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
        }
    }

    override fun cancelSleep() {
        sleepGeneration.incrementAndGet()
        alarms.cancel(alarmIntent)
        synchronized(monitor) { monitor.notifyAll() }
    }
}
