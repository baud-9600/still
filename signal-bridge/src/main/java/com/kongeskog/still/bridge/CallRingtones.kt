package com.kongeskog.still.bridge

import android.content.Context
import android.media.AudioAttributes
import android.media.Ringtone
import android.media.RingtoneManager
import android.net.Uri
import android.util.Log

/**
 * Storage, enumeration, and playback for Still's customizable incoming-call ringtone.
 *
 * Supports the device's default ringtone, silent mode, or any built-in phone ringtone from
 * [RingtoneManager] (the same ringtone catalog used by Android / Mudita Kompakt Phone).
 */
object CallRingtones {
    private const val TAG = "StillRingtone"
    private const val PREFS = "still_call_ringtone"
    private const val KEY_MODE = "mode"
    private const val KEY_URI = "uri"
    private const val KEY_LABEL = "label"

    const val MODE_DEFAULT = "default"
    const val MODE_SILENT = "silent"
    const val MODE_SYSTEM = "system"

    data class Selection(
        val mode: String,
        val uri: String?,
        val label: String?,
    )

    data class SystemRingtone(
        val title: String,
        val uri: String,
    )

    class Handle internal constructor(
        private val ringtone: Ringtone? = null,
    ) {
        fun stop() {
            try { ringtone?.stop() } catch (_: Throwable) { }
        }
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun current(context: Context): Selection {
        val p = prefs(context)
        val mode = p.getString(KEY_MODE, MODE_DEFAULT) ?: MODE_DEFAULT
        if (mode != MODE_DEFAULT && mode != MODE_SILENT && mode != MODE_SYSTEM) {
            return Selection(MODE_DEFAULT, null, null)
        }
        return Selection(mode, p.getString(KEY_URI, null), p.getString(KEY_LABEL, null))
    }

    fun selectDefault(context: Context) {
        prefs(context).edit()
            .putString(KEY_MODE, MODE_DEFAULT)
            .remove(KEY_URI)
            .remove(KEY_LABEL)
            .apply()
    }

    fun selectSilent(context: Context) {
        prefs(context).edit()
            .putString(KEY_MODE, MODE_SILENT)
            .remove(KEY_URI)
            .remove(KEY_LABEL)
            .apply()
    }

    fun selectSystem(context: Context, uri: String, title: String) {
        prefs(context).edit()
            .putString(KEY_MODE, MODE_SYSTEM)
            .putString(KEY_URI, uri)
            .putString(KEY_LABEL, title)
            .apply()
    }

    /** Lists the device's built-in phone ringtones (same catalog as Android/Kompakt Phone). */
    fun systemRingtones(context: Context): List<SystemRingtone> {
        val out = ArrayList<SystemRingtone>()
        try {
            val mgr = RingtoneManager(context.applicationContext).apply {
                setType(RingtoneManager.TYPE_RINGTONE)
            }
            mgr.cursor?.use { cursor ->
                while (cursor.moveToNext()) {
                    val title = cursor.getString(RingtoneManager.TITLE_COLUMN_INDEX)?.trim()
                    val uri = mgr.getRingtoneUri(cursor.position)?.toString()
                    if (!title.isNullOrEmpty() && !uri.isNullOrEmpty()) {
                        out.add(SystemRingtone(title, uri))
                    }
                }
            }
        } catch (t: Throwable) {
            Log.w(TAG, "Could not list system ringtones: ${t.javaClass.simpleName}")
        }
        return out
    }

    /** Plays the currently selected ringtone (looping for incoming calls, one-shot for previews). */
    fun play(context: Context, looping: Boolean): Handle? {
        val sel = current(context)
        return when (sel.mode) {
            MODE_SILENT -> null
            MODE_SYSTEM -> sel.uri?.let { playUri(context, Uri.parse(it), looping) } ?: playDefault(context, looping)
            else -> playDefault(context, looping)
        }
    }

    private fun playDefault(context: Context, looping: Boolean): Handle? {
        val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE) ?: return null
        return playUri(context, uri, looping)
    }

    private fun playUri(context: Context, uri: Uri, looping: Boolean): Handle? = try {
        RingtoneManager.getRingtone(context.applicationContext, uri)?.let { rt ->
            rt.audioAttributes = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                .build()
            rt.isLooping = looping
            rt.play()
            Handle(ringtone = rt)
        }
    } catch (t: Throwable) {
        Log.w(TAG, "Could not play ringtone URI: ${t.javaClass.simpleName}")
        null
    }
}
