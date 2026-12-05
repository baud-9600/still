package com.kongeskog.still.bridge

import android.content.Context
import android.media.AudioAttributes
import android.media.MediaPlayer
import android.media.Ringtone
import android.media.RingtoneManager
import android.net.Uri
import android.provider.OpenableColumns
import android.util.Log
import java.io.File

/**
 * Storage, enumeration, and playback for Still's customizable incoming-call ringtone.
 *
 * Supports the device's default ringtone, silent mode, any built-in phone ringtone from
 * [RingtoneManager], or any custom audio/music file chosen via Android's document picker
 * (copied into app-private storage so it plays reliably over the lock screen and across reboots).
 */
object CallRingtones {
    private const val TAG = "StillRingtone"
    private const val PREFS = "still_call_ringtone"
    private const val KEY_MODE = "mode"
    private const val KEY_URI = "uri"
    private const val KEY_LABEL = "label"
    private const val CUSTOM_FILE = "call_ringtone.audio"
    private const val MAX_CUSTOM_BYTES = 32L * 1024L * 1024L

    const val MODE_DEFAULT = "default"
    const val MODE_SILENT = "silent"
    const val MODE_SYSTEM = "system"
    const val MODE_FILE = "file"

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
        private val mediaPlayer: MediaPlayer? = null,
    ) {
        fun stop() {
            try { ringtone?.stop() } catch (_: Throwable) { }
            try { mediaPlayer?.stop() } catch (_: Throwable) { }
            try { mediaPlayer?.release() } catch (_: Throwable) { }
        }
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun customFile(context: Context) =
        File(context.applicationContext.filesDir, CUSTOM_FILE)

    fun current(context: Context): Selection {
        val p = prefs(context)
        val mode = p.getString(KEY_MODE, MODE_DEFAULT) ?: MODE_DEFAULT
        if (mode == MODE_FILE && !customFile(context).exists()) {
            return Selection(MODE_DEFAULT, null, null)
        }
        return Selection(mode, p.getString(KEY_URI, null), p.getString(KEY_LABEL, null))
    }

    fun selectDefault(context: Context) {
        customFile(context).delete()
        prefs(context).edit()
            .putString(KEY_MODE, MODE_DEFAULT)
            .remove(KEY_URI)
            .remove(KEY_LABEL)
            .apply()
    }

    fun selectSilent(context: Context) {
        customFile(context).delete()
        prefs(context).edit()
            .putString(KEY_MODE, MODE_SILENT)
            .remove(KEY_URI)
            .remove(KEY_LABEL)
            .apply()
    }

    fun selectSystem(context: Context, uri: String, title: String) {
        customFile(context).delete()
        prefs(context).edit()
            .putString(KEY_MODE, MODE_SYSTEM)
            .putString(KEY_URI, uri)
            .putString(KEY_LABEL, title)
            .apply()
    }

    /** Copies a user-chosen audio/music document into app-private storage and selects it. */
    fun importAudioFile(context: Context, uri: Uri): String? {
        val resolver = context.applicationContext.contentResolver
        val displayName = try {
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0) else null
            }
        } catch (_: Throwable) {
            null
        }
        val cleanLabel = displayName
            ?.substringBeforeLast('.')
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: "Custom audio"

        val tmp = File(context.applicationContext.filesDir, "$CUSTOM_FILE.tmp")
        val target = customFile(context)
        try {
            var copied = 0L
            resolver.openInputStream(uri)?.use { input ->
                tmp.outputStream().use { output ->
                    val buf = ByteArray(16 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        copied += n
                        if (copied > MAX_CUSTOM_BYTES) {
                            throw IllegalArgumentException("Audio file exceeds 32 MB limit")
                        }
                        output.write(buf, 0, n)
                    }
                }
            } ?: return null
            if (copied == 0L) {
                tmp.delete()
                return null
            }
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
        } catch (t: Throwable) {
            tmp.delete()
            Log.w(TAG, "Could not import ringtone audio: ${t.javaClass.simpleName}")
            return null
        }

        prefs(context).edit()
            .putString(KEY_MODE, MODE_FILE)
            .remove(KEY_URI)
            .putString(KEY_LABEL, cleanLabel)
            .apply()
        return cleanLabel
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
            MODE_FILE -> playFile(context, customFile(context), looping) ?: playDefault(context, looping)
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

    private fun playFile(context: Context, file: File, looping: Boolean): Handle? {
        if (!file.exists()) return null
        val mp = MediaPlayer()
        return try {
            mp.setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                    .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                    .build(),
            )
            mp.setDataSource(file.absolutePath)
            mp.isLooping = looping
            mp.prepare()
            mp.start()
            Handle(mediaPlayer = mp)
        } catch (t: Throwable) {
            try { mp.release() } catch (_: Throwable) { }
            Log.w(TAG, "Could not play custom ringtone file: ${t.javaClass.simpleName}")
            null
        }
    }
}
