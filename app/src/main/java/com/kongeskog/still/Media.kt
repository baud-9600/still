package com.kongeskog.still

import android.content.Context
import android.content.Intent
import android.media.MediaDataSource
import android.media.MediaPlayer
import android.media.MediaRecorder
import android.net.Uri
import android.provider.OpenableColumns
import android.webkit.MimeTypeMap
import androidx.compose.runtime.mutableStateOf
import androidx.core.content.FileProvider
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.util.UUID

private const val MAX_IMPORT_BYTES = 100L * 1024L * 1024L

/** Ephemeral staging dir for freshly picked/recorded files before Rust vaults & deletes them. */
private fun outboxDir(context: Context) = File(context.cacheDir, "outbox").apply { mkdirs() }

/** Deletes any temporary decrypted copies handed to external viewer apps. */
fun clearOpenCache(context: Context) {
    File(context.cacheDir, "open").deleteRecursively()
}

/** Sweeps stale plaintext staging files left behind if a previous send/record crashed. */
fun clearOutboxCache(context: Context) {
    File(context.cacheDir, "outbox").deleteRecursively()
}

class Imported(val path: String, val contentType: String, val name: String?)

/** Copies a picked document into ephemeral staging (capped at Signal's 100 MiB limit) so Rust can vault it. */
fun importUri(context: Context, uri: Uri): Imported? {
    val resolver = context.contentResolver
    val type = resolver.getType(uri) ?: "application/octet-stream"
    val name = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
        if (it.moveToFirst()) it.getString(0) else null
    }
    val extension = MimeTypeMap.getSingleton().getExtensionFromMimeType(type) ?: name?.substringAfterLast('.', "bin") ?: "bin"
    val target = File(outboxDir(context), "out-${System.currentTimeMillis()}-${UUID.randomUUID().toString().take(8)}.$extension")
    return try {
        var total = 0L
        val buf = ByteArray(64 * 1024)
        resolver.openInputStream(uri)?.use { input ->
            FileOutputStream(target).use { out ->
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    total += n
                    if (total > MAX_IMPORT_BYTES) {
                        target.delete()
                        return null
                    }
                    out.write(buf, 0, n)
                }
            }
        }
        if (total > 0L) Imported(target.path, type, name) else {
            target.delete()
            null
        }
    } catch (_: Exception) {
        target.delete()
        null
    }
}

/** Hands an already-materialized file to whichever app can show it, deleting ephemeral files if launch fails. */
fun launchFileViewer(context: Context, file: File, contentType: String, ephemeral: Boolean): Boolean = try {
    val uri = FileProvider.getUriForFile(context, "${context.packageName}.files", file)
    context.startActivity(
        Intent(Intent.ACTION_VIEW).setDataAndType(uri, contentType).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),
    )
    true
} catch (_: Exception) {
    if (ephemeral) file.delete()
    false
}

/** Records one voice note at a time, in the AAC format Signal uses for them. */
class VoiceRecorder(private val context: Context) {
    private var recorder: MediaRecorder? = null
    private var file: File? = null
    /** When the current recording began, or null. Compose state, so the composer follows it. */
    val since = mutableStateOf<Long?>(null)

    fun start(): Boolean = try {
        val target = File(outboxDir(context), "out-${System.currentTimeMillis()}-${UUID.randomUUID().toString().take(8)}.m4a")
        recorder = MediaRecorder(context).apply {
            setAudioSource(MediaRecorder.AudioSource.MIC)
            setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
            setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
            setAudioChannels(1)
            setAudioSamplingRate(44_100)
            setAudioEncodingBitRate(32_000)
            setOutputFile(target.path)
            prepare()
            start()
        }
        file = target
        since.value = System.currentTimeMillis()
        true
    } catch (_: Exception) {
        release()
        false
    }

    /** Ends the recording and returns its file, or null if nothing usable was recorded. */
    fun finish(): File? {
        val result = file
        val ok = try {
            recorder?.stop()
            true
        } catch (_: Exception) {
            false // stopped before any audio arrived
        }
        release()
        if (!ok || result == null || result.length() == 0L) {
            result?.delete()
            return null
        }
        return result
    }

    fun cancel() {
        try { recorder?.stop() } catch (_: Exception) { }
        file?.delete()
        release()
    }

    private fun release() {
        recorder?.release()
        recorder = null
        file = null
        since.value = null
    }
}

/** Plays one voice note at a time, decrypting `.stla` off the main thread into a zeroizing [MediaDataSource]. */
class VoicePlayer {
    private var player: MediaPlayer? = null
    private var pendingJob: Job? = null
    /** The attachment that is playing, or null. */
    val playing = mutableStateOf<Long?>(null)

    fun toggle(scope: CoroutineScope, id: Long, path: String, readBytes: (String) -> ByteArray?) {
        val wasPlaying = playing.value == id
        stop()
        if (wasPlaying) return
        playing.value = id
        pendingJob = scope.launch {
            val bytes = if (path.endsWith(".stla")) {
                withContext(Dispatchers.IO) { readBytes(path) }
            } else {
                null
            }
            if (path.endsWith(".stla") && bytes == null) {
                stop()
                return@launch
            }
            if (playing.value != id) {
                bytes?.fill(0)
                return@launch
            }
            val mp = MediaPlayer()
            player = mp
            var dataSourceAttached = false
            try {
                if (bytes != null) {
                    val lock = Any()
                    var closed = false
                    mp.setDataSource(object : MediaDataSource() {
                        override fun getSize(): Long = bytes.size.toLong()
                        override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int {
                            if (position < 0) return -1
                            if (size <= 0) return 0
                            synchronized(lock) {
                                if (closed || position >= bytes.size) return -1
                                val count = minOf(size, (bytes.size - position).toInt())
                                System.arraycopy(bytes, position.toInt(), buffer, offset, count)
                                return count
                            }
                        }
                        override fun close() {
                            synchronized(lock) {
                                if (!closed) {
                                    closed = true
                                    bytes.fill(0)
                                }
                            }
                        }
                    })
                    dataSourceAttached = true
                } else {
                    mp.setDataSource(path)
                }
                mp.setOnCompletionListener { stop() }
                mp.setOnErrorListener { _, _, _ -> stop(); true }
                withContext(Dispatchers.IO) { mp.prepare() }
                if (playing.value != id || player !== mp) {
                    stop()
                    return@launch
                }
                mp.start()
            } catch (_: Exception) {
                if (!dataSourceAttached) bytes?.fill(0)
                stop()
            }
        }
    }

    fun stop() {
        pendingJob?.cancel()
        pendingJob = null
        val mp = player
        player = null
        playing.value = null
        try { mp?.release() } catch (_: Exception) { }
    }
}
