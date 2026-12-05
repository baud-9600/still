package com.kongeskog.still.bridge

import android.content.Context
import com.kongeskog.still.bridge.rust.runCoreSelfCheck
import com.kongeskog.still.bridge.rust.runLiveConnectCheck
import java.io.File

data class SpikeStep(val name: String, val ok: Boolean, val detail: String)

/**
 * On-device verification that Still's Rust core (`libstill_ffi.so`), post-quantum-safe
 * encrypted SQLite + attachment vault, `ZeroAlloc` scrubbing allocator, ML-KEM-1024,
 * and `libsignal-net` BoringSSL TLS 1.3 all run cleanly in a minified release build.
 */
object Spike {
    fun run(context: Context? = null, report: (SpikeStep) -> Unit) {
        if (context != null) {
            var kyberBytes = 0u
            step(report, "Rust core (BoltFFI + PQ DB + Vault + ZeroAlloc)") {
                val dbFile = File(context.cacheDir, "still-rust-check.db")
                try {
                    dbFile.delete()
                    File("${dbFile.path}-wal").delete()
                    File("${dbFile.path}-shm").delete()
                    val diag = DbKeyStore.withKey(context, "still-rust-spike.key") { key ->
                        runCoreSelfCheck(dbFile.absolutePath, key)
                    }
                    check(diag.dbRoundtripOk) { "encrypted DB & vault round-trip failed" }
                    check(diag.wrongKeyRejected) { "wrong DB key was not rejected" }
                    check(diag.zeroizingAllocActive) { "ZeroAlloc not active" }
                    kyberBytes = diag.kyber1024PubBytes
                    "SQLite ${diag.sqliteVersion} (${diag.codecVersion}, ${diag.cipherSuite}), ${diag.signalChatHost}"
                } finally {
                    dbFile.delete()
                    File("${dbFile.path}-wal").delete()
                    File("${dbFile.path}-shm").delete()
                }
            }
            step(report, "Post-quantum prekey (ML-KEM-1024)") {
                check(kyberBytes >= 1568u) { "unexpected ML-KEM-1024 key size $kyberBytes" }
                "public key $kyberBytes bytes (libsignal Rust)"
            }
        }
        step(report, "Connect to Signal (Rust libsignal-net)") {
            runLiveConnectCheck()
        }
    }

    private fun step(report: (SpikeStep) -> Unit, name: String, block: () -> String) {
        val result = try {
            SpikeStep(name, true, block())
        } catch (t: Throwable) {
            android.util.Log.e("StillSpike", name, t)
            SpikeStep(name, false, "${t.javaClass.simpleName}: ${t.message}")
        }
        android.util.Log.i("StillSpike", "${if (result.ok) "OK" else "FAIL"} ${result.name}: ${result.detail}")
        report(result)
    }
}
