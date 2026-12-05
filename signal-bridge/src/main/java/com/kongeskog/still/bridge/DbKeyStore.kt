package com.kongeskog.still.bridge

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.KeyStore
import java.security.ProviderException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Post-quantum-safe symmetric key wrapper for Still's encrypted SQLite database.
 *
 * Uses a hardware-backed Android Keystore **AES-256-GCM** key (StrongBox preferred with TEE
 * fallback; no RSA or EC key wrapping) to seal a 256-bit CSPRNG database key on disk with
 * versioned, AAD-authenticated metadata for cryptographic agility.
 */
internal object DbKeyStore {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "still.db.wrap.aes256gcm.v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val GCM_TAG_BYTES = GCM_TAG_BITS / 8
    private const val RAW_KEY_BYTES = 32
    private const val FORMAT_VERSION: Byte = 1
    private val MAGIC = byteArrayOf('S'.code.toByte(), 'T'.code.toByte(), 'L'.code.toByte(), 'K'.code.toByte())
    private const val CIPHER_SUITE = "sqlcipher-v4-aes256-hmac-sha512"

    /**
     * Unwraps (or creates) the 256-bit raw database key stored in [fileName] under
     * `context.noBackupFilesDir`, runs [block] with it, and zeroes the key buffer in `finally`.
     */
    fun <T> withKey(context: Context, fileName: String = "still-db.key", block: (ByteArray) -> T): T {
        val raw = loadOrCreate(context, fileName)
        return try {
            block(raw)
        } finally {
            raw.fill(0)
        }
    }

    @Synchronized
    private fun loadOrCreate(context: Context, fileName: String): ByteArray {
        val dir = context.noBackupFilesDir.apply { mkdirs() }
        val file = File(dir, fileName)
        if (file.exists()) {
            val existingKey = existingWrappingKey()
                ?: throw IllegalStateException("Android Keystore wrapping key missing while $fileName exists")
            return unwrap(existingKey, file.readBytes())
        }
        val wrappingKey = getOrCreateWrappingKey()
        val raw = ByteArray(RAW_KEY_BYTES).also { SecureRandom().nextBytes(it) }
        val tmp = File(dir, "$fileName.tmp")
        try {
            val wrapped = wrap(wrappingKey, raw)
            FileOutputStream(tmp).use { out ->
                out.write(wrapped)
                out.fd.sync()
            }
            Files.move(
                tmp.toPath(),
                file.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING,
            )
            runCatching {
                FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
            }
            return raw
        } catch (t: Throwable) {
            raw.fill(0)
            tmp.delete()
            throw t
        }
    }

    private fun existingWrappingKey(): SecretKey? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return ks.getKey(KEY_ALIAS, null) as? SecretKey
    }

    private fun getOrCreateWrappingKey(): SecretKey {
        existingWrappingKey()?.let { return it }

        fun generate(strongBox: Boolean): SecretKey {
            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setIsStrongBoxBacked(strongBox)
                .build()
            return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).run {
                init(spec)
                generateKey()
            }
        }

        return try {
            generate(strongBox = true)
        } catch (_: StrongBoxUnavailableException) {
            generate(strongBox = false)
        } catch (_: ProviderException) {
            generate(strongBox = false)
        }
    }

    private fun headerBytes(): ByteArray {
        val suiteBytes = CIPHER_SUITE.toByteArray(Charsets.UTF_8)
        return ByteArrayOutputStream().also { out ->
            DataOutputStream(out).apply {
                write(MAGIC)
                writeByte(FORMAT_VERSION.toInt())
                writeByte(suiteBytes.size)
                write(suiteBytes)
            }
        }.toByteArray()
    }

    private fun wrap(wrappingKey: SecretKey, rawKey: ByteArray): ByteArray {
        val header = headerBytes()
        val cipher = Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.ENCRYPT_MODE, wrappingKey)
            updateAAD(header)
        }
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(rawKey)
        return ByteArrayOutputStream().also { out ->
            DataOutputStream(out).apply {
                write(header)
                writeByte(iv.size)
                write(iv)
                writeInt(ciphertext.size)
                write(ciphertext)
            }
        }.toByteArray()
    }

    private fun unwrap(wrappingKey: SecretKey, blob: ByteArray): ByteArray {
        val input = DataInputStream(ByteArrayInputStream(blob))
        val magic = ByteArray(4).also { input.readFully(it) }
        check(magic.contentEquals(MAGIC)) { "Unexpected key blob magic" }
        val version = input.readByte()
        check(version == FORMAT_VERSION) { "Unsupported key blob version $version" }
        val suiteLen = input.readUnsignedByte()
        check(suiteLen in 1..64) { "Unexpected key suite length $suiteLen" }
        val suiteBytes = ByteArray(suiteLen).also { input.readFully(it) }
        check(String(suiteBytes, Charsets.UTF_8) == CIPHER_SUITE) { "Unexpected key cipher suite" }
        val header = ByteArrayOutputStream().also { out ->
            DataOutputStream(out).apply {
                write(magic)
                writeByte(version.toInt())
                writeByte(suiteLen)
                write(suiteBytes)
            }
        }.toByteArray()

        val ivLen = input.readUnsignedByte()
        check(ivLen in 12..16) { "Unexpected GCM IV length $ivLen" }
        val iv = ByteArray(ivLen).also { input.readFully(it) }
        val ctLen = input.readInt()
        check(ctLen == RAW_KEY_BYTES + GCM_TAG_BYTES) { "Unexpected wrapped key ciphertext length $ctLen" }
        val ciphertext = ByteArray(ctLen).also { input.readFully(it) }
        check(input.available() == 0) { "Unexpected trailing bytes in wrapped key blob" }

        val cipher = Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, wrappingKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            updateAAD(header)
        }
        val raw = cipher.doFinal(ciphertext)
        check(raw.size == RAW_KEY_BYTES) { "Unexpected unwrapped database key length ${raw.size}" }
        return raw
    }
}
