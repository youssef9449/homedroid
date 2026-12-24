package dev.homedroid

import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The stored form of an encrypted secret: "hd1:" + base64(IV + ciphertext). Kept free of
 * Android, with the cipher passed in, so it can be tested.
 */
object SecretEnvelope {
    const val PREFIX = "hd1:"
    const val IV_BYTES = 12

    /** AES-GCM, or a stand-in in tests. [encrypt] picks its own IV and returns it with the ciphertext. */
    interface Sealer {
        fun encrypt(plain: ByteArray): Pair<ByteArray, ByteArray>
        fun decrypt(iv: ByteArray, sealed: ByteArray): ByteArray
    }

    fun seal(sealer: Sealer, value: String): String {
        val (iv, ct) = sealer.encrypt(value.toByteArray(Charsets.UTF_8))
        require(iv.size == IV_BYTES) { "unexpected IV length" }
        return PREFIX + Base64.getEncoder().encodeToString(iv + ct)
    }

    /** The plaintext, or null if [stored] isn't an envelope or doesn't decrypt. */
    fun open(sealer: Sealer, stored: String): String? {
        if (!stored.startsWith(PREFIX)) return null
        return try {
            val bytes = Base64.getDecoder().decode(stored.substring(PREFIX.length))
            if (bytes.size <= IV_BYTES) return null
            String(sealer.decrypt(bytes.copyOfRange(0, IV_BYTES), bytes.copyOfRange(IV_BYTES, bytes.size)), Charsets.UTF_8)
        } catch (_: Exception) { null }
    }
}

/** AES-256-GCM with a key that never leaves the AndroidKeyStore; usable without the user present. */
class KeystoreSealer : SecretEnvelope.Sealer {
    private val key: SecretKey by lazy {
        // The keystore generates symmetric keys from API 23 only; below that (Android 5/6)
        // SecretStore's defaultSealer catches this and falls back to SoftwareSealer.
        if (Build.VERSION.SDK_INT < 23) throw UnsupportedOperationException("AndroidKeyStore AES keys need API 23")
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(ALIAS, null) as? SecretKey) ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build())
            generateKey()
        }
    }

    override fun encrypt(plain: ByteArray): Pair<ByteArray, ByteArray> {
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        return c.iv to c.doFinal(plain)
    }

    override fun decrypt(iv: ByteArray, sealed: ByteArray): ByteArray =
        Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv)) }.doFinal(sealed)

    companion object { private const val ALIAS = "homedroid_secrets" }
}

/**
 * AES-256-GCM under a random software key kept in [prefs] (app-private storage): for phones
 * whose keystore can't hold an AES key (Android 5/6 generate keystore AES keys from API 23
 * only, and there KeyGenerator throws "AES implementation not found"). A rooted phone could
 * read the key, so this is weaker than [KeystoreSealer], but the secrets are never left in
 * plaintext in backups and dumps.
 */
class SoftwareSealer(prefs: SharedPreferences) : SecretEnvelope.Sealer {
    private val key: SecretKey by lazy {
        (prefs.getString(KEY, null)?.let { stored ->
            runCatching { SecretKeySpec(Base64.getDecoder().decode(stored), "AES") }.getOrNull()
        }?.takeIf { it.encoded.size == 32 })
            ?: KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also {
                prefs.edit().putString(KEY, Base64.getEncoder().encodeToString(it.encoded)).commit()
            }
    }

    override fun encrypt(plain: ByteArray): Pair<ByteArray, ByteArray> {
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        return c.iv to c.doFinal(plain)
    }

    override fun decrypt(iv: ByteArray, sealed: ByteArray): ByteArray =
        Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv)) }.doFinal(sealed)

    companion object { private const val KEY = "homedroid_software_key" }
}

/**
 * Secrets in [prefs], encrypted at rest under "<name>.enc". A plaintext value left by an older
 * version under "<name>" is encrypted on first read and then removed. The phone's best sealer
 * is picked once: the AndroidKeyStore when it can hold an AES key, else a software key in
 * app-private storage, else (only if even that fails) values stay in plaintext rather than
 * being lost.
 */
class SecretStore(private val prefs: SharedPreferences, sealer: SecretEnvelope.Sealer? = null) {
    private val sealer = sealer ?: defaultSealer(prefs)

    fun get(name: String): String? = synchronized(LOCK) {
        val plain = prefs.getString(name, null)
        prefs.getString("$name.enc", null)?.let { stored ->
            (try { sealer?.let { SecretEnvelope.open(it, stored) } } catch (_: Throwable) { null })?.let { value ->
                if (plain != null) prefs.edit().remove(name).apply()
                return value
            }
            warn("could not decrypt $name")
            return plain
        }
        if (plain != null) seal(plain)?.let { prefs.edit().putString("$name.enc", it).remove(name).commit() }
        plain
    }

    /** Stored encrypted but can't be read now (keystore trouble): callers must not replace it. */
    fun unreadable(name: String): Boolean = synchronized(LOCK) {
        prefs.getString("$name.enc", null)?.let { stored ->
            (try { sealer?.let { SecretEnvelope.open(it, stored) } } catch (_: Throwable) { null }) == null && prefs.getString(name, null) == null
        } == true
    }

    fun put(name: String, value: String) = synchronized(LOCK) {
        val sealed = seal(value)
        if (sealed != null) prefs.edit().putString("$name.enc", sealed).remove(name).apply()
        else prefs.edit().putString(name, value).remove("$name.enc").apply()
    }

    fun remove(name: String) = synchronized(LOCK) { prefs.edit().remove(name).remove("$name.enc").apply() }

    /** The envelope, checked by opening it again, or null to keep plaintext. */
    private fun seal(value: String): String? {
        val s = sealer ?: run { warn("no sealer on this phone"); return null }
        return try {
            SecretEnvelope.seal(s, value).takeIf { SecretEnvelope.open(s, it) == value }
                ?: run { warn("sealer round trip failed"); null }
        } catch (e: Throwable) {
            // A broken keystore can throw anything (NoClassDefFoundError is an Error); if even
            // the software fallback is broken, plaintext is the documented fallback.
            warn("sealer unavailable: ${e.javaClass.simpleName}: ${e.message}")
            null
        }
    }

    companion object {
        private val LOCK = Any()
        @Volatile private var warned = false
        private const val PROBE = "homedroid sealer probe"

        /** The best sealer this phone offers, verified with a round trip before it is trusted. */
        private fun defaultSealer(prefs: SharedPreferences): SecretEnvelope.Sealer? {
            val keystore = KeystoreSealer()
            if (works(keystore)) return keystore
            val software = SoftwareSealer(prefs)
            if (works(software)) return software
            warn("keystore unavailable: no working sealer")
            return null
        }

        private fun works(s: SecretEnvelope.Sealer): Boolean = try {
            SecretEnvelope.open(s, SecretEnvelope.seal(s, PROBE)) == PROBE
        } catch (_: Throwable) {
            false
        }

        private fun warn(message: String) {
            if (warned) return
            warned = true
            Log.w("Homedroid", "Secrets stay unencrypted: $message")
            Jobs.line("Secrets: $message; they stay unencrypted on this phone")
        }
    }
}
