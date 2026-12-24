package dev.homedroid

import android.content.Context
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Android 5-7 ship CA stores that predate the Let's Encrypt roots (or lost them to expiry), so
 * every download from a Let's Encrypt site (dl-cdn.alpinelinux.org, where the Alpine mini-rootfs
 * comes from, and most module mirrors) dies with
 * "java.security.cert.CertPathValidatorException: Trust anchor for certification path not found".
 *
 * [merged] wraps the system's own trust manager with one that additionally accepts chains that
 * verify against the roots bundled in the APK (assets/cacerts): the system's anchors stay in
 * force, the extra ones only widen them. From API 24 the platform's store is current and none
 * of this is installed (see [ApiCompat.enableTls12]).
 */
object TrustCompat {

    /** The system's trust manager, widened by the bundled roots. */
    fun merged(ctx: Context): X509TrustManager {
        val system = x509(null)
        val added = x509(anchors(ctx))
        return object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) =
                system.checkClientTrusted(chain, authType)

            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                try {
                    system.checkServerTrusted(chain, authType)
                } catch (_: CertificateException) {
                    added.checkServerTrusted(chain, authType)
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> =
                system.acceptedIssuers + added.acceptedIssuers
        }
    }

    private fun x509(ks: KeyStore?): X509TrustManager =
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
            .trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
            ?: throw IllegalStateException("no X509TrustManager")

    /** A keystore holding every certificate bundled in assets/cacerts; empty when none load. */
    private fun anchors(ctx: Context): KeyStore {
        val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null) }
        val names = ctx.assets.list("cacerts").orEmpty()
        for (name in names) {
            try {
                val certs = ctx.assets.open("cacerts/$name").use { input ->
                    java.security.cert.CertificateFactory.getInstance("X.509").generateCertificates(input)
                }
                certs.forEachIndexed { i, c -> ks.setCertificateEntry("$name-$i", c) }
            } catch (_: Exception) {
            }
        }
        return ks
    }
}
