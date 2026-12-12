// Freedom Network — this phone's own signing key for account sessions.
//
// The key is made inside Android Keystore (in the security chip when the phone has StrongBox) and
// can never be read out of it. At sign-in the app sends only its public half; every session refresh
// is then signed with it. A refresh token copied to another phone is useless there, because that
// phone cannot make the signature.

package com.freedom.network

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

internal object DeviceKey {
    private const val STORE = "AndroidKeyStore"
    private const val ALIAS = "freedom_device_key_v1"

    /** What the app signs before a session refresh; the server rebuilds the same text. */
    private const val REFRESH_LABEL = "freedom-refresh-v1"

    private val lock = Any()

    /** The public half as base64 X.509 (SubjectPublicKeyInfo), or null when Keystore is unusable. */
    fun publicKeyB64(): String? = runCatching {
        Base64.encodeToString(publicKey().encoded, Base64.NO_WRAP)
    }.getOrNull()

    /** Fields that prove a refresh comes from this phone; empty when Keystore is unusable. */
    fun refreshProof(refreshToken: String, nowSecs: Long = System.currentTimeMillis() / 1000): Map<String, Any>? =
        runCatching {
            val message = "$REFRESH_LABEL\n$refreshToken\n$nowSecs".toByteArray(Charsets.UTF_8)
            val sig = Signature.getInstance("SHA256withECDSA").apply {
                initSign(privateKey())
                update(message)
            }.sign()
            mapOf(
                "device_key" to Base64.encodeToString(publicKey().encoded, Base64.NO_WRAP),
                "device_proof" to Base64.encodeToString(sig, Base64.NO_WRAP),
                "device_ts" to nowSecs,
            )
        }.getOrNull()

    private fun keyStore(): KeyStore = KeyStore.getInstance(STORE).apply { load(null) }

    private fun publicKey(): PublicKey {
        ensureKey()
        return keyStore().getCertificate(ALIAS).publicKey
    }

    private fun privateKey(): PrivateKey {
        ensureKey()
        return keyStore().getKey(ALIAS, null) as PrivateKey
    }

    private fun ensureKey() {
        synchronized(lock) {
            if (keyStore().containsAlias(ALIAS)) return
            try {
                generate(strongBox = true)
            } catch (_: ProviderException) {
                // No security chip (StrongBoxUnavailableException) or the chip refused: use the
                // phone's trusted environment, which still never lets the key out.
                generate(strongBox = false)
            }
        }
    }

    private fun generate(strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setIsStrongBoxBacked(strongBox)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE).apply {
            initialize(spec)
            generateKeyPair()
        }
    }
}
