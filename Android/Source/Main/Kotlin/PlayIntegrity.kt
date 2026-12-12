// Freedom Network — Google Play Integrity at sign-in.
//
// At sign-in the app asks Google Play for a short signed statement that this is the real app from
// Play on a genuine device. The statement is bound to this phone's device key (see DeviceKey), so
// the server learns that the key it is about to trust came from the real app. Only the server can
// read the statement; the app never decides anything from it. When Play is missing or slow, the app
// signs in without it and the server's setting decides what that means.

package com.freedom.network

import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityManager
import com.google.android.play.core.integrity.StandardIntegrityManager.PrepareIntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenProvider
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest
import com.google.android.gms.tasks.Task
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import java.security.MessageDigest
import kotlin.coroutines.resume

internal object PlayIntegrity {
    /** Google Cloud project number of the Freedom Network project (the prefix of its OAuth client IDs). */
    private const val CLOUD_PROJECT_NUMBER = 490145785577L

    private const val TIMEOUT_MS = 4_000L

    @Volatile private var appContext: Context? = null
    @Volatile private var provider: StandardIntegrityTokenProvider? = null

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    /** The text the server hashes too: the device key the session will be tied to. */
    fun requestHashFor(deviceKeyB64: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest("freedom-signin-v1\n$deviceKeyB64".toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    /** A Play Integrity token bound to `deviceKeyB64`, or null when Play cannot give one in time. */
    suspend fun tokenFor(deviceKeyB64: String): String? = withTimeoutOrNull(TIMEOUT_MS) {
        runCatching {
            val p = provider ?: prepare() ?: return@runCatching null
            val req = StandardIntegrityTokenRequest.builder().setRequestHash(requestHashFor(deviceKeyB64)).build()
            // A provider can go stale; drop it so the next sign-in prepares a fresh one.
            p.request(req).await()?.token() ?: null.also { provider = null }
        }.getOrNull()
    }

    private suspend fun prepare(): StandardIntegrityTokenProvider? {
        val ctx = appContext ?: return null
        val manager: StandardIntegrityManager = IntegrityManagerFactory.createStandard(ctx)
        val req = PrepareIntegrityTokenRequest.builder().setCloudProjectNumber(CLOUD_PROJECT_NUMBER).build()
        return manager.prepareIntegrityToken(req).await()?.also { provider = it }
    }

    private suspend fun <T> Task<T>.await(): T? = suspendCancellableCoroutine { cont ->
        addOnSuccessListener { cont.resume(it) }
        addOnFailureListener { cont.resume(null) }
        addOnCanceledListener { cont.resume(null) }
    }
}
