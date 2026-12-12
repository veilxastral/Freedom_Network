// Freedom Network — passkeys through Android's Credential Manager.
//
// The server sends the standard WebAuthn options; Credential Manager asks the user's
// password manager (Google Password Manager or another) to make or use the passkey after
// the screen lock, and returns the standard response JSON, which goes back to the server.
// The passkey is tied to the server's domain, which lists this app's signing certificate in
// /.well-known/assetlinks.json.

package com.freedom.network

import android.app.Activity
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialProviderConfigurationException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialProviderConfigurationException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import kotlin.coroutines.cancellation.CancellationException

object FreedomPasskeys {
    private const val TAG = "Passkeys"

    /** Makes a passkey for the signed-in account; returns the registration response JSON. */
    suspend fun create(activity: Activity, optionsJson: String): Result<String> {
        val cm = CredentialManager.create(activity)
        return try {
            val res = cm.createCredential(context = activity, request = CreatePublicKeyCredentialRequest(optionsJson))
            val json = (res as? CreatePublicKeyCredentialResponse)?.registrationResponseJson
                ?: return Result.failure(IllegalStateException("Geçiş anahtarı oluşturulamadı, tekrar deneyin"))
            Result.success(json)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            CrashLogger.log(TAG, "create failed: ${e.javaClass.simpleName}: ${e.message?.take(200)}")
            Result.failure(IllegalStateException(describe(e)))
        }
    }

    /** Signs in with a passkey this phone holds for the server; returns the authentication JSON. */
    suspend fun get(activity: Activity, optionsJson: String): Result<String> {
        val cm = CredentialManager.create(activity)
        return try {
            val res = cm.getCredential(
                context = activity,
                request = GetCredentialRequest(listOf(GetPublicKeyCredentialOption(optionsJson))),
            )
            val json = (res.credential as? PublicKeyCredential)?.authenticationResponseJson
                ?: return Result.failure(IllegalStateException("Geçiş anahtarı okunamadı, tekrar deneyin"))
            Result.success(json)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            CrashLogger.log(TAG, "get failed: ${e.javaClass.simpleName}: ${e.message?.take(200)}")
            Result.failure(IllegalStateException(describe(e)))
        }
    }

    private fun describe(e: Exception): String = when (e) {
        is CreateCredentialCancellationException, is GetCredentialCancellationException ->
            "Geçiş anahtarı iptal edildi"
        is NoCredentialException ->
            "Bu telefonda Freedom Network için geçiş anahtarı yok. Önce Google ile girip Hesap > Güvenlik ve cihazlar bölümünden ekleyin."
        is CreateCredentialProviderConfigurationException, is GetCredentialProviderConfigurationException ->
            "Bu cihazda geçiş anahtarı desteklenmiyor. Google Play Hizmetleri'ni güncelleyip tekrar deneyin."
        is CreatePublicKeyCredentialDomException, is GetPublicKeyCredentialDomException ->
            "Geçiş anahtarı bu uygulama sürümünde kullanılamıyor. Sunucu bu sürümün imzasını henüz tanımıyor olabilir."
        else -> "Geçiş anahtarı açılamadı (${e.javaClass.simpleName}). Lütfen tekrar deneyin."
    }
}
