package dev.mypass.passkeys

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.os.SystemClock
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.exceptions.*
import androidx.credentials.provider.*
import java.util.UUID

private fun CallingAppInfo.native(): NativeClient {
    require(!isOriginPopulated())
    return NativeClient(packageName,signingInfo.apkContentsSigners.single().toByteArray().digest().encode())
}

internal fun Context.verifyClient(client: NativeClient) {
    val info = packageManager.getPackageInfo(client.pkg,PackageManager.GET_SIGNING_CERTIFICATES)
    check(info.sharedUserId == null && info.applicationInfo?.enabled == true)
    val cert = requireNotNull(info.signingInfo).apkContentsSigners.single()
    check(cert.toByteArray().digest().encode() == client.signer)
}

internal class Selection(
    val options: Options,
    private val source: NativeClient?,
    private val signal: CancellationSignal
) {
    val token = UUID.randomUUID().toString()
    val deadline = SystemClock.elapsedRealtime() + 90_000
    fun valid() = !signal.isCanceled && SystemClock.elapsedRealtime() < deadline
    fun verify(intent: Intent): NativeClient {
        val client = if (options.create) {
            val request = requireNotNull(PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent))
            val input = request.callingRequest as CreatePublicKeyCredentialRequest
            require(input.clientDataHash == null && input.origin == null)
            require(Options.parse(input.requestJson,true) == options)
            request.callingAppInfo.native()
        } else {
            val request = requireNotNull(PendingIntentHandler.retrieveProviderGetCredentialRequest(intent))
            val input = request.credentialOptions.single() as GetPublicKeyCredentialOption
            require(input.clientDataHash == null)
            require(Options.parse(input.requestJson,false) == options)
            request.callingAppInfo.native()
        }
        require(source == null || source == client)
        return client
    }
}

/** Mutable only for Android's final provider request. Never read app-supplied extras. */
internal object Pending {
    private var selected: Selection? = null
    private var claimed = false
    @Synchronized fun offer(context: Context, request: Selection): PendingIntent {
        val intent = Intent(context,PasskeyApproval::class.java).setAction(request.token)
        val sender = PendingIntent.getActivity(context,0,intent,
            PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_MUTABLE)
        selected = request
        claimed = false
        return sender
    }
    @Synchronized fun take(token: String?): Selection? {
        val s = selected ?: return null
        if (claimed || s.token != token || !s.valid()) return null
        claimed = true
        return s
    }
    @Synchronized fun active(s: Selection) = selected === s && claimed && s.valid()
    @Synchronized fun cancel(s: Selection? = null) {
        if (s == null || s === selected) selected = null
    }
}

class NativePasskeys : CredentialProviderService() {
    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse,CreateCredentialException>
    ) {
        val result = runCatching {
            require(request is BeginCreatePublicKeyCredentialRequest && request.clientDataHash == null)
            val options = Options.parse(request.requestJson,true)
            val ticket = Selection(options,request.callingAppInfo?.native(),cancellationSignal)
            val entry = CreateEntry.Builder("MyPass on this device",Pending.offer(this,ticket)).build()
            BeginCreateCredentialResponse(listOf(entry))
        }.getOrNull()
        if (!cancellationSignal.isCanceled) {
            if (result == null) callback.onError(CreateCredentialUnknownException())
            else callback.onResult(result)
        }
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse,GetCredentialException>
    ) {
        val result = runCatching {
            val input = request.beginGetCredentialOptions.single() as BeginGetPublicKeyCredentialOption
            require(input.clientDataHash == null)
            val options = Options.parse(input.requestJson,false)
            val client = request.callingAppInfo?.native()
            val prefs = getSharedPreferences("passkeys",MODE_PRIVATE)
            require(if (client != null) prefs.contains(options.scope(client)) else prefs.all.isNotEmpty())
            val ticket = Selection(options,client,cancellationSignal)
            val entry = PublicKeyCredentialEntry.Builder(this,"MyPass",Pending.offer(this,ticket),input).build()
            BeginGetCredentialResponse(listOf(entry))
        }.getOrNull()
        if (!cancellationSignal.isCanceled) callback.onResult(result ?: BeginGetCredentialResponse())
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?,ClearCredentialException>
    ) {
        Pending.cancel()
        if (!cancellationSignal.isCanceled) callback.onResult(null)
    }
}
