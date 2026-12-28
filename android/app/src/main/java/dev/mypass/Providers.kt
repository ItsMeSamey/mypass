package dev.mypass

import android.annotation.TargetApi
import android.credentials.ClearCredentialStateException
import android.credentials.CreateCredentialException
import android.credentials.GetCredentialException
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.service.autofill.AutofillService
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.service.credentials.BeginCreateCredentialRequest
import android.service.credentials.BeginCreateCredentialResponse
import android.service.credentials.BeginGetCredentialRequest
import android.service.credentials.BeginGetCredentialResponse
import android.service.credentials.ClearCredentialStateRequest
import android.service.credentials.CredentialProviderService

private fun RequestGate.respond(signal: CancellationSignal?, reject: () -> Unit) {
    val ticket = open() ?: return
    if (signal?.isCanceled == true) {
        ticket.cancel()
        return
    }
    signal?.setOnCancelListener { ticket.cancel() }
    try {
        ticket.complete { if (signal?.isCanceled != true) reject() }
    } finally {
        signal?.setOnCancelListener(null)
        ticket.cancel()
    }
}

@TargetApi(26)
class MyPassAutofillService : AutofillService() {
    private val requests = RequestGate(now = android.os.SystemClock::elapsedRealtime)
    override fun onDestroy() {
        requests.close()
        super.onDestroy()
    }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        requests.respond(cancellationSignal) {
            val offer = runCatching { offerFill(request,cancellationSignal) }.getOrNull()
            val response = offer?.takeIf { GrantSlot.offered(it.grant) }?.response
            if (cancellationSignal.isCanceled) offer?.let { GrantSlot.discard(it.grant) }
            else {
                if (response == null) offer?.let { GrantSlot.discard(it.grant) }
                try { callback.onSuccess(response) }
                catch (failure: Exception) {
                    offer?.let { GrantSlot.discard(it.grant) }
                    throw failure
                }
            }
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        requests.respond(null) { callback.onFailure("MyPass saving is unavailable.") }
    }
}

@TargetApi(34)
class MyPassCredentialService : CredentialProviderService() {
    private val requests = RequestGate(now = android.os.SystemClock::elapsedRealtime)
    override fun onDestroy() {
        requests.close()
        super.onDestroy()
    }

    override fun onBeginGetCredential(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>
    ) {
        requests.respond(cancellationSignal) {
            callback.onError(GetCredentialException(GetCredentialException.TYPE_NO_CREDENTIAL))
        }
    }

    override fun onBeginCreateCredential(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>
    ) {
        requests.respond(cancellationSignal) {
            callback.onError(CreateCredentialException(CreateCredentialException.TYPE_UNKNOWN))
        }
    }

    override fun onClearCredentialState(
        request: ClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void, ClearCredentialStateException>
    ) {
        requests.respond(cancellationSignal) {
            callback.onError(ClearCredentialStateException(ClearCredentialStateException.TYPE_UNKNOWN))
        }
    }
}
