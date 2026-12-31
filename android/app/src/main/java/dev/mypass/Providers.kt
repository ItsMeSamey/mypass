package dev.mypass

import android.annotation.TargetApi
import android.credentials.ClearCredentialStateException
import android.credentials.CreateCredentialException
import android.credentials.GetCredentialException
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.os.Handler
import android.os.Looper
import android.service.autofill.FillResponse
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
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

// The service looper orders admissions and callbacks. Keep only one waiting
// form behind an in-flight framework read, and retire idle worker threads.
internal class FillDispatcher : AutoCloseable {
    private val main = Handler(Looper.getMainLooper())
    private val worker = ThreadPoolExecutor(0,1,15,TimeUnit.SECONDS,LinkedBlockingQueue())
    private var latest: Work? = null
    private var closed = false

    private inner class Work(
        val ticket: FillAttempt,
        val prepare: (FillAttempt) -> IssuedFill?,
        val deliver: (FillResponse?) -> Unit
    ) : Runnable {
        override fun run() {
            val offer = try {
                if (GrantSlot.pending(ticket)) runCatching { prepare(ticket) }.getOrNull() else null
            } finally { GrantSlot.abandon(ticket) }
            main.post { complete(offer) }
        }

        fun complete(offer: IssuedFill?) {
            val current = latest === this
            if (current) latest = null
            val response = offer?.takeIf { current && GrantSlot.offered(it.grant) }?.response
            var sent = false
            try {
                if (!closed && !ticket.signal.isCanceled) {
                    deliver(response)
                    sent = response != null
                }
            } finally {
                if (!sent) offer?.let { GrantSlot.discard(it.grant) }
            }
        }
    }

    fun submit(signal: CancellationSignal, prepare: (FillAttempt) -> IssuedFill?, deliver: (FillResponse?) -> Unit) {
        check(Looper.myLooper() == main.looper)
        if (closed) return
        val ticket = GrantSlot.begin(signal) ?: return
        val previous = latest
        val next = Work(ticket,prepare,deliver)
        latest = next
        if (previous != null && worker.remove(previous)) main.post { previous.complete(null) }
        worker.execute(next)
    }

    override fun close() {
        check(Looper.myLooper() == main.looper)
        closed = true
        latest?.let { GrantSlot.abandon(it.ticket) }
        latest = null
        worker.shutdownNow()
    }
}

@TargetApi(26)
class MyPassAutofillService : AutofillService() {
    private val requests = RequestGate(now = android.os.SystemClock::elapsedRealtime)
    private val fills = FillDispatcher()
    override fun onDestroy() {
        fills.close()
        requests.close()
        super.onDestroy()
    }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        fills.submit(cancellationSignal, { prepareFill(request,it) }, callback::onSuccess)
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
