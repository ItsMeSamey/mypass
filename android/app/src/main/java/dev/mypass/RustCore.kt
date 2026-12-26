package dev.mypass

internal object RustCore {
    fun open(): VaultCore = UnavailableCore
}
internal data class Session(val instance: Long, val vault: String, val generation: Long, val token: Long) {
    init { require(instance > 0 && vault.length in 1..256 && generation > 0 && token > 0) }
    override fun toString() = "Session(redacted)"
}
internal enum class Scope { LIVE, TRASH }
internal sealed interface Op {
    class Unlock(val vault: String) : Op
    object Vaults : Op
    class ListSummaries(val scope: Scope, val offset: Int) : Op
    class Reveal(val ref: ItemRef) : Op
    class Receipt(val operationId: String) : Op
    sealed interface Write : Op
    class Save(val base: ItemRef?, val kind: Kind, val title: String, val account: String) : Write
    class Trash(val base: ItemRef) : Write
    class Restore(val tombstone: ItemRef) : Write
}
internal class Request(val requestId: String, val expectedSession: Session?, val op: Op,
                       val monotonicDeadline: Long, val abiMajor: Int = 1)
internal enum class Status { OK, REJECTED, CANCELED_BEFORE_COMMIT, COMMITTED, UNCERTAIN, CONFLICT }
internal class Response(val owner: Long, val requestId: String, val session: Session?,
                        val status: Status, val rows: Array<Item> = emptyArray(),
                        val secret: CharArray? = null, val receiptId: String? = null,
                        val vaults: Array<Vault> = emptyArray())
internal interface LocalV1 {
    fun abiMajor(): Int
    fun submit(client: Long, request: Request, secret: CharArray): Boolean
    fun cancel(client: Long, requestId: String)
    fun poll(client: Long, requestId: String): Response?
    fun lockExact(client: Long, expected: Session)
    fun closeJoin(client: Long)
    fun replyFree(owner: Long)
}
internal object NativeV1 : LocalV1 {
    external override fun abiMajor(): Int
    external override fun submit(client: Long, request: Request, secret: CharArray): Boolean
    external override fun cancel(client: Long, requestId: String)
    external override fun poll(client: Long, requestId: String): Response?
    external override fun lockExact(client: Long, expected: Session)
    external override fun closeJoin(client: Long)
    external override fun replyFree(owner: Long)
}

private fun String.validId() = length in 1..128 && isNotBlank()
private fun ItemRef.valid() = id.validId() && revision.validId()

internal class ActorClient(private val port: LocalV1, private val client: Long,
                          private val instance: Long, private val vault: String,
                          private val now: () -> Long) {
    private var session: Session? = null
    private var pending: Request? = null
    private var closed = false
    private var canceled = false
    private var joined = false
    private var uncertain: String? = null
    init { require(client > 0 && instance > 0 && vault.validId() && port.abiMajor() == 1) }

    @Synchronized fun submit(req: Request, input: CharArray = charArrayOf()): Boolean {
        try {
            val t = now()
            if (closed || pending != null || req.abiMajor != 1 || !req.requestId.validId() ||
                t < 0 || req.monotonicDeadline <= t || req.monotonicDeadline - t > 30000 ||
                req.expectedSession != session || input.size > 65536) return false
            val op = req.op
            if ((op is Op.Unlock) != (session == null)) return false
            if (op !is Op.Unlock && op !is Op.Save && input.isNotEmpty()) return false
            if (uncertain != null && op is Op.Write) return false
            val ok = when (op) {
                is Op.Unlock -> op.vault == vault && input.size in 1..4096
                is Op.Save -> op.kind.editable && op.title.isNotBlank() && op.title.length <= 256 &&
                    op.account.length <= 512 && (op.base?.valid() ?: input.isNotEmpty())
                is Op.ListSummaries -> op.offset in 0..1000000
                is Op.Reveal -> op.ref.valid()
                is Op.Trash -> op.base.valid()
                is Op.Restore -> op.tombstone.valid()
                is Op.Receipt -> op.operationId.validId() && op.operationId != req.requestId
                Op.Vaults -> true
            }
            if (!ok) return false
            canceled = false
            pending = req
            try {
                if (port.submit(client, req, input)) return true
                pending = null
                return false
            } catch (e: Exception) {
                pending = null
                if (op is Op.Write) uncertain = req.requestId
                throw e
            }
        } finally { input.fill('\u0000') }
    }

    @Synchronized fun cancel() {
        val req = pending ?: return
        canceled = true
        port.cancel(client, req.requestId)
    }

    @Synchronized fun poll(deliver: (Response) -> Unit): Status? {
        val req = pending ?: return null
        val op = req.op
        val response = port.poll(client, req.requestId)
        if (response == null && now() < req.monotonicDeadline) return null
        pending = null
        if (op is Op.Write) uncertain = req.requestId
        val invalid = if (op is Op.Write) Status.UNCERTAIN else Status.REJECTED
        if (response == null) {
            port.cancel(client, req.requestId)
            if (op is Op.Unlock) revoke()
            return invalid
        }
        try {
            val r = response
            if ((canceled && op !is Op.Write) || closed || r.requestId != req.requestId || now() >= req.monotonicDeadline ||
                r.rows.size > 256 || r.vaults.size > 256 || r.owner <= 0) return invalid
            if (r.rows.isNotEmpty() && (op !is Op.ListSummaries ||
                r.rows.any { !it.ref.valid() || (it.deletedAtMillis != null) != (op.scope == Scope.TRASH) ||
                    it.title.length > 256 || it.account.length > 512 })) return invalid
            if (r.vaults.isNotEmpty() && op !== Op.Vaults) return invalid
            if (r.secret != null && (op !is Op.Reveal || r.status != Status.OK ||
                    r.secret.size !in 1..65536)) return invalid
            if (op is Op.Unlock && r.status == Status.OK) {
                val issued = r.session ?: return invalid
                if (issued.instance != instance || issued.vault != vault) return invalid
                session = issued
            } else if (r.session != session) return invalid
            if (op is Op.Write || op is Op.Receipt) {
                val key = if (op is Op.Receipt) op.operationId else req.requestId
                if (r.status == Status.OK || r.receiptId != key) return invalid
                if (r.status in listOf(Status.COMMITTED, Status.CANCELED_BEFORE_COMMIT, Status.CONFLICT)
                    && key == uncertain) uncertain = null
            } else if (r.status !in listOf(Status.OK, Status.REJECTED, Status.CANCELED_BEFORE_COMMIT))
                return invalid
            deliver(r)
            return r.status
        } finally {
            response.secret?.fill('\u0000')
            port.replyFree(response.owner)
            if (op is Op.Unlock && session == null) revoke()
        }
    }

    @Synchronized fun revoke(): String? {
        if (closed) return uncertain
        closed = true
        val old = session
        session = null
        val req = pending
        pending = null
        if (req?.op is Op.Write) uncertain = req.requestId
        if (old != null) port.lockExact(client, old)
        if (req != null) port.cancel(client, req.requestId)
        return uncertain
    }

    fun closeJoin() {
        synchronized(this) {
            check(closed)
            if (joined) return
            joined = true
        }
        port.closeJoin(client)
    }
}
