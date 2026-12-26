package dev.mypass

/**
 * A service owns one gate. Use elapsedRealtime on Android to count deep sleep.
 * Only identities and timestamps are retained. Expiry is checked lazily.
 * Completion claims a ticket atomically, then invokes external code outside
 * the monitor. Cancellation or close cannot recall an already claimed callback.
 */
class RequestGate(
    private val capacity: Int = 16,
    private val ttlMillis: Long = 30_000L,
    private val now: () -> Long = { System.nanoTime() / 1_000_000L }
) : AutoCloseable {
    init {
        require(capacity > 0 && ttlMillis > 0)
    }

    private val pending = mutableMapOf<Ticket, Long>()
    private var closed = false

    private fun fresh(start: Long, time: Long) = time >= start && time - start in 0L until ttlMillis

    @Synchronized
    fun open(): Ticket? {
        if (closed) return null
        val time = now()
        pending.entries.removeAll { !fresh(it.value, time) }
        if (pending.size >= capacity) return null
        return Ticket().also { pending[it] = time }
    }

    inner class Ticket internal constructor() {
        fun cancel(): Boolean = synchronized(this@RequestGate) {
            pending.remove(this) != null
        }

        fun complete(action: () -> Unit): Boolean {
            synchronized(this@RequestGate) {
                val start = pending.remove(this) ?: return false
                if (!fresh(start, now())) return false
            }
            action()
            return true
        }
    }

    @Synchronized
    override fun close() {
        closed = true
        pending.clear()
    }
}
