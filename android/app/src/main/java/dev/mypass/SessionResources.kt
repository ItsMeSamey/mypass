package dev.mypass

import java.io.Closeable

/** One helper and its optional provider channel, with short atomic ownership changes.
 * Never hold the monitor while starting, destroying or reading external resources.
 */
internal class SessionResources<P : Any, C : Closeable> {
    private var generation = Any()
    private var process: P? = null
    private var channel: C? = null

    @Synchronized fun current(): P? = process

    @Synchronized fun startTicket(): Any {
        check(process == null)
        return generation
    }

    @Synchronized fun install(ticket: Any, child: P): Boolean {
        if (generation !== ticket || process != null) return false
        process = child
        return true
    }

    @Synchronized private fun attach(expected: P, file: C): Boolean {
        if (process !== expected || channel != null) return false
        channel = file
        return true
    }

    @Synchronized private fun release(expected: P, file: C) {
        if (process === expected && channel === file) channel = null
    }

    // The provider opening call can outlive a UI lock. Admit its returned
    // descriptor against the exact helper before attempting any blocking read.
    fun <R> withChannel(expected: P, file: C, use: (C) -> R): R = file.use {
        check(attach(expected, file))
        try { use(file) } finally { release(expected, file) }
    }

    data class Retired<P, C>(val process: P?, val channel: C?)

    // Detach both together. Dispose only that snapshot outside the monitor;
    // a concurrent successor may never be closed by the previous owner.
    @Synchronized fun retire(expected: P? = null): Retired<P, C>? {
        if (expected != null && process !== expected) return null
        generation = Any()
        val result = Retired(process, channel)
        process = null
        channel = null
        return result
    }
}
