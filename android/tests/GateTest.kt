package dev.mypass

import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

fun main() {
    check(runCatching { RequestGate(capacity = 0) }.isFailure)
    check(runCatching { RequestGate(ttlMillis = 0) }.isFailure)
    var time = 100L
    val gate = RequestGate(capacity = 2, ttlMillis = 10) { time }
    val a = checkNotNull(gate.open())
    val b = checkNotNull(gate.open())
    check(gate.open() == null)
    check(a.cancel() && !a.cancel())
    check(!a.complete { error("cancelled") })
    val c = checkNotNull(gate.open())
    time += 9
    var count = 0
    check(b.complete {
        count++
        check(!b.complete { error("reentrant completion") })
    })
    check(count == 1 && !b.cancel())
    val d = checkNotNull(gate.open())
    time++
    val e = checkNotNull(gate.open()) // reclaims c at exact expiry
    check(!c.complete { error("reclaimed") })
    time += 9
    check(!d.complete { error("expired") })
    time -= 10
    check(!e.complete { error("clock rollback") })
    println("PASS capacity, cancellation, one-shot completion, expiry, rollback")

    val f = checkNotNull(gate.open())
    check(runCatching { f.complete { error("callback failure") } }.isFailure)
    check(!f.complete { error("retried") })
    val g = checkNotNull(gate.open())
    val h = checkNotNull(gate.open())
    gate.close()
    gate.close()
    check(!g.complete { error("closed") } && !h.cancel() && gate.open() == null)
    println("PASS callback failure consumes ticket, permanent close")

    val once = checkNotNull(RequestGate { 0L }.open())
    val start = CountDownLatch(1)
    val calls = AtomicInteger()
    val winners = AtomicInteger()
    val workers = List(8) {
        thread {
            start.await()
            if (once.complete { calls.incrementAndGet() }) winners.incrementAndGet()
        }
    }
    start.countDown()
    workers.forEach { it.join() }
    check(calls.get() == 1 && winners.get() == 1)
    println("PASS concurrent completion, exactly one winner")
}
