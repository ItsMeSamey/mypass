package dev.mypass

// Executable specification only. One synthetic item, two peers, no transport,
// native APIs, keys, plaintext payloads, or persistence. Numbers stand for opaque
// encrypted blob references. This exercises semantics, not cryptography.
private data class HistoryOp(
    val id: String,
    val parents: Set<String>,
    val blobRef: Int?, // null is a tombstone
    val restoredFrom: String? = null
)

private data class HistorySnapshot(
    val log: List<HistoryOp> = emptyList(),
    val heads: Set<String> = emptySet(),
    val receipts: Map<String, HistoryOp> = emptyMap()
) {
    fun append(op: HistoryOp): HistorySnapshot {
        require(op.id !in receipts && op.id.isNotBlank())
        require(op.parents.isEmpty() == log.isEmpty())
        require(receipts.keys.containsAll(op.parents))
        if (op.restoredFrom != null) {
            val historical = receipts.getValue(op.restoredFrom)
            require(op.blobRef != null && historical.blobRef == op.blobRef)
            require(op.parents.size == 1 && op.parents.single() in heads)
            require(receipts.getValue(op.parents.single()).blobRef == null)
        }
        return HistorySnapshot(log + op, (heads - op.parents) + op.id, receipts + (op.id to op))
    }
}

private enum class Outcome { BLOCKED, ROLLED_BACK, UNKNOWN, COMMITTED }
private class HistoryPeer {
    var enrolled = false
    // A trusted local prefix models an independently verified checkpoint.
    var anchor: List<HistoryOp>? = null
    var snapshot = HistorySnapshot()
        private set
    var pending: HistoryOp? = null
        private set
    var sends = 0
        private set

    private fun trusted(remote: HistorySnapshot): Boolean {
        val pinned = anchor ?: return false
        return enrolled && remote.log.take(pinned.size) == pinned
    }

    fun pull(remote: HistorySnapshot, failBeforeCommit: Boolean = false): Outcome {
        if (!trusted(remote)) return Outcome.BLOCKED
        val staged = remote.log.fold(HistorySnapshot()) { state, op -> state.append(op) }
        if (staged != remote) return Outcome.BLOCKED
        if (failBeforeCommit) return Outcome.ROLLED_BACK
        snapshot = staged
        anchor = staged.log
        return Outcome.COMMITTED
    }

    fun submit(op: HistoryOp, loseReply: Boolean = false): Outcome {
        if (!trusted(snapshot) || pending != null || op.id in snapshot.receipts) return Outcome.BLOCKED
        pending = op
        sends++
        snapshot = snapshot.append(op)
        if (loseReply) return Outcome.UNKNOWN
        return reconcile()
    }

    fun reconcile(): Outcome {
        val expected = pending ?: return Outcome.BLOCKED
        if (!trusted(snapshot)) return Outcome.BLOCKED
        if (snapshot.receipts[expected.id] != expected) return Outcome.UNKNOWN
        anchor = snapshot.log
        pending = null
        return Outcome.COMMITTED
    }
}

fun main() {
    val original = HistoryOp("a1", emptySet(), 11)
    val initial = HistorySnapshot().append(original)
    val peer = HistoryPeer()
    check(peer.pull(initial) == Outcome.BLOCKED)
    peer.enrolled = true
    check(peer.pull(initial) == Outcome.BLOCKED)
    peer.anchor = initial.log
    check(peer.pull(initial) == Outcome.COMMITTED)
    check(peer.pull(HistorySnapshot()) == Outcome.BLOCKED)
    check(peer.pull(HistorySnapshot().append(original.copy(blobRef = 99))) == Outcome.BLOCKED)
    check(peer.snapshot == initial)
    println("PASS history enrollment, missing anchor, rollback and divergent prefix gates")

    val offlineEdit = HistoryOp("b1", initial.heads, 44)
    val tombstone = HistoryOp("a2", initial.heads, null)
    val remote = initial.append(tombstone)
    check(peer.pull(remote, failBeforeCommit = true) == Outcome.ROLLED_BACK)
    check(peer.snapshot == initial && peer.anchor == initial.log)
    println("PASS staged pull rollback preserves log, heads, receipts and anchor")

    // Offline time is never a retention input.
    fun visibleTrash(snapshot: HistorySnapshot) =
        snapshot.log.filter { it.blobRef == null && it.id in snapshot.heads }
    check(visibleTrash(remote) == listOf(tombstone))
    check(peer.pull(remote) == Outcome.COMMITTED)
    check(visibleTrash(peer.snapshot) == listOf(tombstone))
    check(peer.snapshot.log == listOf(original, tombstone))
    check(peer.submit(offlineEdit) == Outcome.COMMITTED)
    check(peer.snapshot.heads == setOf("a2", "b1"))
    check(peer.snapshot.receipts.getValue("a2").blobRef == null)
    check(peer.snapshot.receipts.getValue("b1").blobRef == 44)
    println("PASS 45-day offline edit retains both edit and deletion as concurrent heads")

    val conflict = peer.snapshot
    val restore = HistoryOp("b2", setOf("a2"), original.blobRef, restoredFrom = original.id)
    check(runCatching { conflict.append(restore.copy(parents = setOf("b1"))) }.isFailure)
    check(peer.submit(restore, loseReply = true) == Outcome.UNKNOWN)
    val sends = peer.sends
    check(peer.submit(restore) == Outcome.BLOCKED && peer.sends == sends)
    check(peer.submit(restore.copy(id = "b3")) == Outcome.BLOCKED && peer.sends == sends)
    peer.enrolled = false
    check(peer.reconcile() == Outcome.BLOCKED && peer.pending == restore)
    peer.enrolled = true
    check(peer.reconcile() == Outcome.COMMITTED && peer.pending == null)
    check(peer.sends == sends && peer.snapshot.log.count { it.id == restore.id } == 1)
    println("PASS lost reply reconciles exact receipt without blind retry")
    check(peer.snapshot.heads == setOf("b2","b1"))
    check(peer.snapshot.log == conflict.log + restore)
    check(peer.snapshot.receipts.getValue("b2").parents == setOf("a2"))
    check(visibleTrash(peer.snapshot).isEmpty())
    check(peer.snapshot.log.first().blobRef == 11 && peer.snapshot.log.last().blobRef == 11)
    println("PASS restore appends a causal revision and preserves unbounded opaque history")
}
