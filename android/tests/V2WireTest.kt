package dev.mypass

import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.mypass.core.LocalV2 as Abi

private fun id(n: Int): ByteBuffer = ByteBuffer.allocateDirect(16).put(0, n.toByte())
private fun raw(n: Int): ByteBuffer = ByteBuffer.allocateDirect(n).order(ByteOrder.LITTLE_ENDIAN)
private fun denied(block: () -> Unit) {
    var caught = false
    try { block() } catch (_: IllegalArgumentException) { caught = true }
    check(caught)
}
private fun frame(op: Int, durable: Int = 0, bytes: Int = 0,
                  put: (ByteBuffer) -> Unit = {}): V2Wire.Frame =
    V2Wire.request(op, id(1), id(2), id(durable), 500, 560, bytes, put)
private fun reply(req: V2Wire.Frame, status: Int, payload: Int = 0, promotion: Int = 0): ByteBuffer =
    raw(36 + payload).also { b ->
        for (i in 0 until 16) b.put(i, req.pending.admission().get(i))
        b.putInt(16, status)
        b.put(20, promotion.toByte())
    }
private fun receipt(req: V2Wire.Frame, status: Int, queried: Boolean = false): ByteBuffer =
    reply(req, status, 49).also { b ->
        val key = if (queried) req.pending.queriedId() else req.pending.durableId()
        for (i in 0 until 16) b.put(36 + i, key.get(i))
        b.put(52, 3).put(68, 4).put(84, 0)
    }
private fun checked(raw: ByteBuffer, req: V2Wire.Frame, originalOp: Int = 0,
                    target: ByteBuffer? = null, now: Long = 530): V2Wire.Reply =
    V2Wire.reply(raw, req.pending, now, originalOp, target)

fun main() {
    // Byte-for-byte authoritative header; JNI ignores cursor state.
    val unlock = frame(Abi.UNLOCK, bytes = 2) { it.put(101).put(102) }
    val input = unlock.bytes
    check(input.capacity() == 61 && input.getShort(0).toInt() == 2 &&
        input.get(2).toInt() == 1 && input.get(18).toInt() == 2 &&
        input.getLong(34) == 560L && input.get(42).toInt() == Abi.UNLOCK &&
        input.get(43).toInt() == 0 && input.get(59).toInt() == 101)
    // Same production contract: frame wiped immediately after submit,
    // even when its cursor was narrowed. Only exact nonsecret metadata remains.
    input.position(60).limit(61)
    unlock.wipeFrame()
    val whole = input.duplicate().clear()
    check((0 until whole.capacity()).all { whole.get(it).toInt() == 0 })
    val promoted = reply(unlock, V2Wire.OK, promotion = 9)
    check(checked(promoted, unlock).promoted)
    denied { checked(promoted, unlock, now = 560) }
    check(checked(reply(unlock, -2), unlock, now = 560).status == -2)
    denied { checked(reply(unlock, V2Wire.OK, promotion = 2), unlock) }
    denied { checked(reply(unlock, V2Wire.OK), unlock) }
    denied { checked(reply(unlock, V2Wire.OK, 1, 9), unlock) }
    denied { frame(Abi.UNLOCK, durable = 7, bytes = 1) { it.put(1) } }
    denied { frame(Abi.BACKUP, bytes = 1) { it.put(1) } }
    denied { frame(Abi.UNLOCK, bytes = 1) {} }
    denied { V2Wire.request(Abi.LIVE, id(1), id(2), id(0), 500, 500, 0) {} }
    denied { V2Wire.request(Abi.LIVE, id(1), id(2), id(0), 500, 120501, 0) {} }
    denied { V2Wire.request(Abi.LIVE, ByteBuffer.allocate(16), id(2), id(0), 500, 600, 0) {} }
    denied { frame(Abi.DELETE, durable = 1, bytes = 32) { it.put(id(3).clear()).put(id(4).clear()) } }
    unlock.pending.close()
    unlock.pending.close()
    var retiredDenied = false
    try { checked(promoted, unlock) } catch (_: IllegalStateException) { retiredDenied = true }
    check(retiredDenied)

    val live = frame(Abi.LIVE)
    live.wipeFrame()
    val sparse = reply(live, V2Wire.OK, 41).put(36, 3).put(52, 4)
    check(checked(sparse, live).payloadBytes == 41)
    denied { checked(sparse, live, now = 560) }
    denied { checked(reply(live, V2Wire.OK, 40), live) }
    denied { checked(sparse.duplicate().put(68, 1), live) }
    sparse.put(68, 0)
    denied { checked(sparse.duplicate().order(ByteOrder.LITTLE_ENDIAN).putLong(69, 1), live) }
    sparse.putLong(69, 0)
    denied { checked(sparse.duplicate().put(0, 99), live) }
    live.pending.close()
    val trash = frame(Abi.TRASH)
    trash.wipeFrame()
    check(checked(reply(trash, V2Wire.OK, 41).put(36, 3).put(52, 4)
        .put(68, 3).putLong(69, 10), trash).payloadBytes == 41)
    trash.pending.close()

    val create = frame(Abi.CREATE, durable = 6, bytes = 1) { it.put(97) }
    create.wipeFrame()
    check(checked(reply(create, V2Wire.COMMITTED, promotion = 9), create).promoted)
    denied { checked(reply(create, V2Wire.OK, promotion = 9), create) }
    denied { checked(reply(create, V2Wire.COMMITTED), create) }
    create.pending.close()
    denied { frame(Abi.CREATE, bytes = 1) { it.put(97) } }

    val edit = frame(Abi.DELETE, durable = 7, bytes = 32) { it.put(id(3).clear()).put(id(4).clear()) }
    edit.wipeFrame()
    val committed = receipt(edit, V2Wire.COMMITTED)
    check(checked(committed, edit).status == V2Wire.COMMITTED)
    check(checked(committed, edit, now = 900).status == V2Wire.COMMITTED)
    check(checked(reply(edit, -7), edit, now = 900).status == -7)
    check(checked(reply(edit, -13), edit, now = 900).status == -13)
    denied { checked(committed.duplicate().put(52, 8), edit) }
    committed.put(52, 3)
    denied { checked(committed.duplicate().put(84, 2), edit) }
    committed.put(84, 0)
    denied { checked(committed.duplicate().put(36, 8), edit) }
    edit.pending.close()

    val reconcile = frame(Abi.RECONCILE, bytes = 16) { it.put(id(7).clear()) }
    reconcile.wipeFrame()
    val foundCreate = reply(reconcile, V2Wire.OK)
    check(checked(foundCreate, reconcile, Abi.CREATE).payloadBytes == 0)
    denied { checked(foundCreate, reconcile, Abi.CREATE, now = 560) }
    check(checked(reply(reconcile, V2Wire.MISSING), reconcile, Abi.CREATE).status == V2Wire.MISSING)
    denied { checked(receipt(reconcile, V2Wire.OK, true), reconcile, Abi.CREATE) }
    denied { checked(foundCreate, reconcile, Abi.DELETE, id(3)) }
    val foundEdit = receipt(reconcile, V2Wire.OK, true)
    check(checked(foundEdit, reconcile, Abi.DELETE, id(3)).payloadBytes == 49)
    denied { checked(foundEdit, reconcile, Abi.DELETE, id(8)) }
    denied { checked(foundEdit, reconcile, Abi.DELETE) }
    reconcile.pending.close()
    println("MYPASS_ANDROID_V2_WIRE_SYNTHETIC_PASS")
}
