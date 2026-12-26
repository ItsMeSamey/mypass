package dev.mypass
import java.lang.invoke.MethodType
import java.lang.reflect.Modifier

fun main() {
    val methods = NativeV1::class.java.declaredMethods.filter { Modifier.isNative(it.modifiers) }
    check(methods.size == 7)
    for (m in LocalV1::class.java.declaredMethods.sortedBy { it.name }) {
        val actual = methods.single { it.name == m.name }
        check(actual.parameterTypes.contentEquals(m.parameterTypes) && actual.returnType == m.returnType)
        println(m.name + " " + MethodType.methodType(m.returnType, m.parameterTypes.toList()).toMethodDescriptorString())
    }
    val session = Session(1,"v",1,5)
    val port = object : LocalV1 {
        var reply: Response? = null
        var closed = 0
        var revoked = 0
        val freed = mutableSetOf<Long>()
        override fun abiMajor() = 1
        override fun submit(client: Long, request: Request, secret: CharArray) = true
        override fun cancel(client: Long, requestId: String) {}
        override fun poll(client: Long, requestId: String) = reply.also { reply = null }
        override fun lockExact(client: Long, expected: Session) { check(session == expected); revoked++ }
        override fun closeJoin(client: Long) { closed++ }
        override fun replyFree(owner: Long) { check(freed.add(owner)) }
    }
    var time = 1L
    val client = ActorClient(port,2,1,"v") { time }
    val key = charArrayOf('x')
    check(client.submit(Request("a",null,Op.Unlock("v"),10), key))
    check(key.single().code == 0)
    port.reply = Response(1,"a",session,Status.OK)
    check(client.poll {} == Status.OK)
    val ref = ItemRef("i","r1")
    fun req(id:String,op:Op) = Request(id,session,op,time+10)
    for (wrong in listOf(session.copy(instance=2),session.copy(vault="b"),session.copy(generation=2),session.copy(token=3)))
        check(!client.submit(Request("b",wrong,Op.Reveal(ref),10)))
    check(!client.submit(Request("b",session,Op.Vaults,10,2)))
    check(!client.submit(Request("b",session,Op.Vaults,30002)))
    check(client.submit(req("b",Op.ListSummaries(Scope.LIVE,0))))
    val leak = charArrayOf('q')
    port.reply = Response(2,"b",session,Status.OK,secret=leak)
    check(client.poll { error("unexpected secret") } == Status.REJECTED && leak.single().code == 0)
    check(client.submit(req("c",Op.Reveal(ref))))
    val value = charArrayOf('v')
    port.reply = Response(3,"c",session,Status.OK,secret=value)
    check(runCatching { client.poll { error("render") } }.isFailure && value.single().code == 0)
    check(client.submit(req("d",Op.Reveal(ref))))
    client.cancel()
    port.reply = Response(4,"d",session,Status.OK,secret=charArrayOf('t'))
    check(client.poll { error("late") } == Status.REJECTED)
    check(client.submit(req("e",Op.Trash(ref))))
    time += 10
    check(client.poll {} == Status.UNCERTAIN)
    check(!client.submit(req("retry",Op.Trash(ref))))
    check(client.submit(req("f",Op.Receipt("e"))))
    port.reply = Response(5,"f",session,Status.COMMITTED,receiptId="e")
    check(client.poll {} == Status.COMMITTED)
    check(client.submit(req("g",Op.Restore(ref))))
    client.cancel()
    port.reply = Response(6,"g",session,Status.CANCELED_BEFORE_COMMIT,receiptId="g")
    check(client.poll {} == Status.CANCELED_BEFORE_COMMIT)
    check(client.submit(req("h",Op.Trash(ref))))
    check(client.revoke()=="h")
    check(!client.submit(req("i",Op.Reveal(ref))))
    check(client.poll { error("late") } == null)
    client.closeJoin()
    client.closeJoin()
    check(port.closed == 1 && port.revoked == 1 && port.freed.size == 6)
    println("PASS session binding, deadlines, cancellation, receipt reconciliation, revoke, ownership")
}
