package dev.mypass

// JVM-only source. Never packaged. Fixture outcomes are scripted, independent of input.
private const val NOW = 100L * 86400000
private fun key(id: String) = ItemRef(id, "r1")
private class Fixture : VaultCore {
    override val available = true
    var permit = false
    var active = false
    var failed = false
    var reads = 0
    var writes = 0
    var output: CharArray? = null
    private val rows = mapOf(
        "one" to mutableListOf(
            Item(key("a"), "Alpha", "first", Kind.LOGIN),
            Item(key("b"), "Alpha", "second", Kind.LOGIN),
            Item(key("c"), "Card", "", Kind.CARD),
            Item(key("d"), "Passkey", "", Kind.PASSKEY),
            Item(key("e"), "SSH", "", Kind.SSH),
            Item(key("f"), "OTP", "", Kind.TOTP),
            Item(key("g"), "Identity", "", Kind.IDENTITY),
            Item(key("h"), "Note", "", Kind.NOTE),
            Item(key("recent"), "Recoverable", "", Kind.NOTE, NOW + 45L * 86400000),
            Item(key("old"), "Old", "", Kind.NOTE, NOW - 45L * 86400000),
            Item(key("conflict"), "Left", "", Kind.LOGIN),
            Item(ItemRef("conflict", "r2"), "Right", "", Kind.LOGIN)
        ),
        "two" to mutableListOf(Item(key("a"), "Other", "third", Kind.LOGIN))
    )

    var mismatched = false
    var target: String? = null
    private var revision = 2
    private fun next(id: String) = ItemRef(id, "r${++revision}")
    override fun unlock(password: CharArray, vaultId: String?): Boolean {
        if (failed) error("fixture fault")
        target = vaultId
        active = permit
        return active
    }
    override fun currentVaultId(): String {
        check(active)
        return if (mismatched) "one" else target ?: "one"
    }
    override fun lock() { active = false }
    override fun vaults() = listOf(Vault("one", "One"), Vault("two", "Two"))
    override fun summaries(vaultId: String, trash: Boolean): List<Item> {
        check(vaultId == currentVaultId())
        return rows.getValue(vaultId).filter { (it.deletedAtMillis != null) == trash }
    }
    override fun secret(vaultId: String, ref: ItemRef): CharArray {
        check(summaries(vaultId, false).any { it.ref == ref })
        reads++
        return charArrayOf('x', ref.id.first()).also { output = it }
    }
    override fun save(vaultId: String, ref: ItemRef?, kind: Kind, title: String, account: String, secret: CharArray) {
        writes++
        if (failed) error("fixture fault")
        check(vaultId == currentVaultId())
        val target = rows.getValue(vaultId)
        if (ref != null) check(target.removeAll { it.ref == ref && it.deletedAtMillis == null })
        target.add(Item(next(ref?.id ?: "new"), title, account, kind))
    }
    private fun move(vaultId: String, ref: ItemRef, time: Long?) {
        check(vaultId == currentVaultId())
        writes++
        val target = rows.getValue(vaultId)
        val index = target.indexOfFirst { it.ref == ref && (it.deletedAtMillis == null) == (time != null) }
        target[index] = target[index].copy(ref = next(ref.id), deletedAtMillis = time)
    }
    override fun trash(vaultId: String, ref: ItemRef) = move(vaultId, ref, NOW)
    override fun restore(vaultId: String, ref: ItemRef) = move(vaultId, ref, null)
}

private fun CharArray.wiped() = check(isNotEmpty() && all { it.code == 0 })

private fun scenario(name: String, block: Controller.(Fixture) -> Unit) {
    val core = Fixture()
    val controller = Controller(core)
    core.permit = true
    val input = charArrayOf('x')
    controller.unlock(input)
    input.wiped()
    check(controller.state.unlocked && !controller.state.syncAvailable)
    controller.choose("one")
    controller.block(core)
    controller.lock()
    check(!core.active && !controller.state.unlocked && controller.state.items.isEmpty())
    check(controller.state.query.isEmpty() && controller.state.vaults.isEmpty())
    println("PASS $name")
}

fun main() {
    for (core in listOf(UnavailableCore, Fixture(), Fixture().apply { failed = true })) {
        val controller = Controller(core)
        val input = charArrayOf('x')
        controller.unlock(input)
        input.wiped()
        check(!controller.state.unlocked && controller.state.items.isEmpty())
        val field = charArrayOf('y')
        controller.save(null, Kind.LOGIN, "X", "", field)
        field.wiped()
        check(!controller.state.syncAvailable)
    }
    println("PASS unavailable, rejected and failed unlock")
    scenario("search, accounts and vault isolation") { core ->
        search("aLpHa")
        check(state.items.map { it.account }.toSet() == setOf("first", "second"))
        search("SECOND")
        check(state.items.single().id == "b")
        choose("two")
        check(!core.active && !state.unlocked && state.items.isEmpty() && state.vaults.isEmpty())
        core.permit = false
        unlock(charArrayOf('x'))
        check(core.target == "two" && !state.unlocked)
        core.permit = true
        unlock(charArrayOf('x'))
        check(core.target == "two" && state.vault?.id == "two")
        check(state.query.isEmpty() && state.items.single().title == "Other")
    }
    scenario("secret callbacks and zeroing") { core ->
        var callbacks = 0
        reveal(key("a")) { check(it.contentEquals(charArrayOf('x', 'a'))); callbacks++ }
        core.output!!.wiped()
        copy(key("b")) { check(it.contentEquals(charArrayOf('x', 'b'))); callbacks++ }
        core.output!!.wiped()
        check(callbacks == 2 && core.reads == 2)
    }
    scenario("unsupported, missing and deleted items") { core ->
        for (id in listOf("d", "e", "f", "unknown", "recent")) {
            reveal(key(id)) { error("unexpected reveal") }
            copy(key(id)) { error("unexpected copy") }
        }
        for (kind in listOf(Kind.SSH, Kind.PASSKEY, Kind.TOTP)) {
            val input = charArrayOf('z')
            save(null, kind, "Synthetic", "", input)
            input.wiped()
        }
        check(core.reads == 0 && core.writes == 0)
    }
    scenario("create and edit") {
        val field = charArrayOf('y')
        save(null, Kind.NOTE, "New", "", field)
        field.wiped()
        val created = state.items.single { it.title == "New" }
        save(created.ref, Kind.NOTE, "Changed", "", charArrayOf())
        check(state.items.single { it.id == created.id }.title == "Changed")
    }
    scenario("indefinite Trash, 45 days past and future") { core ->
        trash(key("a"))
        check(state.items.none { it.id == "a" })
        showTrash(true)
        check(state.items.map { it.id }.toSet() == setOf("recent", "a", "old"))
        restore(key("old"))
        restore(key("recent"))
        restore(state.items.single().ref)
        check(core.writes == 4 && state.items.isEmpty())
        showTrash(false)
        check(state.items.any { it.id == "a" })
    }
    scenario("failed write clears inputs") { core ->
        core.failed = true
        val field = charArrayOf('y')
        save(null, Kind.LOGIN, "Synthetic", "test", field)
        field.wiped()
        check(core.writes == 1 && state.message?.contains("fixture fault") != true)
    }
    scenario("relocking drops metadata and blocks reads") { core ->
        search("Alpha")
        lock()
        reveal(key("a")) { error("locked reveal") }
        copy(key("a")) { error("locked copy") }
        check(core.reads == 0)
    }
    scenario("copy failure wipes transient value and locks") { core ->
        copy(key("a")) { error("fixture fault") }
        core.output!!.wiped()
        check(!state.unlocked && !core.active && state.message?.contains("fixture fault") != true)
    }
    scenario("wrong vault returned by core fails closed") { core ->
        choose("two")
        core.mismatched = true
        unlock(charArrayOf('x'))
        check(!state.unlocked && !core.active && state.items.isEmpty())
    }
    scenario("sibling revisions remain distinct, stale actions ignored") { core ->
        val left = key("conflict")
        val right = ItemRef("conflict", "r2")
        check(state.items.count { it.id == left.id } == 2)
        save(left, Kind.LOGIN, "Edited", "", charArrayOf())
        check(state.items.single { it.ref == right }.title == "Right")
        check(state.items.none { it.ref == left })
        trash(left)
        reveal(left) { error("stale revision") }
        check(core.writes == 1 && core.reads == 0)
        trash(right)
        check(state.items.single { it.id == left.id }.title == "Edited")
        showTrash(true)
        val deleted = state.items.single { it.id == left.id }
        check(deleted.title == "Right" && deleted.ref != right)
        restore(deleted.ref)
        showTrash(false)
        check(state.items.count { it.id == left.id } == 2)
    }
    scenario("concurrent revision change rejects stale write") { core ->
        val original = key("a")
        core.save("one", original, Kind.LOGIN, "Remote", "", charArrayOf())
        val field = charArrayOf('x')
        save(original, Kind.LOGIN, "Local", "", field)
        field.wiped()
        check(!state.unlocked)
        unlock(charArrayOf('x'))
        check(state.items.single { it.id == "a" }.title == "Remote")
    }
}
