package dev.mypass

enum class Kind(val editable: Boolean) {
    LOGIN(true), PASSKEY(false), SSH(false), TOTP(false), CARD(true), IDENTITY(true), NOTE(true)
}

data class Vault(val id: String, val name: String)
data class ItemRef(val id: String, val revision: String)
data class Item(val ref: ItemRef, val title: String, val account: String, val kind: Kind,
                val deletedAtMillis: Long? = null) {
    val id get() = ref.id
}

data class UiState(
    val available: Boolean,
    val unlocked: Boolean = false,
    val vaults: List<Vault> = emptyList(),
    val vault: Vault? = null,
    val items: List<Item> = emptyList(),
    val trash: Boolean = false,
    val query: String = "",
    val message: String? = null
) {
    val syncAvailable: Boolean get() = false
    override fun toString() = "UiState(unlocked=$unlocked)"
}

/**
 * One personal session. Rust must enforce membership, stable unique IDs,
 * active/deleted status and exact revisions on every operation. Writes must
 * atomically compare and replace only the requested revision, leaving sibling
 * revisions intact. Trash has no automatic expiry.
 * Input arrays are borrowed for this call only. secret transfers an owned,
 * disposable array. Never return seeds or private keys. An empty update
 * leaves the current secret intact. lock must be idempotent.
 */
interface VaultCore {
    val available: Boolean
    fun unlock(password: CharArray, vaultId: String?): Boolean
    fun currentVaultId(): String
    fun lock()
    fun vaults(): List<Vault>
    fun summaries(vaultId: String, trash: Boolean): List<Item>
    fun secret(vaultId: String, ref: ItemRef): CharArray
    fun save(vaultId: String, ref: ItemRef?, kind: Kind, title: String, account: String, secret: CharArray)
    fun trash(vaultId: String, ref: ItemRef)
    fun restore(vaultId: String, ref: ItemRef)
}

object UnavailableCore : VaultCore {
    override val available = false
    override fun unlock(password: CharArray, vaultId: String?) = false
    override fun currentVaultId(): String = error("Core unavailable")
    override fun lock() {}
    override fun vaults(): List<Vault> = error("Core unavailable")
    override fun summaries(vaultId: String, trash: Boolean): List<Item> = error("Core unavailable")
    override fun secret(vaultId: String, ref: ItemRef): CharArray = error("Core unavailable")
    override fun save(vaultId: String, ref: ItemRef?, kind: Kind, title: String, account: String, secret: CharArray): Unit = error("Core unavailable")
    override fun trash(vaultId: String, ref: ItemRef): Unit = error("Core unavailable")
    override fun restore(vaultId: String, ref: ItemRef): Unit = error("Core unavailable")
}

/** Confine to one serial executor. Never persist snapshots across lock or process death. */
class Controller(
    private val core: VaultCore = UnavailableCore
) {
    private var requestedVault: String? = null
    var state = UiState(core.available)
        private set

    fun lock() {
        requestedVault = null
        endSession()
    }

    private fun endSession() {
        state = UiState(state.available)
        try {
            core.lock()
        } catch (_: Exception) {
            state = UiState(false, message = "Vault unavailable. Restart MyPass.")
        }
    }

    private fun guarded(action: () -> Unit) {
        try {
            action()
        } catch (_: Exception) {
            endSession()
            if (state.available) state = state.copy(message = "Vault operation failed. Unlock again.")
        }
    }

    fun unlock(password: CharArray) {
        try {
            if (!state.available || state.unlocked) return
            guarded {
                if (password.isEmpty() || !core.unlock(password, requestedVault)) {
                    endSession()
                    state = state.copy(message = "Unable to unlock.")
                } else {
                    state = UiState(true, unlocked = true)
                    reload()
                    requestedVault = null
                }
            }
        } finally {
            password.fill(0.toChar())
        }
    }

    private fun reload() {
        val vaults = core.vaults().toList()
        check(vaults.all { it.id.isNotBlank() } && vaults.distinctBy { it.id }.size == vaults.size)
        val current = core.currentVaultId()
        val expected = state.vault?.id ?: requestedVault
        check(expected == null || expected == current)
        val vault = vaults.single { it.id == current }
        val rows = core.summaries(vault.id, state.trash)
        check(rows.all { it.id.isNotBlank() && it.ref.revision.isNotBlank() })
        check(rows.distinctBy { it.ref }.size == rows.size)
        check(rows.all { (it.deletedAtMillis != null) == state.trash })
        val q = state.query.trim()
        val visible = rows.filter { row ->
            row.title.contains(q, true) || row.account.contains(q, true) || row.kind.name.contains(q, true)
        }
        state = state.copy(vaults = vaults, vault = vault, items = visible, message = null)
    }

    fun refresh() {
        if (state.unlocked) guarded { reload() }
    }

    fun choose(vaultId: String) {
        val vault = state.vaults.singleOrNull { it.id == vaultId } ?: return
        if (vault.id == state.vault?.id) return
        requestedVault = vault.id
        endSession()
        if (state.available) state = state.copy(message = "Unlock the selected vault.")
    }

    fun search(query: String) {
        if (!state.unlocked) return
        state = state.copy(query = query)
        refresh()
    }

    fun showTrash(show: Boolean) {
        if (!state.unlocked) return
        state = state.copy(trash = show, query = "")
        refresh()
    }

    private fun selected(ref: ItemRef): Item? = state.items.singleOrNull { it.ref == ref }

    fun trash(ref: ItemRef) {
        val vault = state.vault ?: return
        if (state.trash || selected(ref) == null) return
        guarded {
            core.trash(vault.id, ref)
            reload()
        }
    }

    fun restore(ref: ItemRef) {
        val vault = state.vault ?: return
        if (!state.trash || selected(ref) == null) return
        guarded {
            core.restore(vault.id, ref)
            reload()
        }
    }

    fun save(ref: ItemRef?, kind: Kind, title: String, account: String, secret: CharArray) {
        try {
            val vault = state.vault ?: return
            if (state.trash || !kind.editable || (ref != null && selected(ref)?.kind != kind)) return
            if (title.isBlank() || (ref == null && secret.isEmpty())) {
                state = state.copy(message = "Enter a title and a value for new items.")
                return
            }
            guarded {
                core.save(vault.id, ref, kind, title.trim(), account.trim(), secret)
                state = state.copy(query = "")
                reload()
            }
        } finally {
            secret.fill(0.toChar())
        }
    }

    fun reveal(ref: ItemRef, use: (CharArray) -> Unit) = withSecret(ref, use)
    fun copy(ref: ItemRef, use: (CharArray) -> Unit) = withSecret(ref, use)

    private fun withSecret(ref: ItemRef, use: (CharArray) -> Unit) {
        val vault = state.vault ?: return
        if (state.trash || selected(ref)?.kind?.editable != true) return
        guarded {
            val buffer = core.secret(vault.id, ref)
            try {
                use(buffer)
            } finally {
                buffer.fill(0.toChar())
            }
        }
    }
}
