package dev.mypass

/** Main-thread-only registrations for authenticated foreground lists. The
 * identity belongs to its Activity, not a callback which a successor can
 * accidentally replace or clear. Most recent active owner receives hints;
 * retiring it permits fallback to another still-active split-window owner.
 */
internal class SyncWakeOwners {
    private data class Entry(val owner: Any, val wake: () -> Unit)
    private val active = ArrayList<Entry>()

    fun register(owner: Any, wake: () -> Unit) {
        retire(owner)
        active.add(Entry(owner,wake))
    }

    fun retire(owner: Any) {
        active.removeAll { it.owner === owner }
    }

    // Trusted Centeral receiver only: notify the current foreground owner.
    fun notifyCurrent() = active.lastOrNull()?.wake?.invoke()

    // An Activity's resume/retry/completion must never invoke its successor.
    fun notifyOwner(owner: Any) = active.lastOrNull()?.takeIf { it.owner === owner }?.wake?.invoke()
}

/** A foreground visit has no authority until its own authentication or saved
 * session revalidation succeeds. Only permits() is read on the sync worker;
 * the volatile admitted identity is cleared before pause/retirement/new visit.
 */
internal class SyncWakeVisit {
    private var foreground: Any? = null
    @Volatile private var admitted: Any? = null

    fun begin(): Any {
        admitted = null
        return Any().also { foreground = it }
    }
    fun current(): Any? = foreground
    fun isCurrent(visit: Any): Boolean = foreground === visit
    fun admit(visit: Any?): Boolean {
        if (visit == null || foreground !== visit) return false
        admitted = visit
        return true
    }
    fun ready(): Any? = admitted?.takeIf { it === foreground }
    fun permits(visit: Any): Boolean = admitted === visit
    fun retireAdmission() { admitted = null }
    fun pause() {
        admitted = null
        foreground = null
    }
}
