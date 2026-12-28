package dev.mypass

import android.content.Context
import android.content.SharedPreferences
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** Actual app preference facts owned by this test; no native vault or key. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk=[35], manifest=Config.NONE)
class AbsentVaultEntryTest {
    private val app get() = RuntimeEnvironment.getApplication()
    private fun preferences(name: String) = app.getSharedPreferences(name,Context.MODE_PRIVATE)
    private val names = listOf("biometric","screen-session","centeral","probe-screen",
        "personal-vault-presence","native-login-pins")
    private fun snapshot() = names.associateWith { preferences(it).all.toMap() }
    private fun entry(activity: MainActivity, exists: Boolean): VaultEntry {
        val method = MainActivity::class.java.getDeclaredMethod("entryPolicy", Boolean::class.javaPrimitiveType)
        method.isAccessible = true
        return method.invoke(activity,exists) as VaultEntry
    }
    private fun seed(name: String, body: (SharedPreferences.Editor)->Unit) {
        assertTrue(preferences(name).edit().also(body).commit())
    }
    private fun clearAll() = names.forEach { assertTrue(preferences(it).edit().clear().commit()) }

    @Test fun freshAbsenceCanCreateAndExistingVaultCanUnlock() {
        clearAll()
        val activity = Robolectric.buildActivity(MainActivity::class.java).get()
        val before = snapshot()
        assertEquals(VaultEntry.Create,entry(activity,false))
        assertEquals(VaultEntry.Unlock,entry(activity,true))
        assertEquals(before,snapshot())
        // Diagnostic probe state is not a personal enrollment.
        seed("probe-screen") { it.putString("probe.screen","synthetic diagnostic") }
        seed("native-login-pins") { it.putString("unrelated","synthetic unrelated metadata") }
        assertEquals(VaultEntry.Create,entry(activity,false))
    }

    @Test fun eachPriorPolicyOrMalformedLinkPreservesRecoveryEvidence() {
        val cases = listOf<Pair<String,(SharedPreferences.Editor)->Unit>>(
            "biometric" to { it.putString("personal.unlock","owned synthetic enrollment") },
            "biometric" to { it.putBoolean("off",true) },
            "screen-session" to { it.putString("personal.screen","owned synthetic envelope") },
            "screen-session" to { it.putLong("deadline",Long.MAX_VALUE) },
            "screen-session" to { it.putBoolean("enabled",true) },
            "screen-session" to { it.putBoolean("setup",true) },
            "centeral" to { it.putString("account","a".repeat(64)) },
            "centeral" to { it.putInt("account",3) },
            "centeral" to { it.putBoolean("off",true) },
            "centeral" to { it.putBoolean("pending",true) },
            "centeral" to { it.putLong("pendingGeneration",7) },
            "personal-vault-presence" to { it.putBoolean("authenticated",true) },
            "personal-vault-presence" to { it.putString("authenticated","malformed synthetic marker") },
            "native-login-pins" to { it.putString("signer.org.example.app","owned synthetic signer") },
            "native-login-pins" to { it.putString("item."+"1".repeat(32),"org.example.app") }
        )
        val activity = Robolectric.buildActivity(MainActivity::class.java).get()
        for ((name,value) in cases) {
            clearAll(); seed(name,value)
            val before = snapshot()
            assertEquals(name,VaultEntry.Recovery,entry(activity,false))
            assertEquals(VaultEntry.Unlock,entry(activity,true))
            assertEquals(before,snapshot())
        }
    }

    @Test fun displayedFreshFormMustReAdmitBeforeCreatingLinkedOrPriorVault() {
        clearAll()
        val activity = Robolectric.buildActivity(MainActivity::class.java).get()
        assertEquals(VaultEntry.Create,entry(activity,false))
        seed("centeral") { it.putString("account","b".repeat(64)) }
        val before = snapshot()
        assertEquals(VaultEntry.Recovery,entry(activity,false))
        assertEquals(before,snapshot())
    }

    @Test fun priorPlainAuthenticatedVaultAloneBlocksFreshCreate() {
        clearAll()
        assertTrue(PersonalVaultReceipt.afterAuthenticatedOpen(app)) // owned synthetic receipt only
        val before = snapshot()
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        val activity = controller.get()
        try {
            assertEquals(VaultEntry.Recovery,entry(activity,false))
            val gate = MainActivity::class.java.getDeclaredMethod("gate",Boolean::class.javaPrimitiveType,String::class.java)
            gate.isAccessible = true
            gate.invoke(activity,true,"")
            val root = MainActivity::class.java.getDeclaredField("root").apply { isAccessible=true }.get(activity) as ViewGroup
            fun fields(view: View): Int = when (view) {
                is EditText -> 1
                is ViewGroup -> (0 until view.childCount).sumOf { fields(view.getChildAt(it)) }
                else -> 0
            }
            assertTrue(root.childCount > 0); assertEquals(0,fields(root))
            assertEquals(before,snapshot())
        } finally { controller.destroy() }
        assertEquals(before,snapshot())
    }

    @Test fun authenticatedProcessWithMissingDurableMarkerCannotRenderCreate() {
        clearAll()
        assertTrue(PersonalVaultReceipt.afterAuthenticatedOpen(app)) // owned synthetic boundary
        // Model loss of the only durable marker while the same app is alive.
        // The production flow must not write or recreate this metadata here.
        assertTrue(preferences("personal-vault-presence").edit().clear().commit())
        val before=snapshot()
        val controller=Robolectric.buildActivity(MainActivity::class.java).create()
        val activity=controller.get()
        try {
            assertEquals(VaultEntry.Recovery,entry(activity,false))
            assertEquals(VaultEntry.Unlock,entry(activity,true))
            val gate=MainActivity::class.java.getDeclaredMethod("gate",Boolean::class.javaPrimitiveType,String::class.java)
            gate.isAccessible=true;gate.invoke(activity,true,"")
            val root=MainActivity::class.java.getDeclaredField("root").apply { isAccessible=true }.get(activity) as ViewGroup
            fun fields(view: View): Int = when (view) {
                is EditText -> 1
                is ViewGroup -> (0 until view.childCount).sumOf { fields(view.getChildAt(it)) }
                else -> 0
            }
            assertTrue(root.childCount>0);assertEquals(0,fields(root))
            assertEquals(before,snapshot())
        } finally { controller.destroy() }
        assertEquals(before,snapshot())
    }

    @Test fun actualMissingVaultGateDoesNotRenderPasswordFieldsOrForget() {
        clearAll()
        seed("biometric") { it.putString("personal.unlock","owned synthetic enrollment") }
        seed("screen-session") { it.putString("personal.screen","owned synthetic envelope").putLong("deadline",Long.MAX_VALUE).putBoolean("enabled",true) }
        seed("centeral") { it.putString("account","c".repeat(64)) }
        val before = snapshot()
        // Create attaches/builds the actual UI but deliberately never resumes,
        // so no presence worker or native helper is launched by this test.
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        val activity = controller.get()
        try {
            val gate = MainActivity::class.java.getDeclaredMethod("gate",Boolean::class.javaPrimitiveType,String::class.java)
            gate.isAccessible = true
            gate.invoke(activity,true,"")
            val root = MainActivity::class.java.getDeclaredField("root").apply { isAccessible=true }.get(activity) as ViewGroup
            fun fields(view: View): Int = when (view) {
                is EditText -> 1
                is ViewGroup -> (0 until view.childCount).sumOf { fields(view.getChildAt(it)) }
                else -> 0
            }
            assertTrue(root.childCount > 0)
            assertEquals(0,fields(root))
            val notice = MainActivity::class.java.getDeclaredField("notice").apply { isAccessible=true }.get(activity) as String
            assertTrue(notice.contains("restore the existing vault"))
            assertTrue(notice.contains("New vault setup is separate"))
            assertEquals(before,snapshot())
        } finally { controller.destroy() }
        assertEquals(before,snapshot())
    }
}
