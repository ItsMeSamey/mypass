package dev.mypass

import android.content.ContentProvider
import android.content.ContentValues
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.ProviderInfo
import android.content.pm.Signature
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import android.os.Looper
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowContentResolver
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/** Owned synthetic provider identity only. No real Centeral/account/vault. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk=[35])
class OnDemandIdentityTest {
    @Suppress("DEPRECATION")
    @Test fun freshForegroundDoesNotProbeUnusedIdentityAndExplicitIdentityStillWorks() {
        val app=RuntimeEnvironment.getApplication()
        val temp=java.nio.file.Path.of(System.getProperty("java.io.tmpdir")).toRealPath()
        val owned=app.noBackupFilesDir.toPath().toRealPath()
        assertTrue(owned.startsWith(temp))
        val pm=app.packageManager
        val manager=shadowOf(pm)
        val endpoint=app.legacyVault.provider
        val authority="$endpoint.passwords"
        val signer=Signature(byteArrayOf(11,22,33,44)) // owned fixture signature facts only
        val own=checkNotNull(manager.getInternalMutablePackageInfo(app.packageName))
        own.signatures=arrayOf(signer)
        val remoteApp=ApplicationInfo().apply { packageName=endpoint; uid=app.applicationInfo.uid+1 }
        manager.installPackage(PackageInfo().apply {
            packageName=endpoint; applicationInfo=remoteApp; signatures=arrayOf(signer)
        })
        val info=ProviderInfo().apply {
            packageName=endpoint; name="OwnedIdentityProvider"; this.authority=authority
            applicationInfo=remoteApp; enabled=true; exported=true
        }
        manager.addOrUpdateProvider(info)
        val calls=AtomicInteger()
        val observed=AtomicReference<CountDownLatch?>()
        val account="a".repeat(64)
        val provider=object : ContentProvider() {
            override fun onCreate()=true
            override fun call(method: String,arg: String?,extras: Bundle?): Bundle {
                assertEquals("identity",method)
                calls.incrementAndGet(); observed.get()?.countDown()
                return Bundle().apply { putString("account",account) }
            }
            override fun query(uri: Uri, projection: Array<out String>?, selection: String?,
                selectionArgs: Array<out String>?, sortOrder: String?): Cursor?=error("No query")
            override fun getType(uri: Uri): String?=null
            override fun insert(uri: Uri, values: ContentValues?): Uri?=error("No insert")
            override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int=error("No delete")
            override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int=error("No update")
        }
        provider.attachInfo(app,info)
        ShadowContentResolver.registerProviderInternal(authority,provider)
        // Actual Android synthetic PM facts and real LoginSession identity
        // adapter must already succeed; a silent provider denial cannot pass.
        assertEquals(endpoint,pm.resolveContentProvider(authority,0)?.packageName)
        assertEquals(PackageManager.SIGNATURE_MATCH,pm.checkSignatures(app.packageName,endpoint))
        assertEquals(account,LoginSession(app).account()); assertEquals(1,calls.get())
        assertTrue(app.syncPrefs.all.isEmpty()); assertFalse(LoginSession(app).exists())
        calls.set(0);val foregroundCall=CountDownLatch(1);observed.set(foregroundCall)
        val controller=Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
        val activity=controller.get()
        try {
            // Wait for the actual fresh-vault storage worker and main update.
            val busy=MainActivity::class.java.getDeclaredField("busy").apply { isAccessible=true }
            val end=System.nanoTime()+TimeUnit.SECONDS.toNanos(3)
            while (busy.getBoolean(activity) && System.nanoTime()<end) {
                shadowOf(Looper.getMainLooper()).idle(); Thread.sleep(5)
            }
            shadowOf(Looper.getMainLooper()).idle()
            assertFalse("actual fresh storage observation did not finish",busy.getBoolean(activity))
            assertFalse("foreground started an unused provider identity probe",foregroundCall.await(500,TimeUnit.MILLISECONDS))
            assertEquals(0,calls.get()); assertTrue(app.syncPrefs.all.isEmpty())
            observed.set(null)
            // On-demand user settings retains this exact real verified method;
            // no foreground priming or saved discovered account is required.
            assertEquals(account,LoginSession(app).account()); assertEquals(1,calls.get())
            assertTrue(app.syncPrefs.all.isEmpty())
            // Refuse an unsupported protocol before opening a descriptor,
            // then simulate a changed package signature between inspect and open.
            val binding = app.legacyVault.inspect()
            assertFalse(binding.recordsV2)
            assertTrue(runCatching { binding.open(com.smallthingz.mysync.client.LegacyVault.Route.RECORDS) }
                .exceptionOrNull() is IllegalArgumentException)
            checkNotNull(manager.getInternalMutablePackageInfo(endpoint)).signatures =
                arrayOf(Signature(byteArrayOf(55,66)))
            assertTrue(runCatching { binding.open() }.exceptionOrNull() is IllegalStateException)
            assertTrue(runCatching { app.legacyVault.inspect() }.isFailure)
            assertEquals(2, calls.get())
        } finally { controller.pause().stop().destroy() }
    }
}
