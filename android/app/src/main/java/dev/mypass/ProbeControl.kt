package dev.mypass

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.util.AtomicFile
import java.io.File
import java.io.RandomAccessFile
import kotlin.concurrent.thread

/** DUMP-gated control in a separate process. No control request can perform an exchange. */
class ProbeControl : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action !in setOf("dev.mypass.ARM", "dev.mypass.STATUS", "dev.mypass.CLEAR")) return
        val app = context.applicationContext
        val ordered = isOrderedBroadcast
        val reply = goAsync()
        thread {
            try {
                val result = runCatching {
                    if (action == "dev.mypass.STATUS") status(app)
                    else locked(app) {
                        val arm = action == "dev.mypass.ARM"
                        save(app, "OFF")
                        LoginSession(app).account() // verifies provider package and signature
                        val op = if (arm) "probeArm" else "probeClear"
                        val uri = Uri.parse("content://${app.centeral}.passwords")
                        check(app.contentResolver.call(uri, op, null, null)?.getBoolean("ok") == true)
                        save(app, if (arm) "ARMED" else "OFF")
                        status(app)
                    }
                }.getOrDefault("ERROR")
                if (ordered) reply.resultData = result
            } finally { reply.finish() }
        }
    }

    companion object {
        private const val FIXTURE = "MyPass probe fixture only"
        private fun state(app: Context) = AtomicFile(File(app.noBackupFilesDir, "probe.state"))
        private fun save(app: Context, value: String) {
            val file = state(app)
            val out = file.startWrite()
            try {
                out.write("$value ${System.currentTimeMillis()}".toByteArray())
                file.finishWrite(out)
            } catch (e: Exception) { file.failWrite(out); throw e }
        }
        private fun status(app: Context): String {
            val data = runCatching { state(app).readFully().decodeToString().split(' ') }.getOrNull() ?: return "OFF"
            val then = data.getOrNull(1)?.toLongOrNull() ?: return "OFF"
            if (System.currentTimeMillis() - then !in 0L..300000L) return "OFF"
            return data.first().takeIf { it in setOf("ARMED","RECEIVING","DELIVERED","ERROR") } ?: "OFF"
        }
        private fun <T> locked(app: Context, task: () -> T): T =
            RandomAccessFile(File(app.noBackupFilesDir, "probe.lock"), "rw").use { file ->
                checkNotNull(file.channel.tryLock()).use { task() }
            }

        // Called only after the normal receiver has verified Centeral's signed broadcast.
        fun wake(context: Context, receiver: BroadcastReceiver) {
            val app = context.applicationContext
            if (status(app) != "ARMED") return
            val reply = receiver.goAsync()
            thread {
                try {
                    runCatching { locked(app) {
                        if (status(app) != "ARMED") return@locked
                        save(app, "RECEIVING")
                        val result = runCatching {
                            LoginSession.probe(app) { session ->
                                val account = session.account()
                                check(session.unlock(FIXTURE.toCharArray(), true).isEmpty())
                                session.lock()
                                check(session.unlock(FIXTURE.toCharArray(), false, account).isEmpty())
                                val row = session.exchange(account).single()
                                check(row.title == "Probe" && row.origin == "https://probe.invalid" &&
                                    row.user == "closed" && !row.deleted && !row.conflict)
                                val pass = session.reveal(row)
                                try { check(pass.size == 48 && pass.all { it in "0123456789abcdef" }) }
                                finally { pass.fill('\u0000') }
                            }
                        }
                        save(app, if (result.isSuccess) "DELIVERED" else "ERROR")
                    } }
                } finally { reply.finish() }
            }
        }
    }
}
