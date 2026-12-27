package dev.mypass

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.ParcelFileDescriptor
import org.json.JSONArray
import org.json.JSONObject
import java.io.*
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

internal data class LoginRow(val id: String, val title: String, val origin: String,
    val user: String, val deleted: Boolean, val conflict: Boolean) {
    override fun toString() = "LoginRow(redacted)"
}

/** Calls run on one worker. lock() may be called from the UI thread. */
internal class LoginSession(context: Context) {
    private val app = context.applicationContext
    private val owner = AtomicReference<Process?>()
    private val channel = AtomicReference<ParcelFileDescriptor?>()
    private val endpoint = "com.smallthingz.centeral" + if (app.packageName.endsWith(".syncqa")) ".syncqa" else ""
    private val uri = Uri.parse("content://$endpoint.passwords")
    private val accountId = Regex("[0-9a-f]{64}")
    private lateinit var reader: BufferedReader
    fun exists() = File(app.noBackupFilesDir, "personal.mypass").exists()

    fun lock() {
        owner.getAndSet(null)?.destroyForcibly()
        runCatching { channel.getAndSet(null)?.close() }
    }

    private fun start(): Process {
        check(owner.get() == null)
        val exe = File(app.applicationInfo.nativeLibraryDir, "libmypass.so")
        val child = ProcessBuilder(exe.path, "--mobile").directory(app.noBackupFilesDir).start()
        if (!owner.compareAndSet(null, child)) {
            child.destroyForcibly()
            error("Vault busy")
        }
        return child
    }

    private fun send(p: Process, command: JSONObject) {
        val data = (command.toString() + "\n").toByteArray()
        try {
            require(data.size <= 65536)
            p.outputStream.apply { write(data); flush() }
        } finally { data.fill(0) }
    }

    private fun request(command: JSONObject): JSONArray {
        val p = checkNotNull(owner.get())
        try {
            send(p, command)
            val result = JSONArray(checkNotNull(reader.readLine()))
            check(owner.get() === p)
            return result
        } catch (e: Exception) {
            lock()
            throw e
        }
    }

    private fun rows(command: JSONObject): List<LoginRow> {
        val entries = request(command)
        return List(entries.length()) { i ->
            val row = entries.getJSONObject(i)
            LoginRow(row.getString("id"), row.getString("title"), row.getString("origin"),
                row.getString("user"), row.getBoolean("deleted"), row.getBoolean("conflict"))
        }
    }

    fun unlock(password: CharArray, create: Boolean): List<LoginRow> = try {
        reader = start().inputStream.bufferedReader()
        rows(JSONObject().put("op", if (create) "create" else "unlock").put("password", String(password)))
    } finally { password.fill('\u0000') }

    fun save(base: LoginRow?, title: String, origin: String, user: String, password: CharArray) = try {
        rows(JSONObject().put("op","save").put("id",base?.id.orEmpty()).put("title",title)
            .put("origin",origin).put("user",user).put("password",String(password)))
    } finally { password.fill('\u0000') }

    fun trash(row: LoginRow) = rows(JSONObject().put("op","trash").put("id",row.id))
    fun restore(row: LoginRow) = rows(JSONObject().put("op","restore").put("id",row.id))
    fun reveal(row: LoginRow) = request(JSONObject().put("op","reveal").put("id",row.id)).getString(0).toCharArray()

    fun account(): String {
        val pm = app.packageManager
        check(pm.resolveContentProvider(uri.authority!!, 0)?.packageName == endpoint)
        check(pm.checkSignatures(app.packageName,endpoint) == PackageManager.SIGNATURE_MATCH)
        val id = checkNotNull(app.contentResolver.call(uri, "identity", null, null)?.getString("account"))
        require(accountId.matches(id))
        return id
    }

    fun sync(account: String, password: CharArray) {
        try {
            require(account == account())
            val file = checkNotNull(app.contentResolver.openFileDescriptor(Uri.withAppendedPath(uri,"sync/$account"),"rw"))
            channel.set(file)
            val from = DataInputStream(ParcelFileDescriptor.AutoCloseInputStream(file))
            val to = DataOutputStream(ParcelFileDescriptor.AutoCloseOutputStream(ParcelFileDescriptor.dup(file.fileDescriptor)))
            to.use {
                val p = start()
                send(p, JSONObject().put("op","sync").put("account",account).put("password",String(password)))
                password.fill('\u0000')
                val max = 3 * 1024 * 1024
                DataOutputStream(p.outputStream).use { dest ->
                    val id = ByteArray(64)
                    from.readFully(id)
                    dest.write(id)
                    var left = 32 * 1024 * 1024
                    var peers = 0
                    while (true) {
                        val n = from.readInt()
                        dest.writeInt(n)
                        if (n == 0) break
                        require(n in 1..minOf(max,left) && ++peers <= 128)
                        left -= n
                        val block = ByteArray(n+64)
                        from.readFully(block)
                        dest.write(block)
                    }
                }
                val reply = DataInputStream(p.inputStream)
                val size = reply.readInt()
                require(size in 1..max)
                val bytes = ByteArray(size)
                reply.readFully(bytes)
                check(p.waitFor(10,TimeUnit.SECONDS) && p.exitValue()==0 && owner.get()===p)
                to.writeInt(size)
                to.write(bytes)
                to.flush()
                check(from.read()==1)
            }
        } finally {
            password.fill('\u0000')
            lock()
        }
    }
}
