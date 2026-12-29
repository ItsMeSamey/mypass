package dev.mypass

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject
import java.io.*

internal data class LoginRow(val id: String, val title: String, val origin: String,
    val user: String, val deleted: Boolean, val conflict: Boolean) {
    override fun toString() = "LoginRow(redacted)"
}

/** Exact same actor rejected a no-longer-current login reference without
 * disclosing or mutating it. The refresh is metadata only. */
internal class StaleLoginRows(val rows: List<LoginRow>, val trash: Boolean) :
    Exception("Entry changed. Open it again.")

internal class Authenticator(val id: String, val title: String, val issuer: String, val account: String,
                             val deleted: Boolean, val conflict: Boolean)

/** Exact same actor rejected a stale authenticator selection; no digits or
 * mutation from the refused operation. Preserve the original list view. */
internal class StaleCodeRows(val rows: List<Authenticator>, val trash: Boolean) :
    Exception("Code changed. Open it again.")

internal fun isStaleCodeReply(command: JSONObject, result: JSONArray): Boolean {
    val op = command.opt("op") as? String ?: return false
    val ref = command.opt("id") as? String ?: return false
    val marker = result.optJSONObject(0) ?: return false
    return op in setOf("code","trashCode","restoreCode") &&
        ref.length == 64 && ref.all { it in '0'..'9' || it in 'a'..'f' } &&
        ref.take(32).any { it != '0' } && ref.drop(32).any { it != '0' } &&
        result.length() == 1 && marker.length() == 1 && marker.opt("error") == "stale_code"
}

/** Calls run on one worker. lock() may be called from the UI thread. */
internal class LoginSession private constructor(context: Context, private val probe: File?) {
    constructor(context: Context) : this(context, null)

    companion object {
        fun probe(context: Context, task: (LoginSession) -> Unit) {
            val dir = java.nio.file.Files.createTempDirectory(context.cacheDir.toPath(), "probe-").toFile()
            val session = LoginSession(context, dir)
            try { task(session) } finally { session.lock(); dir.deleteRecursively() }
        }
    }
    private val app = context.applicationContext
    private val resources = SessionResources<Process, ParcelFileDescriptor>()
    private val endpoint = app.centeral
    private val uri = Uri.parse("content://$endpoint.passwords")
    private val accountId = Regex("[0-9a-f]{64}")
    private lateinit var reader: BufferedReader
    fun exists() = personalVaultExists((probe ?: app.noBackupFilesDir).toPath())

    fun lock() = retire()

    private fun retire(expected: Process? = null) {
        val retired = resources.retire(expected) ?: return
        try { retired.process?.destroyForcibly() }
        finally { runCatching { retired.channel?.close() } }
    }

    private fun start(): Process {
        val ticket = resources.startTicket()
        val exe = File(app.applicationInfo.nativeLibraryDir, "libmypass.so")
        val child = ProcessBuilder(exe.path, "--mobile").directory(probe ?: app.noBackupFilesDir).start()
        if (!resources.install(ticket, child)) {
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

    private fun request(command: JSONObject,localBound:Boolean = false): JSONArray {
        val p = checkNotNull(resources.current())
        try {
            send(p, command)
            val result = JSONArray(if(localBound) readLocalReply(reader) else checkNotNull(reader.readLine()))
            check(resources.current() === p)
            return result
        } catch (e: Exception) {
            retire(p)
            throw e
        }
    }

    private fun rows(command: JSONObject) = parseRows(request(command))

    private fun parseRows(entries: JSONArray): List<LoginRow> {
        return List(entries.length()) { i ->
            val row = entries.getJSONObject(i)
            LoginRow(row.getString("id"), row.getString("title"), row.getString("origin"),
                row.getString("user"), row.getBoolean("deleted"), row.getBoolean("conflict"))
        }
    }

    fun unlock(password: CharArray, create: Boolean, account: String? = null): List<LoginRow> {
        val result = try {
            reader = start().inputStream.bufferedReader()
            rows(JSONObject().put("op", if (create) "create" else "unlock").put("password", String(password))
                .put("account", account.orEmpty()))
        } finally { password.fill('\u0000') }
        // Only an actual successful authenticated default personal-vault
        // helper reply records prior existence; diagnostic vaults never do.
        if (probe == null) PersonalVaultReceipt.afterAuthenticatedOpen(app)
        return result
    }

    private fun <T> loginRequest(command: JSONObject, decode: (JSONArray) -> T): T {
        val owner = checkNotNull(resources.current())
        try {
            val result = request(command)
            val op = command.getString("op")
            val marker = result.optJSONObject(0)
            if (marker?.has("error") == true) {
                // Only the exact fixed marker from the original owner is
                // recoverable. No error object can become a password or row.
                val ref = command.optString("id")
                check(op in setOf("save","trash","restore","reveal") && ref.length == 64 &&
                    ref.all { it in '0'..'9' || it in 'a'..'f' })
                check(result.length() == 1 && marker.length() == 1 && marker.opt("error") == "stale_login")
                check(resources.current() === owner)
                val refreshed = parseRows(request(JSONObject().put("op","logins")))
                check(resources.current() === owner)
                throw StaleLoginRows(refreshed,op == "restore")
            }
            return decode(result)
        } catch (e: StaleLoginRows) {
            throw e
        } catch (e: Exception) {
            retire(owner)
            throw e
        }
    }

    private fun loginRows(command: JSONObject) = loginRequest(command, ::parseRows)

    fun save(base: LoginRow?, title: String, origin: String, user: String, password: CharArray) = try {
        loginRows(JSONObject().put("op","save").put("id",base?.id.orEmpty()).put("title",title)
            .put("origin",origin).put("user",user).put("password",String(password)))
    } finally { password.fill('\u0000') }

    fun trash(row: LoginRow) = loginRows(JSONObject().put("op","trash").put("id",row.id))
    fun restore(row: LoginRow) = loginRows(JSONObject().put("op","restore").put("id",row.id))
    fun reveal(row: LoginRow) = loginRequest(JSONObject().put("op","reveal").put("id",row.id)) { result ->
        check(result.length() == 1)
        val value = result.get(0) as? String ?: error("Invalid login reply")
        check(value.isNotEmpty())
        value.toCharArray()
    }

    private fun authenticators(command: JSONObject): List<Authenticator>? {
        val items = request(command)
        if (items.optJSONObject(0)?.has("error") == true) return null
        return parseAuthenticators(items)
    }

    private fun parseAuthenticators(items: JSONArray): List<Authenticator> =
        List(items.length()) { i ->
            val item = items.getJSONObject(i)
            Authenticator(item.getString("id"), item.getString("title"), item.getString("issuer"),
                item.getString("account"), item.getBoolean("deleted"), item.getBoolean("conflict"))
        }

    private fun <T> codeRequest(command: JSONObject, decode: (JSONArray) -> T): T {
        val owner = checkNotNull(resources.current())
        try {
            val result = request(command)
            if (result.optJSONObject(0)?.has("error") == true) {
                check(isStaleCodeReply(command,result))
                check(resources.current() === owner)
                val refreshed = parseAuthenticators(request(JSONObject().put("op","authenticators")))
                check(resources.current() === owner)
                throw StaleCodeRows(refreshed,command.getString("op") == "restoreCode")
            }
            check(resources.current() === owner)
            return decode(result)
        } catch (e: StaleCodeRows) {
            throw e
        } catch (e: Exception) {
            retire(owner)
            throw e
        }
    }

    fun codes() = checkNotNull(authenticators(JSONObject().put("op", "authenticators")))
    fun moveCode(item: Authenticator) = codeRequest(JSONObject()
        .put("op", if (item.deleted) "restoreCode" else "trashCode").put("id", item.id), ::parseAuthenticators)

    fun enroll(issuer: String, user: String, seed: CharArray, settings: TotpEnrollment) = try {
        authenticators(JSONObject().put("op", "enroll").put("issuer", issuer).put("title", issuer)
            .put("user", user).put("seed", String(seed).filterNot { it.isWhitespace() }.uppercase().trimEnd('='))
            .put("algorithm", settings.algorithm).put("digits", settings.digits).put("period", settings.period))
    } finally { seed.fill('\u0000') }

    fun code(item: Authenticator): VerificationCode =
        codeRequest(JSONObject().put("op", "code").put("id", item.id)) { result ->
            check(result.length() == 1)
            val data = result.getJSONObject(0)
            fun seconds(key: String): Long = when (val value = data.get(key)) {
                is Int -> value.toLong()
                is Long -> value
                else -> error("Invalid code window")
            }
            val window = VerificationWindow.received(
                seconds("start"), seconds("end"), System.currentTimeMillis(), SystemClock.elapsedRealtime())
            VerificationCode(data.get("code") as? String ?: error("Invalid verification code"), window)
        }

    private fun localPages(owner:Process,kind:LocalKind,trash:Boolean,first:JSONArray):List<LocalRow> {
        var result=first
        val pages=LocalPageAccumulator(kind)
        repeat((LOCAL_MAX_ROWS+LOCAL_PAGE_ROWS-1)/LOCAL_PAGE_ROWS) {
            check(resources.current()===owner)
            if(pages.offset>0&&exactLocalError(result,"stale_local_page")) throw LocalPageChanged(kind,trash)
            if(pages.append(result))return pages.finish()
            result=request(localCommand("list",pages.nextFields()),localBound=true)
        }
        error("Local item page limit")
    }

    private fun <T> localRequest(kind:LocalKind,action:String,fields:JSONObject,
                                 target:LocalRow? = null,invalidAllowed:Boolean = false,
                                 decode:(JSONArray,Process)->T):T? {
        val owner=checkNotNull(resources.current())
        try {
            val result=request(localCommand(action,fields),localBound=true)
            if(result.optJSONObject(0)?.has("error")==true) {
                check(resources.current() === owner)
                if(invalidAllowed && exactLocalError(result,"invalid_local")) return null
                check(target != null && validLocalRef(target.id) && target.kind==kind &&
                    exactLocalError(result,"stale_local"))
                val refreshed=localPages(owner,kind,target.deleted,
                    request(localCommand("list",localListFields(kind)),localBound=true))
                check(resources.current() === owner)
                throw StaleLocalRows(kind,refreshed,target.deleted)
            }
            check(resources.current() === owner)
            return decode(result,owner)
        } catch(e:StaleLocalRows){throw e}
        catch(e:LocalPageChanged){throw e}
        catch(e:Exception){retire(owner);throw e}
    }

    fun localItems(kind:LocalKind,trash:Boolean=false):List<LocalRow> = checkNotNull(
        localRequest(kind,"list",localListFields(kind)){result,owner -> localPages(owner,kind,trash,result)})

    fun saveLocal(base:LocalRow?,draft:LocalDraft):List<LocalRow>? = try {
        check(base==null || (validLocalRef(base.id)&&base.kind==draft.kind&&!base.deleted&&!base.conflict))
        val fields=JSONObject().put("item",draft.wire())
        if(base!=null) fields.put("id",base.id)
        localRequest(draft.kind,if(base==null)"create" else "edit",fields,base,true){result,owner ->
            localPages(owner,draft.kind,false,result)
        }
    } finally {draft.clear()}

    fun localEditFields(row:LocalRow):LocalEditFields {
        check(validLocalRef(row.id)&&!row.deleted&&!row.conflict)
        return checkNotNull(localRequest(row.kind,"edit_fields",localTarget(row),row){result,_ -> parseLocalEdit(row,result)})
    }

    fun revealLocal(row:LocalRow,field:LocalField):CharArray {
        check(validLocalRef(row.id)&&!row.deleted&&!row.conflict&&field in row.kind.fields)
        return checkNotNull(localRequest(row.kind,"reveal",localTarget(row).put("field",field.wire),row){result,_ -> parseLocalReveal(field,result)})
    }

    fun moveLocal(row:LocalRow):List<LocalRow> {
        check(validLocalRef(row.id)&&!row.conflict)
        return checkNotNull(localRequest(row.kind,if(row.deleted)"restore" else "trash",localTarget(row),row){result,owner ->
            localPages(owner,row.kind,row.deleted,result)
        })
    }

    private fun verifyProvider() {
        val pm = app.packageManager
        check(pm.resolveContentProvider(uri.authority!!, 0)?.packageName == endpoint)
        check(pm.checkSignatures(app.packageName,endpoint) == PackageManager.SIGNATURE_MATCH)
    }

    fun deviceSecret(): ByteArray {
        verifyProvider()
        val nonce = checkNotNull(app.contentResolver.call(uri, "unlockedSession", null, null)?.getByteArray("nonce"))
        if (nonce.size != 32) { nonce.fill(0); error("Session unavailable") }
        return nonce
    }

    fun account(): String {
        verifyProvider()
        val id = checkNotNull(app.contentResolver.call(uri, "identity", null, null)?.getString("account"))
        require(accountId.matches(id))
        return id
    }

    fun sync(account: String, password: CharArray) {
        try {
            unlock(password, false, account)
            exchange(account)
        } finally { lock() }
    }

    // A provider outage before exchange leaves the local session usable.
    fun exchange(account: String): List<LoginRow> {
        val p = checkNotNull(resources.current())
        require(account == account())
        val file = checkNotNull(app.contentResolver.openFileDescriptor(Uri.withAppendedPath(uri, if (probe != null) "probe/$account" else "sync/$account"), "rw"))
        var started = false
        return try {
            resources.withChannel(p, file) {
                val from = DataInputStream(ParcelFileDescriptor.AutoCloseInputStream(file))
                val id = ByteArray(64)
                from.readFully(id)
                check(resources.current() === p)
                started = true
                send(p, JSONObject().put("op","exchange").put("account", account))
                val dest = DataOutputStream(p.outputStream)
                dest.write(id)
                val max = 3 * 1024 * 1024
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
                dest.flush()
                val reply = DataInputStream(p.inputStream)
                val size = reply.readInt()
                require(size in 1..max)
                val bytes = ByteArray(size)
                reply.readFully(bytes)
                val merged = parseRows(JSONArray(checkNotNull(reader.readLine())))
                check(resources.current() === p)
                DataOutputStream(ParcelFileDescriptor.AutoCloseOutputStream(
                    ParcelFileDescriptor.dup(file.fileDescriptor))).use { to ->
                    to.writeInt(size)
                    to.write(bytes)
                    to.flush()
                    check(from.read()==1)
                }
                merged
            }
        } catch (e: Exception) {
            if (started) retire(p)
            throw e
        }
    }

    fun active() = resources.current()?.isAlive == true
}
