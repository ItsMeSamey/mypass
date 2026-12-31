package dev.mypass

import android.content.Context
import com.smallthingz.mysync.client.LegacyVault.Route
import com.smallthingz.mysync.client.VaultChannel
import android.os.ParcelFileDescriptor
import com.smallthingz.mysync.client.Identity
import com.smallthingz.mysync.client.ReviewedWriter
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject
import java.io.*
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.util.concurrent.TimeUnit

internal fun CharSequence.fitsDeposit(limit: Int): Boolean {
    if (length > limit) return false
    val bytes = ByteBuffer.allocate(limit)
    return try { Charsets.UTF_8.newEncoder().encode(CharBuffer.wrap(this), bytes, true).isUnderflow }
    finally { bytes.array().fill(0) }
}

internal data class LoginRow @JvmOverloads constructor(val id: String, val title: String, val origin: String,
    val user: String, val deleted: Boolean, val conflict: Boolean,
    val hasTotp: Boolean = false, val hasNotes: Boolean = false) {
    override fun toString() = "LoginRow(redacted)"
}

/** Exact same actor rejected a no-longer-current login reference without
 * disclosing or mutating it. The refresh is metadata only. */
internal class StaleLoginRows(val rows: List<LoginRow>, val trash: Boolean) :
    Exception("Entry changed. Open it again.")

internal class Authenticator @JvmOverloads constructor(
    val id: String, val title: String, val issuer: String, val account: String,
    val deleted: Boolean, val conflict: Boolean, val settings: TotpEnrollment = TotpEnrollment.DEFAULT)

internal class CodeWindowChanged : Exception()

/** Exact same actor rejected a stale authenticator selection; no digits or
 * mutation from the refused operation. Preserve the original list view. */
internal class StaleCodeRows(val rows: List<Authenticator>, val trash: Boolean) :
    Exception("Code changed. Open it again.")

internal fun isStaleCodeReply(command: JSONObject, result: JSONArray): Boolean {
    val op = command.opt("op") as? String ?: return false
    val ref = command.opt("id") as? String ?: return false
    val marker = result.optJSONObject(0) ?: return false
    return op in setOf("code","editCode","trashCode","restoreCode") &&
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
    private lateinit var reader: BufferedReader
    fun exists() = personalVaultExists((probe ?: app.noBackupFilesDir).toPath())

    // Visibility hint only. The native helper rechecks enrollment at publication.
    fun canDeposit() = resources.current() == null && runCatching {
        val root = (probe ?: app.noBackupFilesDir).toPath()
        Files.isRegularFile(root.resolve("personal.mypass.deposit-key"), NOFOLLOW_LINKS) &&
            personalVaultExists(root)
    }.getOrDefault(false)

    // Never reuse the unlocked actor. A deposit has no row ID and returns no vault data.
    fun deposit(title: String, origin: String, username: String, password: CharArray) {
        try {
            check(canDeposit())
            val child = start()
            try {
                send(child, JSONObject().put("op", "deposit").put("title", title)
                    .put("origin", origin).put("username", username).put("password", String(password)))
                child.outputStream.close()
                check(child.waitFor(10, TimeUnit.SECONDS) && child.exitValue() == 0)
                check(child.inputStream.use { it.readNBytes(4).contentEquals("OK\n".toByteArray()) })
                check(resources.current() === child)
            } finally { retire(child) }
        } finally { password.fill('\u0000') }
    }

    fun lock() = retire()

    private fun retire(expected: Process? = null) {
        val retired = resources.retire(expected) ?: return
        try { retired.process?.destroyForcibly() }
        finally {
            retired.channel?.let { socket ->
                // A dup owned by the writer may still be open during a lock.
                runCatching { android.system.Os.shutdown(socket.fileDescriptor, android.system.OsConstants.SHUT_RDWR) }
                runCatching { socket.close() }
            }
        }
    }

    private var changes = SnapshotChanges()
    private fun start(): Process {
        changes = SnapshotChanges()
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
        val data = mobileCommand(command)
        try {
            p.outputStream.apply { write(data); flush() }
        } finally { data.fill(0) }
    }

    private fun request(command: JSONObject,localBound:Boolean = false): JSONArray {
        val p = checkNotNull(resources.current())
        try {
            send(p, command)
            val result = JSONArray(if(localBound) readLocalReply(reader, if (command.optString("op") == "readAttachment") FILE_FRAME else LOCAL_REPLY_LIMIT) else checkNotNull(reader.readLine()))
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
                row.getString("user"), row.getBoolean("deleted"), row.getBoolean("conflict"),
                row.optBoolean("hasTotp"), row.optBoolean("hasNotes"))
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
                if (op == "save" && result.length() == 1 && marker.length() == 1 && marker.opt("error") == "invalid")
                    return decode(result)
                check(op in setOf("save","trash","restore","reveal","loginNotes") && ref.length == 64 &&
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

    fun loginNotes(row: LoginRow) = loginRequest(JSONObject().put("op","loginNotes").put("id", row.id)) {
        it.getString(0).toCharArray()
    }

    fun save(base: LoginRow?, title: String, origin: String, user: String, password: CharArray,
             notes: String? = null, totp: String? = null): List<LoginRow>? = try {
        loginRequest(JSONObject().put("op","save").put("id",base?.id.orEmpty()).put("title",title)
            .put("origin",origin).put("user",user).put("password",String(password))
            .put("notes", notes).put("totp", totp)) {
            if (it.optJSONObject(0)?.optString("error") == "invalid") null else parseRows(it)
        }
    } finally { password.fill('\u0000') }

    fun cleanupDuplicates() = CleanupResult.decode(
        request(JSONObject().put("op", "cleanupDuplicates"), localBound = true))

    fun trashBatch(ids: List<String>, restore: Boolean = false): Boolean {
        require(ids.size in 1..4096 && ids.all(::validLocalRef) && ids.toSet().size == ids.size)
        val result = request(JSONObject().put("op", if (restore) "restoreBatch" else "trashBatch").put("ids", JSONArray(ids)), localBound = true)
        return batchChanged(result)
    }

    fun logins() = rows(JSONObject().put("op", "logins"))
    fun refreshVault() = rows(JSONObject().put("op", "refreshVault"))

    fun trash(row: LoginRow) = loginRows(JSONObject().put("op","trash").put("id",row.id))
    fun restore(row: LoginRow) = loginRows(JSONObject().put("op","restore").put("id",row.id))
    fun reveal(row: LoginRow) = loginRequest(JSONObject().put("op","reveal").put("id",row.id)) { result ->
        check(result.length() == 1)
        val value = result.get(0) as? String ?: error("Invalid login reply")
        check(value.isNotEmpty())
        value.toCharArray()
    }

    private fun parseAuthenticators(items: JSONArray): List<Authenticator> =
        List(items.length()) { i ->
            val item = items.getJSONObject(i)
            Authenticator(item.getString("id"), item.getString("title"), item.getString("issuer"),
                item.getString("account"), item.getBoolean("deleted"), item.getBoolean("conflict"),
                checkNotNull(TotpEnrollment.parse(item.getString("algorithm"), item.getInt("digits").toString(),
                    item.getInt("period").toString())))
        }

    private fun <T> codeRequest(command: JSONObject, decode: (JSONArray) -> T): T {
        val owner = checkNotNull(resources.current())
        try {
            val result = request(command)
            val marker = result.optJSONObject(0)
            if (marker?.has("error") == true) {
                if (result.length() == 1 && marker.length() == 1) {
                    val op = command.getString("op")
                    if (op == "code" && marker.opt("error") == "clock") throw CodeWindowChanged()
                    if ((op == "editCode" || op == "enroll") && marker.opt("error") == "invalid") return decode(result)
                }
                check(isStaleCodeReply(command,result))
                check(resources.current() === owner)
                val refreshed = parseAuthenticators(request(JSONObject().put("op","authenticators")))
                check(resources.current() === owner)
                throw StaleCodeRows(refreshed,command.getString("op") == "restoreCode")
            }
            check(resources.current() === owner)
            return decode(result)
        } catch (e: CodeWindowChanged) {
            throw e
        } catch (e: StaleCodeRows) {
            throw e
        } catch (e: Exception) {
            retire(owner)
            throw e
        }
    }

    fun imported(action: String, args: JSONObject): JSONObject {
        val command = JSONObject().put("op", "portable_local").put("portableLocal", JSONObject().put(action, args))
        return request(command, localBound = true).getJSONObject(0)
    }

    fun importedRows() = buildList<JSONObject> {
        var cursor: String? = null
        do {
            val page = imported("list", JSONObject().put("offset", size).put("cursor", cursor))
            check(page.getInt("offset") == size)
            val rows = page.getJSONArray("rows")
            val total = page.getInt("total")
            check(rows.length() <= 128 && (size == total || rows.length() > 0))
            repeat(rows.length()) { add(rows.getJSONObject(it)) }
            cursor = page.getString("cursor")
        } while (size < total)
    }

    fun codes() = codeRequest(JSONObject().put("op", "authenticators"), ::parseAuthenticators)
    fun notes(op: String = "notes", row: NoteRow? = null, title: String = "", body: CharArray? = null): List<NoteRow> {
        val cmd = JSONObject().put("op", op).put("id", row?.id.orEmpty()).put("title", title)
        if (body != null) cmd.put("password", String(body))
        val result = request(cmd, localBound = true)
        return List(result.length()) { i ->
            val item = result.getJSONObject(i)
            NoteRow(item.getString("id"), item.getString("title"), item.getBoolean("deleted"), item.getBoolean("conflict"), item.optBoolean("hasFiles"))
        }
    }

    fun archived(id: String? = null, archived: Boolean = false): Set<String> {
        val command = if (id == null) JSONObject().put("op", "archived")
            else JSONObject().put("op", "archive").put("id", id).put("archived", archived)
        return itemIds(command)
    }

    fun olderTrash() = itemIds(JSONObject().put("op", "olderTrash"))
    fun duplicates() = parseDuplicateGroups(request(JSONObject().put("op", "duplicates"), localBound = true))

    private fun itemIds(command: JSONObject): Set<String> {
        val rows = request(command, localBound = true)
        return buildSet {
            repeat(rows.length()) { index ->
                val key = rows.get(index) as String
                check(key.length == 32 && key.all { it in "0123456789abcdef" })
                add(key)
            }
        }
    }

    fun attachments(parent: String) = request(JSONObject().put("op", "attachments").put("id", parent),
        localBound = true).checkedFiles().fileList()

    fun attach(parent: String, name: String, data: ByteArray): List<NoteFile> {
        require(validFileName(name) && data.size <= MAX_NOTE_FILE)
        val command = JSONObject().put("op", "attach").put("id", parent).put("title", name)
            .put("body", java.util.Base64.getEncoder().encodeToString(data))
        return request(command, localBound = true).checkedFiles().fileList()
    }

    fun readAttachment(parent: String, file: NoteFile): ByteArray {
        val result = request(JSONObject().put("op", "readAttachment").put("id", parent)
            .put("attachmentId", file.id), localBound = true).checkedFiles()
        val body = result.getJSONObject(0).getString("data")
        check(body.length == (file.size + 2) / 3 * 4)
        val data = java.util.Base64.getDecoder().decode(body)
        if (data.size != file.size) { data.fill(0); throw FileFailure("File size changed.") }
        return data
    }

    fun readNote(row: NoteRow): CharArray {
        val result = request(JSONObject().put("op","readNote").put("id",row.id), localBound = true)
        return (result.get(0) as String).toCharArray()
    }

    fun moveCode(item: Authenticator) = codeRequest(JSONObject()
        .put("op", if (item.deleted) "restoreCode" else "trashCode").put("id", item.id), ::parseAuthenticators)

    fun enroll(issuer: String, user: String, seed: CharArray, settings: TotpEnrollment,
               base: Authenticator? = null, title: String = issuer) = try {
        val normalized = String(seed).filterNot { it.isWhitespace() }.uppercase().trimEnd('=')
        if (normalized.isEmpty() && seed.isNotEmpty()) null else {
            val command = JSONObject().put("op", if (base == null) "enroll" else "editCode")
                .put("id", base?.id).put("issuer", issuer).put("title", title)
                .put("user", user).put("seed", normalized)
                .put("algorithm", settings.algorithm).put("digits", settings.digits).put("period", settings.period)
            codeRequest(command) { if (it.optJSONObject(0)?.has("error") == true) null else parseAuthenticators(it) }
        }
    } finally { seed.fill('\u0000') }

    fun importedCode(id: String, proof: CharArray? = null): VerificationCode? {
        val request = JSONObject().put("id", id)
        if (proof != null) request.put("proof", String(proof))
        val result = imported("totp", request)
        if (result.optString("error") == "clock") throw CodeWindowChanged()
        if (!result.has("code")) return null
        return VerificationCode(result.getString("code"),
            VerificationWindow.received(result.getLong("start"), result.getLong("end"),
                System.currentTimeMillis(), SystemClock.elapsedRealtime()))
    }

    fun code(item: Authenticator) = code(item.id)
    fun code(id: String): VerificationCode =
        codeRequest(JSONObject().put("op", "code").put("id", id)) { result ->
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

    fun account() = owner().account

    fun owner(): SyncOwner {
        if (probe == null && app.reviewedProvider()) {
            val pass = app.inspectSync()
            return SyncOwner(pass.account, pass.local)
        }
        return SyncOwner(app.legacyVault.inspect().account, null)
    }

    fun sync(account: String, password: CharArray) {
        try {
            unlock(password, false, account)
            exchange(account)
        } finally { lock() }
    }

    // A provider outage before exchange leaves the local session usable.
    class Update(val rows: List<LoginRow>, val refresh: Boolean)

    fun exchange(account: String) = exchangeUpdate(account).rows

    fun exchangeUpdate(account: String): Update {
        val p = checkNotNull(resources.current())
        if (probe == null && app.reviewedProvider()) {
            val pass = app.inspectSync()
            check(account == pass.account && app.matchesOwner(pass))
            return transfer(p, account, Route.SNAPSHOT, ReviewedWriter.open(app, syncTrust), pass)
        }
        val owner = app.legacyVault.inspect()
        require(account == owner.account)
        val route = if (probe != null) Route.PROBE else Route.SNAPSHOT
        val merged = transfer(p, account, route, owner.open(route))
        if (probe == null && owner.recordsV2) {
            transfer(p, account, Route.RECORDS, owner.open(Route.RECORDS))
            return Update(merged.rows, true)
        }
        return merged
    }

    private fun transfer(p: Process, account: String, route: Route, file: ParcelFileDescriptor,
                         pass: Identity? = null): Update {
        val typed = route == Route.RECORDS
        var started = false
        return try {
            resources.withChannel(p, file) {
                val channel = VaultChannel(file)
                if (pass != null) check(app.matchesOwner(pass))
                val id = if (typed) channel.recordsHeader() else channel.writer(pass)
                val roster = if (typed) channel.roster() else null
                // The reviewed provider can reject a missing grant after identity.
                // Finish receiving the bounded opaque snapshot before entering
                // the native helper's binary command, so refusal leaves it usable.
                val blocks = channel.blocks()
                check(resources.current() === p && (pass == null || app.matchesOwner(pass)))
                started = true
                send(p, JSONObject().put("op", if (typed) "exchange_portable" else if (route == Route.SNAPSHOT) "exchange_fields" else "exchange").put("account", account))
                val dest = DataOutputStream(p.outputStream)
                dest.write(id)
                if (roster != null) {
                    dest.writeShort(roster.size / 64)
                    dest.write(roster)
                }
                for (block in blocks) {
                    dest.writeInt(block.size - 64)
                    dest.write(block)
                }
                dest.writeInt(0)
                dest.flush()
                val reply = DataInputStream(p.inputStream)
                val size = reply.readInt()
                require(size in 1..VaultChannel.MAX_BLOCK)
                val bytes = ByteArray(size)
                reply.readFully(bytes)
                val merged = if (typed) emptyList() else parseRows(JSONArray(checkNotNull(reader.readLine())))
                // v1 has finished the local command. A lost remote acknowledgement
                // must not tear down a usable vault session.
                started = typed
                check(resources.current() === p && (pass == null || app.matchesOwner(pass)))
                channel.publish(bytes, reviewed = pass != null)
                if (typed) {
                    dest.writeByte(1)
                    dest.flush()
                    JSONArray(checkNotNull(reader.readLine())).getJSONObject(0).getBoolean("typed_ready")
                    started = false
                }
                Update(merged, route != Route.SNAPSHOT || changes.publish(id, blocks, bytes))
            }
        } catch (e: Exception) {
            changes = SnapshotChanges()
            if (started) retire(p)
            throw e
        }
    }

    fun active() = resources.current()?.isAlive == true
}
