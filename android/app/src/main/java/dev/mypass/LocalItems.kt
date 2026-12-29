package dev.mypass

import android.text.TextUtils
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader

/** Device-local card/identity types, never NativeFill, MCP or sync records. */
internal enum class LocalKind(val wire: String, val singular:String,val plural:String) {
    Card("card","Card","Cards"), Identity("identity","Identity","Identities");
    val fields: List<LocalField> get() = when(this) {
        Card -> listOf(LocalField.Holder,LocalField.Number,LocalField.Expiry,LocalField.Cvv)
        Identity -> listOf(LocalField.Name,LocalField.Email,LocalField.Phone,LocalField.Address)
    }
}
internal enum class LocalField(val wire:String,val label:String,val maxChars:Int) {
    Holder("holder","Cardholder",512), Number("number","Card number",19),
    Expiry("expiry","Expiry",7), Cvv("cvv","Security code",4),
    Name("name","Full name",512), Email("email","Email",512),
    Phone("phone","Phone",128), Address("address","Address",4096)
}
internal class LocalRow(val id:String,val kind:LocalKind,val title:String,val deleted:Boolean,val conflict:Boolean) {
    override fun toString() = "LocalRow(redacted)"
}
internal class StaleLocalRows(val kind:LocalKind,val rows:List<LocalRow>,val trash:Boolean) :
    Exception("Entry changed. Open it again.")
internal class LocalPageChanged(val kind:LocalKind,val trash:Boolean) : Exception("List changed.")

internal const val LOCAL_REPLY_LIMIT = 512*1024
internal const val LOCAL_PAGE_ROWS = 128
internal const val LOCAL_MAX_ROWS = 12_288

/** Only the new typed local protocol has bounded replies; existing login and
 * authenticator wire remains unchanged. Native JSON sends a single LF frame. */
internal fun readLocalReply(reader:BufferedReader,limit:Int=LOCAL_REPLY_LIMIT):String {
    require(limit>0)
    val line=StringBuilder()
    while(true) {
        val c=reader.read()
        check(c>=0)
        if(c=='\n'.code)return line.toString()
        check(line.length<limit && c!='\r'.code)
        line.append(c.toChar())
    }
}

/** Main-thread issued/retired exact disclosure ticket; worker only reads the
 * volatile owner. Regaining focus never re-admits a canceled request. */
internal class LocalDisclosureGate {
    @Volatile private var current:Any?=null
    fun begin():Any=Any().also{current=it}
    fun permits(ticket:Any):Boolean=current===ticket
    fun retire(){current=null}
    fun claim(ticket:Any):Boolean {
        if(current!==ticket)return false
        current=null;return true
    }
}

internal enum class LocalSecretMode(val wire:String) { Keep("keep"), Set("set"), Clear("clear") }

/** One owned mutable form buffer. runTask's existing secret fence wipes it
 * even if the worker never begins. The adapter also clears it on every exit. */
internal class LocalDraft private constructor(
    val kind:LocalKind, val input:CharArray, private val ranges:IntArray,
    private val month:Int,private val year:Int,
    private val numberMode:LocalSecretMode,private val cvvMode:LocalSecretMode
) {
    private var consumed=false
    companion object {
        fun card(title:CharSequence,holder:CharSequence,number:CharSequence,month:Int,year:Int,
                 cvv:CharSequence,numberMode:LocalSecretMode,cvvMode:LocalSecretMode):LocalDraft =
            build(LocalKind.Card,listOf(title,holder,number,cvv),month,year,numberMode,cvvMode)
        fun identity(title:CharSequence,name:CharSequence,email:CharSequence,phone:CharSequence,address:CharSequence):LocalDraft =
            build(LocalKind.Identity,listOf(title,name,email,phone,address),0,0,LocalSecretMode.Keep,LocalSecretMode.Keep)
        private fun build(kind:LocalKind,fields:List<CharSequence>,month:Int,year:Int,
                          numberMode:LocalSecretMode,cvvMode:LocalSecretMode):LocalDraft {
            val ranges=IntArray(fields.size+1)
            fields.forEachIndexed{i,value -> ranges[i+1] = Math.addExact(ranges[i],value.length)}
            check(ranges.last()<=8192)
            val input=CharArray(ranges.last())
            try {
                fields.forEachIndexed{i,value -> TextUtils.getChars(value,0,value.length,input,ranges[i])}
                return LocalDraft(kind,input,ranges,month,year,numberMode,cvvMode)
            } catch(e:Exception){input.fill('\u0000');throw e}
        }
    }
    private fun text(index:Int)=String(input,ranges[index],ranges[index+1]-ranges[index])
    private fun secret(mode:LocalSecretMode,index:Int):Any = when(mode) {
        LocalSecretMode.Keep,LocalSecretMode.Clear -> mode.wire
        LocalSecretMode.Set -> JSONObject().put("set",JSONObject().put("value",text(index)))
    }
    fun wire():JSONObject {
        check(!consumed);consumed=true
        val fields=JSONObject().put("title",text(0))
        when(kind) {
            LocalKind.Card -> fields.put("holder",text(1)).put("number",secret(numberMode,2))
                .put("expiry_month",month).put("expiry_year",year).put("cvv",secret(cvvMode,3))
            LocalKind.Identity -> fields.put("name",text(1)).put("email",text(2)).put("phone",text(3)).put("address",text(4))
        }
        return JSONObject().put(kind.wire,fields)
    }
    fun clear()=input.fill('\u0000')
    override fun toString() = "LocalDraft(redacted)"
}

internal sealed class LocalEditFields {
    abstract fun clear()
    class Card(val holder:CharArray,val month:Int,val year:Int,val lastFour:String,val hasCvv:Boolean):LocalEditFields() {
        override fun clear()=holder.fill('\u0000')
        override fun toString() = "LocalEditFields.Card(redacted)"
    }
    class Identity(val name:CharArray,val email:CharArray,val phone:CharArray,val address:CharArray):LocalEditFields() {
        override fun clear(){name.fill('\u0000');email.fill('\u0000');phone.fill('\u0000');address.fill('\u0000')}
        override fun toString() = "LocalEditFields.Identity(redacted)"
    }
}

internal fun validLocalRef(id:String)=id.length==64 && id.all{it in '0'..'9'||it in 'a'..'f'} &&
    id.take(32).any{it!='0'} && id.drop(32).any{it!='0'}

internal fun localCommand(action:String,fields:JSONObject)=JSONObject().put("op","local")
    .put("local",JSONObject().put(action,fields))
internal fun localListFields(kind:LocalKind,offset:Int=0,cursor:String?=null):JSONObject =
    JSONObject().put("kind",kind.wire).put("offset",offset).apply {
        if(cursor!=null)put("cursor",cursor)
    }
internal fun localTarget(row:LocalRow)=JSONObject().put("id",row.id).put("kind",row.kind.wire)
internal fun exactLocalError(result:JSONArray,name:String):Boolean {
    val marker=result.optJSONObject(0)?:return false
    return result.length()==1 && marker.length()==1 && marker.opt("error")==name
}

private fun JSONObject.string(key:String,max:Int):String = (opt(key) as? String)
    ?.takeIf{it.length<=max}?:error("Invalid local item reply")
private fun JSONObject.flag(key:String)=opt(key) as? Boolean?:error("Invalid local item reply")
private fun JSONObject.number(key:String,range:IntRange):Int {
    val value=opt(key)
    check(value is Int && value in range)
    return value
}
private fun JSONArray.one(expected:Int):JSONObject {
    check(length()==1);return getJSONObject(0).also{check(it.length()==expected)}
}

internal fun parseLocalRows(kind:LocalKind,result:JSONArray):List<LocalRow> {
    val seen=HashSet<String>()
    return List(result.length()){i ->
        val row=result.getJSONObject(i);check(row.length()==5)
        val id=row.string("id",64);check(validLocalRef(id)&&seen.add(id));check(row.opt("kind")==kind.wire)
        LocalRow(id,kind,row.string("title",512),row.flag("deleted"),row.flag("conflict"))
    }
}

internal class LocalPage(val cursor:String,val total:Int,val rows:List<LocalRow>)

internal fun parseLocalPage(kind:LocalKind,offset:Int,result:JSONArray):LocalPage {
    val page=result.one(5)
    check(page.opt("kind")==kind.wire && page.number("offset",0..LOCAL_MAX_ROWS)==offset)
    val total=page.number("total",offset..LOCAL_MAX_ROWS)
    val cursor=page.string("cursor",32)
    check(cursor.length==32 && cursor.all{it in '0'..'9'||it in 'a'..'f'} && cursor.any{it!='0'})
    val rows=page.optJSONArray("rows")?:error("Invalid local item page")
    check(rows.length()==minOf(LOCAL_PAGE_ROWS,total-offset))
    return LocalPage(cursor,total,parseLocalRows(kind,rows))
}

/** Accumulate only one exact immutable cursor; no partial list escapes. */
internal class LocalPageAccumulator(private val kind:LocalKind) {
    private val rows=ArrayList<LocalRow>()
    private val seen=HashSet<String>()
    private var cursor:String?=null
    private var total=-1
    private var complete=false
    val offset:Int get()=rows.size
    fun append(result:JSONArray):Boolean {
        check(!complete)
        val page=parseLocalPage(kind,offset,result)
        if(cursor==null){check(offset==0)}
        else check(cursor==page.cursor && total==page.total)
        check(page.rows.none{it.id in seen})
        if(cursor==null){cursor=page.cursor;total=page.total}
        page.rows.forEach{seen.add(it.id)};rows.addAll(page.rows)
        complete=offset==total
        return complete
    }
    fun nextFields():JSONObject {
        check(!complete && offset>0 && cursor!=null)
        return localListFields(kind,offset,cursor)
    }
    fun finish():List<LocalRow>{check(complete);return rows}
}

internal fun parseLocalEdit(row:LocalRow,result:JSONArray):LocalEditFields {
    check(!row.deleted&&!row.conflict)
    val data=result.one(if(row.kind==LocalKind.Card)7 else 6)
    check(data.opt("kind")==row.kind.wire && data.opt("title")==row.title)
    return when(row.kind) {
        LocalKind.Card -> {
            val holder=data.string("holder",512)
            val month=data.number("expiry_month",1..12);val year=data.number("expiry_year",1000..9999)
            val last=data.string("last_four",4);check(last.length==4&&last.all{it in '0'..'9'})
            val has=data.flag("has_cvv")
            LocalEditFields.Card(holder.toCharArray(),month,year,last,has)
        }
        LocalKind.Identity -> {
            val name=data.string("name",512);val email=data.string("email",512)
            val phone=data.string("phone",128);val address=data.string("address",4096)
            LocalEditFields.Identity(name.toCharArray(),email.toCharArray(),phone.toCharArray(),address.toCharArray())
        }
    }
}

internal fun parseLocalReveal(field:LocalField,result:JSONArray):CharArray {
    val data=result.one(2);check(data.opt("field")==field.wire)
    val value=data.string("value",field.maxChars)
    when(field) {
        LocalField.Number -> check(value.length in 8..19 && value.all{it in '0'..'9'})
        LocalField.Cvv -> check(value.length in setOf(0,3,4) && value.all{it in '0'..'9'})
        LocalField.Expiry -> {
            check(value.length==7 && value[2]=='/' && value.indices.all {it==2 || value[it] in '0'..'9'})
            val month=value.take(2).toIntOrNull()?:error("Invalid local expiry")
            val year=value.drop(3).toIntOrNull()?:error("Invalid local expiry")
            check(month in 1..12 && year in 1000..9999)
        }
        else -> Unit
    }
    return value.toCharArray()
}
