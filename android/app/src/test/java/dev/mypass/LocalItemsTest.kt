package dev.mypass

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.BufferedReader
import java.io.StringReader

@RunWith(RobolectricTestRunner::class)
@Config(sdk=[35],manifest=Config.NONE)
class LocalItemsTest {
    private val id="a".repeat(32)+"b".repeat(32)
    private fun row(kind:LocalKind)=JSONObject().put("id",id).put("kind",kind.wire)
        .put("title","Fixture").put("deleted",false).put("conflict",false)
    private fun selected(kind:LocalKind)=parseLocalRows(kind,JSONArray().put(row(kind))).single()

    @Test fun explicitSecretModesAndSingleOwnedDraftBuffer() {
        val draft=LocalDraft.card("Fixture","Owned holder","",12,2030,"",
            LocalSecretMode.Keep,LocalSecretMode.Clear)
        try {
            val card=draft.wire().getJSONObject("card")
            assertEquals("keep",card.getString("number"));assertEquals("clear",card.getString("cvv"))
            assertThrows(IllegalStateException::class.java){draft.wire()}
        } finally {draft.clear()}
        assertTrue(draft.input.all{it=='\u0000'})
        val replace=LocalDraft.card("Fixture","Owned holder","00000001",1,2030,"123",
            LocalSecretMode.Set,LocalSecretMode.Set)
        try {
            val card=replace.wire().getJSONObject("card")
            assertEquals("00000001",card.getJSONObject("number").getJSONObject("set").getString("value"))
            assertEquals("123",card.getJSONObject("cvv").getJSONObject("set").getString("value"))
        } finally {replace.clear()}
        assertTrue(replace.input.all{it=='\u0000'})
    }

    @Test fun localListStrictlyMetadataOnlyAndUnique() {
        assertEquals("Fixture",selected(LocalKind.Card).title)
        for(bad in listOf(
            JSONArray().put(row(LocalKind.Identity)),
            JSONArray().put(row(LocalKind.Card).put("number","00000001")),
            JSONArray().put(row(LocalKind.Card).put("deleted","false")),
            JSONArray().put(row(LocalKind.Card).put("id","0".repeat(64))),
            JSONArray().put(row(LocalKind.Card)).put(row(LocalKind.Card))
        )) assertThrows(Exception::class.java){parseLocalRows(LocalKind.Card,bad)}
    }

    @Test fun editPreviewNeverContainsPanOrCvvAndIdentityArraysClear() {
        val card=JSONObject().put("kind","card").put("title","Fixture").put("holder","Owned holder")
            .put("expiry_month",12).put("expiry_year",2030).put("last_four","0001").put("has_cvv",true)
        val fields=parseLocalEdit(selected(LocalKind.Card),JSONArray().put(card)) as LocalEditFields.Card
        assertEquals("0001",fields.lastFour);assertTrue(fields.hasCvv);fields.clear()
        assertTrue(fields.holder.all{it=='\u0000'})
        assertThrows(Exception::class.java){parseLocalEdit(selected(LocalKind.Card),JSONArray().put(card.put("number","00000001")))}
        val info=JSONObject().put("kind","identity").put("title","Fixture").put("name","Owned")
            .put("email","fixture@example.test").put("phone","0000").put("address","Owned address")
        val identity=parseLocalEdit(selected(LocalKind.Identity),JSONArray().put(info)) as LocalEditFields.Identity
        identity.clear();assertTrue(listOf(identity.name,identity.email,identity.phone,identity.address).all{chars->chars.all{it=='\u0000'}})
    }

    @Test fun selectedFieldReplyExactAndMalformedHasNoValue() {
        fun reply(field:String,value:String)=JSONArray().put(JSONObject().put("field",field).put("value",value))
        val chars=parseLocalReveal(LocalField.Number,reply("number","00000001"))
        try{assertArrayEquals("00000001".toCharArray(),chars)}finally{chars.fill('\u0000')}
        for(bad in listOf(reply("cvv","123"),reply("number","bad"),reply("number","123"),
            reply("number","00000001").put(JSONObject()))) {
            assertThrows(Exception::class.java){parseLocalReveal(LocalField.Number,bad)}
        }
        val expiry=parseLocalReveal(LocalField.Expiry,reply("expiry","12/2030"))
        try{assertArrayEquals("12/2030".toCharArray(),expiry)}finally{expiry.fill('\u0000')}
        assertThrows(Exception::class.java){parseLocalReveal(LocalField.Expiry,reply("expiry","13/2030"))}
        assertTrue(parseLocalReveal(LocalField.Cvv,reply("cvv","")).isEmpty())
    }

    @Test fun focusRetirementNeverReadmitsOldDisclosureOrConsumesSuccessor() {
        val gate=LocalDisclosureGate();val old=gate.begin()
        assertTrue(gate.permits(old));gate.retire();assertFalse(gate.permits(old))
        val successor=gate.begin()
        assertFalse(gate.claim(old));assertTrue(gate.permits(successor))
        assertTrue(gate.claim(successor));assertFalse(gate.permits(successor))
        assertFalse(gate.claim(successor))
    }

    private fun page(offset:Int,total:Int,cursor:String,ids:List<Int>):JSONArray {
        val rows=JSONArray()
        for(n in ids) rows.put(row(LocalKind.Card).put("id",n.toString(16).padStart(32,'0')+"b".repeat(32)))
        return JSONArray().put(JSONObject().put("kind","card").put("offset",offset)
            .put("total",total).put("cursor",cursor).put("rows",rows))
    }

    @Test fun exactPageCursorCountAndNoDuplicateOrPartialResults() {
        val cursor="a".repeat(32)
        val first=page(0,129,cursor,(1..128).toList())
        val last=page(128,129,cursor,listOf(129))
        val acc=LocalPageAccumulator(LocalKind.Card)
        assertFalse(acc.append(first));assertEquals(128,acc.offset)
        assertEquals(cursor,acc.nextFields().getString("cursor"))
        assertEquals(128,acc.nextFields().getInt("offset"))
        assertThrows(Exception::class.java){acc.finish()}
        assertThrows(Exception::class.java){acc.append(page(128,129,cursor,listOf(1)))}
        assertThrows(Exception::class.java){acc.append(page(128,129,"c".repeat(32),listOf(129)))}
        assertThrows(Exception::class.java){acc.append(page(128,130,cursor,listOf(129,130)))}
        assertThrows(Exception::class.java){acc.append(page(127,129,cursor,listOf(128,129)))}
        assertEquals(128,acc.offset) // malformed pages cannot append partial rows
        assertTrue(acc.append(last));assertEquals(129,acc.finish().size)
        assertThrows(Exception::class.java){acc.append(last)}
        assertThrows(Exception::class.java){parseLocalPage(LocalKind.Card,0,page(0,129,cursor,listOf(1)))}
        assertThrows(Exception::class.java){parseLocalPage(LocalKind.Card,0,page(0,LOCAL_MAX_ROWS+1,cursor,(1..128).toList()))}
        assertThrows(Exception::class.java){parseLocalPage(LocalKind.Card,0,page(0,0,"0".repeat(32),emptyList()))}
    }

    @Test fun boundedLocalLineRejectsOverflowAndRequiresLf() {
        fun reader(s:String)=BufferedReader(StringReader(s))
        assertEquals("1234",readLocalReply(reader("1234\n"),4))
        assertThrows(Exception::class.java){readLocalReply(reader("12345\n"),4)}
        assertThrows(Exception::class.java){readLocalReply(reader("1234"),4)}
        assertThrows(Exception::class.java){readLocalReply(reader("12\r\n"),4)}
        val two=reader("one\ntwo\n")
        assertEquals("one",readLocalReply(two,3));assertEquals("two",readLocalReply(two,3))
    }

}
