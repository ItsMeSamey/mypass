package dev.mypass

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk=[35], manifest=Config.NONE)
class CodeSelectionReceiptTest {
    private val ref = "a".repeat(32)+"b".repeat(32)
    private fun command(op: String = "code", id: String = ref) =
        JSONObject().put("op",op).put("id",id)
    private fun receipt() = JSONArray().put(JSONObject().put("error","stale_code"))

    @Test fun onlyExactCodeOperationsAndCanonicalNonzeroReferencesAccepted() {
        for (op in listOf("code","editCode","trashCode","restoreCode"))
            assertTrue(isStaleCodeReply(command(op),receipt()))
        for (op in listOf("authenticators","enroll","reveal","trash","restore","save"))
            assertFalse(isStaleCodeReply(command(op),receipt()))
        for (id in listOf("","a".repeat(63),"A".repeat(64),"0".repeat(32)+ref.takeLast(32),
            ref.take(32)+"0".repeat(32),"z".repeat(64)))
            assertFalse(isStaleCodeReply(command(id=id),receipt()))
        assertFalse(isStaleCodeReply(JSONObject().put("op","code").put("id",1),receipt()))
    }

    @Test fun malformedOrOtherReplyCannotBecomeRecoverableCodeSelection() {
        for (result in listOf(JSONArray(),JSONArray().put("stale_code"),
            JSONArray().put(JSONObject().put("error","stale_login")),
            JSONArray().put(JSONObject().put("error","stale_code").put("code","000000")),
            receipt().put(JSONObject()),JSONArray().put(JSONObject().put("error",true)),
            JSONArray().put(JSONObject().put("error",JSONObject.NULL))))
            assertFalse(isStaleCodeReply(command(),result))
    }
}
