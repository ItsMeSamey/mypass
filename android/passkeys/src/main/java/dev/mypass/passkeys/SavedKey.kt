package dev.mypass.passkeys

import android.content.Context
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec

internal class SavedKey(val slot: String, val record: Record, val name: String) {
    companion object {
        fun load(context: Context, options: Options, client: NativeClient): List<SavedKey> {
            val base = options.scope(client)
            val prefs = context.getSharedPreferences("passkeys",Context.MODE_PRIVATE)
            val slots = prefs.all.keys.filter { it == base || it.startsWith("$base.") }.sorted()
            if (slots.isEmpty()) return emptyList()
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            return slots.mapNotNull { slot ->
                runCatching {
                    val packed = requireNotNull(prefs.getString(slot,null)).decode(29..1400)
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.DECRYPT_MODE,store.getKey(slot,null),GCMParameterSpec(128,packed,0,12))
                    cipher.updateAAD(slot.toByteArray())
                    val data = cipher.doFinal(packed,12,packed.size - 12)
                    try {
                        val saved = unpack(slot,data,slot == base)
                        require(store.containsAlias("$slot.${saved.record.id}"))
                        saved
                    } finally { data.fill(0) }
                }.getOrElse { if (options.create) throw it else null }
            }
        }
        // Legacy records are ID + handle. New slots add a length and encrypted account label.
        fun unpack(slot: String, bytes: ByteArray, legacy: Boolean): SavedKey {
            val start = if (legacy) 32 else 33
            val length = if (legacy) bytes.size - 32 else bytes[32].toInt()
            require(length in 1..64 && bytes.size >= start + length)
            val record = Record(bytes.copyOfRange(0,32).encode(),bytes.copyOfRange(start,start+length).encode())
            return SavedKey(slot,record,bytes.decodeToString(start+length,throwOnInvalidSequence=true))
        }
    }
}
