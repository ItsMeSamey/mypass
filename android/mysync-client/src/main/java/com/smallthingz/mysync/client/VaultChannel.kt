package com.smallthingz.mysync.client

import android.os.ParcelFileDescriptor
import java.io.DataInputStream
import java.io.DataOutputStream

/** Opaque writer frames shared by v17 and the reviewed ORE2 dialogue.
 * The caller retains its descriptor so a lock can interrupt pending I/O. */
class VaultChannel(private val file: ParcelFileDescriptor) {
    private val input = DataInputStream(ParcelFileDescriptor.AutoCloseInputStream(file))
    private fun output() = DataOutputStream(ParcelFileDescriptor.AutoCloseOutputStream(
        ParcelFileDescriptor.dup(file.fileDescriptor)))

    fun writer(pass: Identity?): ByteArray {
        if (pass == null) return readWriter(input)
        output().use { ReviewedWriter.confirm(input, it, pass) }
        return pass.local.toByteArray(Charsets.US_ASCII)
    }

    fun recordsHeader(): ByteArray = ByteArray(72).also { input.readFully(it) }
    fun roster(): ByteArray {
        val count = input.readUnsignedShort()
        require(count in 1..128)
        return ByteArray(count * 64).also { input.readFully(it) }
    }

    fun blocks() = readBlocks(input)

    fun publish(bytes: ByteArray, reviewed: Boolean) {
        require(bytes.size in 1..MAX_BLOCK)
        output().use {
            it.writeInt(bytes.size)
            it.write(bytes)
            it.flush()
            check(input.read() == 1 && (!reviewed || input.read() == -1))
        }
    }

    companion object {
        const val MAX_BLOCK = 3 * 1024 * 1024

        internal fun readWriter(input: DataInputStream) = ByteArray(64).also {
            input.readFully(it)
            require(canonical(String(it, Charsets.US_ASCII)))
        }

        fun readBlocks(input: DataInputStream): List<ByteArray> = buildList {
            var left = 32 * 1024 * 1024
            val writers = hashSetOf<String>()
            while (true) {
                val n = input.readInt()
                if (n == 0) break
                require(size < 128 && n in 1..minOf(MAX_BLOCK, left))
                left -= n
                val block = ByteArray(64 + n)
                input.readFully(block)
                val writer = String(block, 0, 64, Charsets.US_ASCII)
                require(canonical(writer) && writers.add(writer))
                add(block)
            }
        }
    }
}
