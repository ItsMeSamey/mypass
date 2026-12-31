package com.smallthingz.mysync.client

import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import java.io.DataInputStream
import java.io.DataOutputStream

/** MyPass's fixed KV descriptor. The provider alone selects the resource and writer. */
object ReviewedWriter {
    fun open(context: Context, trust: ProviderTrust): ParcelFileDescriptor {
        check(trust.verifyProvider(context) != null)
        val uri = Uri.parse("content://com.smallthingz.centeral.ipc/resource-exchange/v1")
        return checkNotNull(context.contentResolver.openFileDescriptor(uri, "rw"))
    }

    fun confirm(input: DataInputStream, output: DataOutputStream, pass: Identity) {
        check(mismatch(readIdentity(input), pass) == null)
        output.writeByte(1)
        output.writeBytes(pass.account)
        output.writeBytes(pass.epoch)
        output.flush()
    }
}
