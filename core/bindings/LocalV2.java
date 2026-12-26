package org.mypass.core;

import java.nio.ByteBuffer;

/** Direct buffers only. Each call uses the whole capacity, ignoring cursor state.
 * Pass slice() to restrict a span. No overlapping spans or concurrent mutation.
 * Load the application's JNI library before calling these methods. */
public final class LocalV2 {
    private LocalV2() {}
    public static final boolean PASSKEY = false, SSH = false, TOTP = false, SYNC = false;
    public static final int ABI_MAJOR = 2, HEADER_BYTES = 59, MAX_REQUEST = 524288;
    public static final int CREATE = 1, UNLOCK = 2, LIVE = 3, TRASH = 4,
        READ_LOCAL = 5, INSERT = 6, REPLACE = 7, DELETE = 8, RESTORE = 9,
        RECONCILE = 10, BACKUP = 11, MIGRATE_COPY = 12;
    public static final int ID_BYTES = 16;
    public static final int INVALID_BUFFER = Integer.MIN_VALUE;
    public static final long POLL_PENDING = Long.MIN_VALUE;

    public static native int open(ByteBuffer path, ByteBuffer outClient, ByteBuffer outSession);
    public static native int submit(ByteBuffer client, ByteBuffer request);
    public static native int cancel(ByteBuffer client, ByteBuffer expectedSession, ByteBuffer admission);
    /** Returns byte count, POLL_PENDING, or a negative error. */
    public static native long poll(ByteBuffer client, ByteBuffer expectedSession,
                                   ByteBuffer admission, ByteBuffer outReplyId);
    public static native int replyCopy(ByteBuffer replyId, ByteBuffer out);
    public static native int replyFree(ByteBuffer replyId);
    public static native int lockExact(ByteBuffer client, ByteBuffer session, ByteBuffer outNewLocked);
    public static native int closeJoin(ByteBuffer client);
    public static native long nowMs();
}
