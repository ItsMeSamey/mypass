package org.mypass.core;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/** CPU-only linkage test with a synthetic path and no unlock. */
public final class Smoke {
    static void require(boolean condition) {
        if (!condition) throw new AssertionError("JNI lifecycle");
    }
    public static void main(String[] args) {
        System.load(args[0]);
        byte[] path = "/synthetic/unused".getBytes(StandardCharsets.UTF_8);
        ByteBuffer p = ByteBuffer.allocateDirect(path.length).put(path);
        ByteBuffer client = ByteBuffer.allocateDirect(16);
        ByteBuffer session = ByteBuffer.allocateDirect(16);
        ByteBuffer next = ByteBuffer.allocateDirect(16);
        ByteBuffer reply = ByteBuffer.allocateDirect(16);
        ByteBuffer admission = ByteBuffer.allocateDirect(16).put(0, (byte)7);
        require(LocalV2.open(p, client, session) == 0);
        try {
            require(LocalV2.poll(client, session, admission, reply) == -10);
            require(LocalV2.lockExact(client, session, next) == 0);
            require(LocalV2.poll(client, session, admission, reply) == -9);
            require(LocalV2.cancel(client, session, admission) == -9);
            require(LocalV2.poll(client, next, admission, reply) == -10);
            require(LocalV2.cancel(client, next, next.duplicate()) == LocalV2.INVALID_BUFFER);
            require(LocalV2.poll(client, next, admission, admission.duplicate()) == LocalV2.INVALID_BUFFER);
            require(LocalV2.cancel(client, next, ByteBuffer.allocate(16)) == LocalV2.INVALID_BUFFER);
            require(LocalV2.poll(client, next, ByteBuffer.allocateDirect(15), reply) == LocalV2.INVALID_BUFFER);
            require(LocalV2.lockExact(client, session, reply) == -9);
            require(LocalV2.lockExact(client, next, next) == LocalV2.INVALID_BUFFER);
            require(LocalV2.poll(client, next, admission, reply.asReadOnlyBuffer()) == LocalV2.INVALID_BUFFER);
        } finally {
            require(LocalV2.closeJoin(client) == 0);
            for (ByteBuffer b : new ByteBuffer[] {client, session, next, reply, admission})
                for (int i=0; i<b.capacity(); i++) b.put(i,(byte)0);
        }
    }
}
