// Linked POSIX smoke test. All values are synthetic.
#define _POSIX_C_SOURCE 200809L
#include "mypass_local_v2.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef NDEBUG
#error "Vault test requires assertions"
#endif

static uint8_t client[16], session[16], reply[256];

static void call(uint8_t op, const void *body, size_t len, uint8_t status, size_t payload) {
    static uint8_t sequence;
    uint8_t frame[256] = {MYPASS_LOCAL_ABI_MAJOR}, lease[16];
    assert(len <= sizeof(frame)-MYPASS_LOCAL_HEADER_BYTES);
    memset(frame+2, ++sequence, 16);
    memcpy(frame+18, session, 16);
    uint64_t deadline = mypass_local_v2_now_ms()+120000;
    for (int i = 0; i < 8; i++) frame[34+i] = (uint8_t)(deadline >> (8*i));
    frame[42] = op;
    if (op == MYPASS_CREATE || (op >= MYPASS_INSERT && op <= MYPASS_RESTORE) ||
        op == MYPASS_MIGRATE_COPY) memset(frame+43, sequence+128, 16);
    if (len) memcpy(frame+MYPASS_LOCAL_HEADER_BYTES, body, len);
    assert(mypass_local_v2_submit(client, frame, MYPASS_LOCAL_HEADER_BYTES+len) == MYPASS_OK);
    size_t n = 0;
    int32_t rc;
    while ((rc = mypass_local_v2_poll(client, session, frame+2, lease, &n)) == MYPASS_PENDING) {
        assert(mypass_local_v2_now_ms() < deadline);
        nanosleep(&(struct timespec){0, 1000000}, NULL);
    }
    assert(rc == MYPASS_OK && n == 36+payload && n <= sizeof(reply));
    assert(mypass_local_v2_reply_copy(lease, reply, n) == MYPASS_OK);
    assert(mypass_local_v2_reply_free(lease) == MYPASS_OK);
    assert(memcmp(reply, frame+2, 16) == 0);
    assert(memcmp(reply+16, (uint8_t[4]){status}, 4) == 0);
    if (op == MYPASS_CREATE || op == MYPASS_UNLOCK) memcpy(session, reply+20, 16);
    if (status == MYPASS_COMMITTED && payload == 49)
        assert(memcmp(reply+36, frame+43, 16) == 0 && reply[84] == 0);
}

int main(void) {
    const char pass[] = "test fixture only";
    const char note[] = "{\"secure_note\":{\"title\":\"fixture\",\"body\":\"before\"}}";
    const char edit[] = "{\"secure_note\":{\"title\":\"fixture\",\"body\":\"after\"}}";
    uint8_t replace[32+sizeof(edit)-1], ref[32];
    char dir[4096], path[4096];
    const char *tmp = getenv("TMPDIR");
    int n = snprintf(dir, sizeof(dir), "%s/mypass-XXXXXX", tmp ? tmp : "/tmp");
    assert(n > 0 && n < (int)sizeof(dir) && mkdtemp(dir));
    n = snprintf(path, sizeof(path), "%s/vault", dir);
    assert(n > 0 && n < (int)sizeof(path));
    assert(mypass_local_v2_open((const uint8_t *)path, n, client, session) == MYPASS_OK);
    call(MYPASS_CREATE, pass, sizeof(pass)-1, MYPASS_COMMITTED, 0);
    call(MYPASS_INSERT, note, sizeof(note)-1, MYPASS_COMMITTED, 49);
    memcpy(replace, reply+52, 32);
    memcpy(replace+32, edit, sizeof(edit)-1);
    call(MYPASS_REPLACE, replace, sizeof(replace), MYPASS_COMMITTED, 49);
    memcpy(ref, reply+52, 32);
    assert(memcmp(ref, replace, 16) == 0 && memcmp(ref+16, replace+16, 16) != 0);
    assert(mypass_local_v2_close_join(client) == MYPASS_OK);

    assert(mypass_local_v2_open((const uint8_t *)path, n, client, session) == MYPASS_OK);
    call(MYPASS_UNLOCK, pass, sizeof(pass)-1, MYPASS_OK, 0);
    call(MYPASS_READ_LOCAL, ref, sizeof(ref), MYPASS_OK, sizeof(edit)-1);
    assert(memcmp(reply+36, edit, sizeof(edit)-1) == 0);
    call(MYPASS_DELETE, ref, sizeof(ref), MYPASS_COMMITTED, 49);
    memcpy(ref, reply+52, 32);
    call(MYPASS_LIVE, NULL, 0, MYPASS_OK, 0);
    call(MYPASS_TRASH, NULL, 0, MYPASS_OK, 41);
    assert(memcmp(reply+36, ref, 32) == 0 && reply[68] == 1);
    call(MYPASS_RESTORE, ref, sizeof(ref), MYPASS_COMMITTED, 49);
    memcpy(ref, reply+52, 32);
    call(MYPASS_READ_LOCAL, ref, sizeof(ref), MYPASS_OK, sizeof(edit)-1);
    assert(memcmp(reply+36, edit, sizeof(edit)-1) == 0);
    assert(mypass_local_v2_close_join(client) == MYPASS_OK);
    assert(unlink(path) == 0 && rmdir(dir) == 0);
    return 0;
}
