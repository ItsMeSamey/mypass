// Linked CPU smoke test. No credentials or filesystem mutations.
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "mypass_local_v2.h"

int main(void) {
    const uint8_t path[] = "/synthetic/unused";
    uint8_t client[16], locked[16], next[16], stale[16], request[MYPASS_LOCAL_HEADER_BYTES] = {MYPASS_LOCAL_ABI_MAJOR};
    uint8_t lease[16];
    size_t n = 0;
    assert(mypass_local_v2_open(path, sizeof(path)-1, client, locked) == 0);
    uint8_t *admission = request+2;
    memset(admission, 7, 16);
    assert(mypass_local_v2_poll(client, locked, admission, lease, &n) == MYPASS_MISSING);
    memcpy(request+18, locked, 16);
    uint64_t deadline = mypass_local_v2_now_ms()+10000;
    for (int i = 0; i < 8; i++) request[34+i] = (uint8_t)(deadline >> (8*i));
    request[42] = MYPASS_LIVE;
    assert(mypass_local_v2_submit(client, request, sizeof(request)) == -9);
    assert(mypass_local_v2_lock_exact(client, locked, next) == 0);
    assert(memcmp(next, locked, 16) != 0);
    assert(mypass_local_v2_poll(client, locked, admission, lease, &n) == MYPASS_LOCKED);
    assert(mypass_local_v2_cancel(client, locked, admission) == MYPASS_LOCKED);
    assert(mypass_local_v2_poll(client, next, admission, lease, &n) == MYPASS_MISSING);
    assert(mypass_local_v2_lock_exact(client, locked, stale) == -9);
    assert(mypass_local_v2_close_join(client) == 0);
    assert(mypass_local_v2_close_join(client) == -15);
    return 0;
}
