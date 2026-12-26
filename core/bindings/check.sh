#!/bin/sh
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
compile() {
    "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic -fsyntax-only -I. "$@"
}
cat > "$tmp/client.c" <<'C'
#include "mypass_local_v2.h"
void signature_check(void) {
    uint8_t path[] = "/synthetic", c[16], s[16], request[MYPASS_LOCAL_HEADER_BYTES] = {2, 0, 7}, r[16], out[32], locked[16];
    size_t len = 0;
    if (mypass_local_v2_open(path, sizeof(path)-1, c, s)) return;
    (void)mypass_local_v2_submit(c, request, sizeof(request));
    (void)mypass_local_v2_cancel(c, s, request+2);
    if (!mypass_local_v2_poll(c, s, request+2, r, &len)) {
        if (len == sizeof(out)) (void)mypass_local_v2_reply_copy(r, out, len);
        (void)mypass_local_v2_reply_free(r);
    }
    (void)mypass_local_v2_lock_exact(c, s, locked);
    (void)mypass_local_v2_close_join(c);
    (void)mypass_local_v2_now_ms();
}
C
compile "$tmp/client.c"
echo "PASS C header and synthetic caller syntax"
jdk=${JAVA_HOME:-/usr/lib/jvm/default-java}
if [ ! -x "$jdk/bin/javac" ] || [ ! -f "$jdk/include/jni.h" ]; then
    echo "SKIP JDK verification (missing javac or jni.h)" >&2
    exit 77
fi
"$jdk/bin/javac" -d "$tmp" -h "$tmp" LocalV2.java
compile -I"$jdk/include" -I"$jdk/include/linux" -include "$tmp/org_mypass_core_LocalV2.h" local_v2_jni.c
echo "PASS javac and JNI syntax with generated prototypes"
