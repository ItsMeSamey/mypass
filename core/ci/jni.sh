#!/usr/bin/env bash
# Run after verify.sh on a Linux host with the matching JDK.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
jdk=${JAVA_HOME:-/usr/lib/jvm/default-java}
if [[ ! -x "$jdk/bin/javac" || ! -f "$jdk/include/jni.h" ]]; then
    echo 'SKIP linked JNI (javac or jni.h missing)' >&2
    exit 77
fi
test -s target/debug/libmypass_core.so
mkdir -p target/jni
"$jdk/bin/javac" -d target/jni -h target/jni bindings/{LocalV2,Smoke}.java
cc -std=c11 -Wall -Wextra -Werror -fPIC -shared \
  -I"$jdk/include" -I"$jdk/include/linux" -include target/jni/org_mypass_core_LocalV2.h \
  bindings/local_v2_jni.c -Ltarget/debug -lmypass_core -Wl,-z,defs \
  -Wl,-rpath,'$ORIGIN/../debug' -o target/jni/libmypass_jni.so
"$jdk/bin/java" -Xcheck:jni -cp target/jni org.mypass.core.Smoke "$PWD/target/jni/libmypass_jni.so"
