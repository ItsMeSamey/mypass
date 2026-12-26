#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
java -version
out=$(mktemp -d)
trap 'rm -f "$out/tests.jar" "$out/classes/org/mypass/core/LocalV2.class"; rmdir "$out/classes/org/mypass/core" "$out/classes/org/mypass" "$out/classes/org" "$out/classes" "$out" 2>/dev/null || :' EXIT
mkdir "$out/classes"
# Compile the existing authoritative declaration only; no JNI loading.
javac -d "$out/classes" ../core/bindings/LocalV2.java
set -- app/src/main/java/dev/mypass/State.kt app/src/main/java/dev/mypass/RustCore.kt app/src/main/java/dev/mypass/RequestGate.kt app/src/main/java/dev/mypass/ProviderPolicy.kt app/src/main/java/dev/mypass/V2Wire.kt tests/*Test.kt
if [ -n "${KOTLIN_JARS:-}" ]; then
    java -cp "$KOTLIN_JARS/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -version -no-stdlib -no-reflect \
        -classpath "$KOTLIN_JARS/kotlin-stdlib-2.1.21.jar:$out/classes" "$@" -d "$out/tests.jar"
    cp="$out/tests.jar:$KOTLIN_JARS/kotlin-stdlib-2.1.21.jar:$out/classes"
else
    kotlinc -version
    kotlinc -classpath "$out/classes" "$@" -include-runtime -d "$out/tests.jar"
    cp="$out/tests.jar:$out/classes"
fi
for suite in State Bridge Gate Policy History V2Wire; do
    java -cp "$cp" "dev.mypass.${suite}TestKt"
done
python3 tests/test_providers.py -v
