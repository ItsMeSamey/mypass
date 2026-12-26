#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
java -version
out=$(mktemp -d)
trap 'rm -f "$out/tests.jar" && rmdir "$out"' EXIT
set -- app/src/main/java/dev/mypass/State.kt app/src/main/java/dev/mypass/RustCore.kt app/src/main/java/dev/mypass/RequestGate.kt app/src/main/java/dev/mypass/ProviderPolicy.kt tests/*Test.kt
if [ -n "${KOTLIN_JARS:-}" ]; then
    java -cp "$KOTLIN_JARS/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -version -no-stdlib -no-reflect \
        -classpath "$KOTLIN_JARS/kotlin-stdlib-2.1.21.jar" "$@" -d "$out/tests.jar"
    cp="$out/tests.jar:$KOTLIN_JARS/kotlin-stdlib-2.1.21.jar"
else
    kotlinc -version
    kotlinc "$@" -include-runtime -d "$out/tests.jar"
    cp="$out/tests.jar"
fi
for suite in State Bridge Gate Policy History; do
    java -cp "$cp" "dev.mypass.${suite}TestKt"
done
python3 tests/test_providers.py -v
