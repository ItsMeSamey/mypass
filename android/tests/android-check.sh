#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
blocked=0
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
if [ ! -f "$sdk/platforms/android-37/android.jar" ] && [ ! -f "$sdk/platforms/android-37.0/android.jar" ]; then
    echo "Missing Android SDK platform 37"
    blocked=1
fi
if ! command -v gradle >/dev/null; then
    echo "Missing Gradle"
    blocked=1
fi
if [ ! -f ../ui/build.gradle ] && [ ! -f ../../ui/build.gradle ]; then
    echo "Missing sibling SmallThingz/ui checkout"
    blocked=1
fi
if [ -z "${ANDROID_NDK_HOME:-}" ] || ! command -v cargo >/dev/null; then
    echo "Set ANDROID_NDK_HOME and install Cargo with the aarch64-linux-android target"
    blocked=1
fi
if [ "$blocked" = 1 ]; then exit 2; fi
export ANDROID_HOME="$sdk"
gradle --offline --no-daemon \
    :app:processDebugResources :app:compileDebugJavaWithJavac :app:mergeDebugNativeLibs \
    :app:processReleaseResources :app:compileReleaseJavaWithJavac :app:mergeReleaseNativeLibs
python3 tests/test_providers.py
