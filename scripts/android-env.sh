# Shared Android build-tool discovery for build.sh.
# All values can be overridden from the environment:
#   ANDROID_JAR, ANDROID24_JAR, JDK8_BIN, D8, AAPT, ZIPALIGN
# The Android SDK is found via ANDROID_SDK_ROOT/ANDROID_HOME, local.properties
# (sdk.dir=...), common SDK directories, or PATH.

RK_SDK_DIR="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [ -z "$RK_SDK_DIR" ] && [ -f "$ROOT/local.properties" ]; then
    RK_SDK_DIR="$(sed -n 's/^[[:space:]]*sdk\.dir[[:space:]]*=[[:space:]]*//p' "$ROOT/local.properties" | head -n 1)"
fi
if [ -z "$RK_SDK_DIR" ]; then
    for RK_CANDIDATE in "$HOME/Android/Sdk" "/opt/android-sdk" "/usr/lib/android-sdk"; do
        if [ -d "$RK_CANDIDATE" ]; then
            RK_SDK_DIR="$RK_CANDIDATE"
            break
        fi
    done
fi

if [ -z "${ANDROID_JAR:-}" ]; then
    for RK_BASE in "$RK_SDK_DIR" "$HOME/Android/Sdk" "/opt/android-sdk" "/usr/lib/android-sdk"; do
        if [ -n "$RK_BASE" ] && [ -f "$RK_BASE/platforms/android-19/android.jar" ]; then
            ANDROID_JAR="$RK_BASE/platforms/android-19/android.jar"
            break
        fi
    done
fi
if [ -z "${ANDROID_JAR:-}" ] && [ -f "$ROOT/libs/android-19-android.jar" ]; then
    ANDROID_JAR="$ROOT/libs/android-19-android.jar"
fi
if [ -z "${ANDROID_JAR:-}" ] || [ ! -f "$ANDROID_JAR" ]; then
    echo "Missing API 19 android.jar. Set ANDROID_JAR or install Android SDK platform 19." >&2
    exit 1
fi

if [ -z "${ANDROID24_JAR:-}" ]; then
    for RK_BASE in "$RK_SDK_DIR" "$HOME/Android/Sdk" "/opt/android-sdk" "/usr/lib/android-sdk"; do
        if [ -n "$RK_BASE" ] && [ -f "$RK_BASE/platforms/android-24/android.jar" ]; then
            ANDROID24_JAR="$RK_BASE/platforms/android-24/android.jar"
            break
        fi
    done
fi

if [ -z "${JDK8_BIN:-}" ]; then
    if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javac" ]; then
        JDK8_BIN="$JAVA_HOME/bin"
    elif command -v javac >/dev/null 2>&1; then
        JDK8_BIN="$(dirname "$(command -v javac)")"
    fi
fi
if [ -z "${JDK8_BIN:-}" ] || [ ! -x "$JDK8_BIN/javac" ] || [ ! -x "$JDK8_BIN/jarsigner" ] || [ ! -x "$JDK8_BIN/keytool" ]; then
    echo "Missing JDK tools. Install JDK 8 and set JDK8_BIN to its bin directory." >&2
    exit 1
fi

if [ -z "${D8:-}" ] && command -v d8 >/dev/null 2>&1; then
    D8="$(command -v d8)"
fi
if [ -z "${D8:-}" ]; then
    for RK_DIR in "$RK_SDK_DIR"/build-tools/*; do
        if [ -x "$RK_DIR/d8" ]; then D8="$RK_DIR/d8"; fi
    done
fi

if [ -z "${AAPT:-}" ] && command -v aapt >/dev/null 2>&1; then
    AAPT="$(command -v aapt)"
fi
if [ -z "${AAPT:-}" ]; then
    for RK_DIR in "$RK_SDK_DIR"/build-tools/*; do
        if [ -x "$RK_DIR/aapt" ]; then AAPT="$RK_DIR/aapt"; fi
    done
fi

if [ -z "${ZIPALIGN:-}" ] && command -v zipalign >/dev/null 2>&1; then
    ZIPALIGN="$(command -v zipalign)"
fi
if [ -z "${ZIPALIGN:-}" ]; then
    for RK_DIR in "$RK_SDK_DIR"/build-tools/*; do
        if [ -x "$RK_DIR/zipalign" ]; then ZIPALIGN="$RK_DIR/zipalign"; fi
    done
fi

unset RK_SDK_DIR RK_BASE RK_CANDIDATE RK_DIR
