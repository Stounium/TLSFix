#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

. "$ROOT/scripts/android-env.sh"

if [ -z "${ANDROID24_JAR:-}" ] || [ ! -f "$ANDROID24_JAR" ]; then
    echo "Missing API 24 android.jar (compile-only). Set ANDROID24_JAR or install Android SDK platform 24." >&2
    exit 1
fi
KEYSTORE="${KEYSTORE:-$ROOT/debug.keystore}"
KEY_ALIAS="${KEY_ALIAS:-tlsfix}"
KEYSTORE_PASS="${KEYSTORE_PASS:-android}"
KEY_PASS="${KEY_PASS:-android}"

for tool in "$JDK8_BIN/javac" "$JDK8_BIN/jar" "$JDK8_BIN/jarsigner" "${D8:-}" "${AAPT:-}" "${ZIPALIGN:-}"; do
    if [ -z "$tool" ] || [ ! -x "$tool" ]; then
        echo "Missing build tool: ${tool:-not found}" >&2
        exit 1
    fi
done

if [ ! -f "$KEYSTORE" ]; then
    "$JDK8_BIN/keytool" -genkeypair -keystore "$KEYSTORE" -alias "$KEY_ALIAS" \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -storepass "$KEYSTORE_PASS" -keypass "$KEY_PASS" \
        -dname "CN=TLS Fix, O=Stounium, C=RU"
fi

rm -rf build
mkdir -p build/classes build/dex

JAVAC_BOOTPATH="$ANDROID_JAR:$ANDROID24_JAR"
"$JDK8_BIN/javac" -source 1.6 -target 1.6 -encoding UTF-8 \
    -bootclasspath "$JAVAC_BOOTPATH" \
    -classpath libs/xposed-api-82.jar \
    -d build/classes src/org/stounium/tlsfix/*.java

"$JDK8_BIN/jar" cf build/module-classes.jar -C build/classes .

"$D8" --release --min-api 19 \
    --lib "$ANDROID_JAR" \
    --classpath libs/xposed-api-82.jar \
    --output build/dex build/module-classes.jar

mkdir -p build/stage/lib/armeabi-v7a build/stage/lib/x86 build/stage/assets/licenses
cp build/dex/classes.dex build/stage/
cp assets/xposed_init assets/conscrypt.jar assets/cacerts.pem build/stage/assets/
cp LICENSE NOTICE build/stage/assets/
cp licenses/* build/stage/assets/licenses/
cp jniLibs/armeabi-v7a/libtlsfixjni_1_0.so build/stage/lib/armeabi-v7a/
cp jniLibs/x86/libtlsfixjni_1_0.so build/stage/lib/x86/

"$AAPT" package -f -M AndroidManifest.xml -S res -I "$ANDROID_JAR" -F build/TlsFix-unsigned.apk

(cd build/stage && zip -q -r -D -X ../TlsFix-unsigned.apk classes.dex assets)
(cd build/stage && zip -q -r -D -X -0 ../TlsFix-unsigned.apk lib)

# Sign first, then zipalign. With v1 (JAR) signing this keeps the JAR signature valid
# and restores alignment after jarsigner rewrites the zip.
mv build/TlsFix-unsigned.apk build/TlsFix-signed.apk
"$JDK8_BIN/jarsigner" -keystore "$KEYSTORE" -storepass "$KEYSTORE_PASS" -keypass "$KEY_PASS" \
    -sigalg SHA1withRSA -digestalg SHA1 build/TlsFix-signed.apk "$KEY_ALIAS"
"$ZIPALIGN" -p 4 build/TlsFix-signed.apk build/TlsFix-aligned.apk
mv build/TlsFix-aligned.apk build/TlsFix-signed.apk

echo "Built: $ROOT/build/TlsFix-signed.apk"
