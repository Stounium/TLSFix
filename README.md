# TLS Fix for Android 4.4 / 4.4W (API 19–20)

[Русская версия](README.ru.md)

> **Disclaimer:** this project and all of its code were written by an AI. The author is not responsible for bricked devices, data loss, or any other damage. Use at your own risk and make a backup before installing.

Xposed module for Android 4.4.x / 4.4W (API 19–20):

- enables TLS 1.1/1.2 in the stock Java TLS stack;
- bundles Conscrypt 2.6 (BoringSSL) for TLS 1.2/1.3 and modern cipher suites;
- includes a port of JustTrustMe master (`.3`) hooks for certificate and certificate-pinning bypass.

- Package: `org.stounium.tlsfix`
- Version: `1.0` (`versionCode` 1)
- Xposed entry point: `org.stounium.tlsfix.TlsFixHook`
- Minimum Xposed API: 54

> **Warning:** this module disables certificate verification and pinning. Use it only for debugging, auditing, or old devices on trusted networks.

## What it does

1. **Stock Android 4.4 stack (TLS 1.1/1.2).** In `initZygote` the module changes the Java settings of the platform Conscrypt/OpenSSL stack:
   - `NativeCrypto.getDefaultProtocols()` → `TLSv1`, `TLSv1.1`, `TLSv1.2`;
   - `SSLParametersImpl(...)` → the same list in `enabledProtocols`.

   The system OpenSSL 1.0.1e supports TLS 1.1/1.2, but the Java layer defaults to only `TLSv1`/`SSLv3`. SSLv3 is removed from the default list.

2. **TLS 1.2/1.3 via Conscrypt 2.6 (BoringSSL).** In each app process the module loads `assets/conscrypt.jar` and `lib/<abi>/libtlsfixjni_1_0.so` through a private `DexClassLoader`, registers the `TlsFixConscrypt` provider (TLS 1.0–1.3, ChaCha20-Poly1305, X25519) and redirects the standard JSSE entry points:
   - `SSLContext.getInstance(...)` for `TLS`, `TLSv1`, `TLSv1.1`, `TLSv1.2`, `TLSv1.3`, `SSL`;
   - `SSLContext.getInstance(..., "AndroidOpenSSL")` and `"AndroidSSL"`, including the `Provider` overload;
   - `SSLSocketFactory.getDefault()`, `SSLServerSocketFactory.getDefault()`, `HttpsURLConnection.getDefaultSSLSocketFactory()`;
   - `SSLContext.setDefault(...)`.

   For the stock OkHttp on Android 4.4, the `com.android.okhttp.internal.Platform.supportTlsIntolerantServer` fallback is fixed to use TLS 1.0 instead of the removed SSLv3 for Conscrypt sockets.

   Explicit app overrides (`SSLContext.setDefault`, `HttpsURLConnection.setDefaultSSLSocketFactory`) and providers with other names are respected.

3. **Certificate and pinning bypass (JustTrustMe master `.3`).** Hooks are ported from [Fuzion24/JustTrustMe](https://github.com/Fuzion24/JustTrustMe) (commit `35efd07e93ad1e5633454fbc72dbf4b00c622932`):
   - Apache HttpClient: `DefaultHttpClient`, `SSLSocketFactory`, `isSecure()`;
   - JSSE: `X509TrustManagerExtensions.checkServerTrusted(...)`, `TrustManagerFactory.getTrustManagers()`, `SSLContext.init(...)`, plus `com.android.org.conscrypt.TrustManagerImpl.checkServerTrusted(...)` and `checkTrusted(...)`;
   - `HttpsURLConnection.setDefaultHostnameVerifier`, `setHostnameVerifier`, `setSSLSocketFactory`;
   - `WebViewClient.onReceivedSslError` → `proceed()`, `onReceivedError` → no-op;
   - OkHttp 2.x/3.x/4.x: `CertificatePinner.check`, `CertificatePinner.check$okhttp`, `OkHostnameVerifier.verify`;
   - `ch.boye.httpclientandroidlib.conn.ssl.AbstractVerifier.verify` and xutils `RequestParams.setSslSocketFactory`/`setHostnameVerifier`.

   Android N+ hooks (`NetworkSecurityTrustManager.checkPins`, `X509ExtendedTrustManager`) are only active on API 24+. Unlike upstream, `X509TrustManagerExtensions.checkServerTrusted` returns a proper `ArrayList<X509Certificate>` and `SSLSocketFactory.isSecure` returns `Boolean.TRUE`.

   `JustTrustMeHooks.TRUST_ALL = true` enables trust-all; with `false` the CA store from item 4 is used.

4. **Fallback CA store (`TRUST_ALL = false`).** Combines the 121 Mozilla root certificates from `assets/cacerts.pem` with system and user certificates from `AndroidCAStore`.

5. **Safe fallback.** If Conscrypt fails to load (unsupported ABI, missing NEON, linker error, etc.), the app keeps running on the stock stack with TLS 1.1/1.2 and JustTrustMe hooks remain active. The reason is written to the Xposed log.

6. **Scope.** `system_server` (package `android`, uid 1000) and the module itself are excluded.

## Requirements

- Android 4.4.x / 4.4W (API 19–20), `armeabi-v7a` with NEON or `x86`.
- Root and Xposed Framework for Android 4.4 (API 54+).
- About 2.3 MB of free `/data` space per app that loads Conscrypt (cached in `<dataDir>/tlsfix`).

## Installation

1. Download the APK from GitHub Releases or build it yourself, then install:
   ```bash
   adb install -r TlsFix-signed.apk
   ```
2. Open **Xposed Installer → Modules** and enable **TLS Fix**.
3. Fully reboot the device.
4. Launch a network app and check the logs (see below).

After updating, verify that the path in `/data/data/de.robv.android.xposed.installer/conf/modules.list` matches `pm path org.stounium.tlsfix`: the `/data/app/...-N.apk` suffix can change. If needed, toggle the module in Xposed Installer or fix the path and reboot.

## Verification

Logs: **Xposed Installer → Logs** or

```bash
adb logcat -d | grep -E "TlsFix|Xposed"
```

Expected entries:

```
TlsFix: hooked com.android.org.conscrypt.NativeCrypto.getDefaultProtocols
TlsFix: hooked com.android.org.conscrypt.SSLParametersImpl constructor
TlsFix: JTM hooks active in <package>
TlsFix: JTM trust-all active (certificate verification bypassed)
TlsFix: Conscrypt 2.6.0 active in <package>
```

With `TRUST_ALL = false`, the trust-all line is replaced by:

```
TlsFix: trust store 121 bundled + N system roots
```

Individual JustTrustMe hook errors look like `TlsFix: JTM: hook <method> failed in <package>: ...` and do not affect other hooks.

If Conscrypt fails to load, one of these appears:

```
TlsFix: Conscrypt disabled in <package>: no supported ABI (CPU_ABI=...)
TlsFix: Conscrypt disabled in <package>: ARM CPU without NEON
TlsFix: Conscrypt init failed in <package>
```

To test TLS 1.3, use an app that actually uses the Java TLS stack (`HttpsURLConnection`, OkHttp on the default `SSLContext`) and a server that reports the negotiated protocol. The stock browser/WebView on Android 4.4 uses Chromium and is not affected by these hooks.

Verified on a device (Android 4.4.2, ARMv7 + NEON, root, Xposed v54):

- `https://www.howsmyssl.com/` via `HttpsURLConnection` → HTTP 200, TLS 1.3, `TLS_CHACHA20_POLY1305_SHA256`;
- HTTPS with a self-signed certificate → HTTP 200, TLS 1.3, `TLS_AES_256_GCM_SHA384` (trust-all works);
- `DownloadManager` downloads files over HTTPS (`w3.org`) successfully;
- Xposed logs show active JTM and Conscrypt hooks in apps and in `com.android.providers.downloads`.

## Limitations

- Covers apps that use the standard Java/JSSE stack and its entry points.
- Apps with their own TLS stack (custom Conscrypt/OkHttp with an explicit provider, BoringSSL, Cronet, curl, native code) may bypass the hooks.
- Browser/WebView on Android 4.4 uses Chromium and does not get TLS 1.3 from this module.
- Trust-all is enabled by default and weakens connection security; disable the module for normal use.
- Certificate pinning in custom TLS stacks and overridden `WebViewClient` methods may bypass the hooks.
- TLS 1.3 is available only through the bundled BoringSSL; the stock OpenSSL 1.0.1e does not support it.
- `system_server` is intentionally excluded.
- The APK is signed with a debug key (`debug.keystore`, v1 SHA1); this is not a production build.

## Building from source

Requirements:

- Android SDK platform 19 `android.jar`;
- Android SDK platform 24 `android.jar` (compile-only, for `X509ExtendedTrustManager`);
- JDK 8 (`javac`, `jar`, `jarsigner`, `keytool`);
- `d8` (from build-tools or an AOSP tree);
- `aapt`, `zipalign`.

The build script finds the Android SDK via `ANDROID_HOME` / `ANDROID_SDK_ROOT`, `local.properties`, common SDK directories, or `PATH`. Every path can be overridden with `ANDROID_JAR`, `ANDROID24_JAR`, `JDK8_BIN`, `D8`, `AAPT`, `ZIPALIGN`, `KEYSTORE`, `KEY_ALIAS`, `KEYSTORE_PASS`, `KEY_PASS`.

```bash
cd TlsFix
./build.sh
```

Output: `build/TlsFix-signed.apk`. If `debug.keystore` is missing, the script creates one.

Layout:

```
src/org/stounium/tlsfix/
  TlsFixHook.java    — Xposed entry point
  PlatformTls.java       — TLS 1.1/1.2 in the stock stack
  SslHook.java           — redirects JSSE entry points to Conscrypt
  ConscryptSupport.java  — Conscrypt/JNI loading and CA store
  JustTrustMeHooks.java  — certificate/pinning bypass (JustTrustMe .3)
  ExtendedTrustManagerImpl.java — Android N+ trust-all manager (API 24+)
  XposedCompat.java      — compatibility with Xposed API 54/82
scripts/
  android-env.sh         — locates Android SDK/JDK8/d8/aapt/zipalign
assets/
  conscrypt.jar          — dexed Conscrypt 2.6.0 + conscrypt.properties
  cacerts.pem            — 121 Mozilla root certificates
  xposed_init
jniLibs/<abi>/libtlsfixjni_1_0.so
res/drawable-*/ic_launcher.png — module icon
LICENSE, NOTICE, licenses/
```

### Component origins

- Conscrypt: AAR `org.conscrypt:conscrypt-android:2.6-alpha2` (Maven Central), SHA-256 `22a163178f977c4749d6755903733fe6a1522e90ca0355fe6c75fbe5cd492ebc`; BoringSSL inside the native library is commit `f91f1447397c6719f9774dfb8e67329378e1f3d3`.
- JustTrustMe: master `.3`, commit `35efd07e93ad1e5633454fbc72dbf4b00c622932`.

## Licenses

This project is licensed under the **GNU General Public License v3.0** (`LICENSE`).

Third-party components remain under their respective licenses and are compatible with GPLv3:

- Conscrypt 2.6.0 — Apache 2.0;
- BoringSSL — Apache 2.0;
- JustTrustMe — Apache 2.0, Copyright 2019 Ryan Welton;
- Xposed API (`libs/xposed-api-82.jar`, build-time only) — Apache 2.0;
- Mozilla root certificates — MPL 2.0 for the collection;
- icon artwork (Roboto font, Material Icons glyphs) — Apache 2.0.

Attribution and full license texts are in `NOTICE` and `licenses/`. They are also copied into the APK under `assets/` during the build.

## Uninstall

1. Disable the module in Xposed Installer.
2. Uninstall **TLS Fix**.
3. Reboot the device.

`<dataDir>/tlsfix` directories can be removed manually or by clearing app data.
