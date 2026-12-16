# TLS Fix для Android 4.4 / 4.4W (API 19–20)

[English version](README.md)

> **Дисклеймер:** проект и весь его код написаны с помощью ИИ. Автор не несёт ответственности за сломанные устройства, потерю данных или иной ущерб. Используйте на свой страх и риск и делайте резервную копию перед установкой.

Xposed-модуль для Android 4.4.x / 4.4W (API 19–20):

- включает TLS 1.1/1.2 в штатном Java-стеке;
- подключает Conscrypt 2.6 (BoringSSL) для TLS 1.2/1.3 и современных шифров;
- содержит порт хуков JustTrustMe master (`.3`) для обхода проверки сертификатов и certificate pinning.

- Пакет: `org.stounium.tlsfix`
- Версия: `1.0` (`versionCode` 1)
- Точка входа Xposed: `org.stounium.tlsfix.TlsFixHook`
- Минимальная версия Xposed API: 54

> **Внимание:** модуль отключает проверку сертификатов и pinning. Используйте его только для отладки, аудита или на старых устройствах в доверенных сетях.

## Что делает модуль

1. **Штатный стек Android 4.4 (TLS 1.1/1.2).** В `initZygote` модуль меняет Java-настройки платформенного Conscrypt/OpenSSL:
   - `NativeCrypto.getDefaultProtocols()` → `TLSv1`, `TLSv1.1`, `TLSv1.2`;
   - `SSLParametersImpl(...)` → тот же список в поле `enabledProtocols`.

   OpenSSL 1.0.1e в прошивке поддерживает TLS 1.1/1.2, но Java-слой по умолчанию отдаёт только `TLSv1`/`SSLv3`. SSLv3 из списка по умолчанию убирается.

2. **TLS 1.2/1.3 через Conscrypt 2.6 (BoringSSL).** В каждом процессе приложения из `assets/conscrypt.jar` и `lib/<abi>/libtlsfixjni_1_0.so` создаётся приватный `DexClassLoader`, регистрируется провайдер `TlsFixConscrypt` (TLS 1.0–1.3, ChaCha20-Poly1305, X25519) и подменяются стандартные точки входа JSSE:
   - `SSLContext.getInstance(...)` для `TLS`, `TLSv1`, `TLSv1.1`, `TLSv1.2`, `TLSv1.3`, `SSL`;
   - `SSLContext.getInstance(..., "AndroidOpenSSL")` и `"AndroidSSL"`, включая вариант с `Provider`;
   - `SSLSocketFactory.getDefault()`, `SSLServerSocketFactory.getDefault()`, `HttpsURLConnection.getDefaultSSLSocketFactory()`;
   - `SSLContext.setDefault(...)`.

   Для OkHttp из штатного HTTP-стека Android 4.4 исправлен fallback `com.android.okhttp.internal.Platform.supportTlsIntolerantServer`: вместо удалённого SSLv3 для сокетов Conscrypt используется TLS 1.0.

   Явные настройки приложения (`SSLContext.setDefault`, `HttpsURLConnection.setDefaultSSLSocketFactory`) и провайдеры с другими именами не перезаписываются.

3. **Обход проверки сертификатов и pinning (JustTrustMe master `.3`).** Портированы хуки из [Fuzion24/JustTrustMe](https://github.com/Fuzion24/JustTrustMe) (коммит `35efd07e93ad1e5633454fbc72dbf4b00c622932`):
   - Apache HttpClient: `DefaultHttpClient`, `SSLSocketFactory`, `isSecure()`;
   - JSSE: `X509TrustManagerExtensions.checkServerTrusted(...)`, `TrustManagerFactory.getTrustManagers()`, `SSLContext.init(...)`, а также `com.android.org.conscrypt.TrustManagerImpl.checkServerTrusted(...)` и `checkTrusted(...)`;
   - `HttpsURLConnection.setDefaultHostnameVerifier`, `setHostnameVerifier`, `setSSLSocketFactory`;
   - `WebViewClient.onReceivedSslError` → `proceed()`, `onReceivedError` → no-op;
   - OkHttp 2.x/3.x/4.x: `CertificatePinner.check`, `CertificatePinner.check$okhttp`, `OkHostnameVerifier.verify`;
   - `ch.boye.httpclientandroidlib.conn.ssl.AbstractVerifier.verify` и xutils `RequestParams.setSslSocketFactory`/`setHostnameVerifier`.

   Андроид N+-хуки (`NetworkSecurityTrustManager.checkPins`, `X509ExtendedTrustManager`) работают только на API 24+. В отличие от upstream, `X509TrustManagerExtensions.checkServerTrusted` возвращает корректный `ArrayList<X509Certificate>`, а `SSLSocketFactory.isSecure` возвращает `Boolean.TRUE`.

   Константа `JustTrustMeHooks.TRUST_ALL = true` включает trust-all; при `false` используется хранилище корней из п. 4.

4. **Резервное хранилище корней (при `TRUST_ALL = false`).** Объединяются 121 корневой сертификат Mozilla из `assets/cacerts.pem` и системные/пользовательские сертификаты из `AndroidCAStore`.

5. **Безопасный откат.** Если Conscrypt не загрузился (неподдерживаемый ABI, отсутствие NEON, ошибка линковки и т.п.), приложение продолжает работать на штатном стеке с TLS 1.1/1.2, а JustTrustMe-хуки остаются активны. Причина пишется в лог Xposed.

6. **Область действия.** `system_server` (пакет `android`, uid 1000) и сам модуль не затрагиваются.

## Требования

- Android 4.4.x / 4.4W (API 19–20), `armeabi-v7a` с NEON или `x86`.
- Root и Xposed Framework для Android 4.4 (API 54+).
- Около 2,3 МБ свободного места в `/data` на каждое приложение, куда модуль впервые загружает Conscrypt (копии кэшируются в `<dataDir>/tlsfix`).

## Установка

1. Скачайте APK из GitHub Release или соберите его самостоятельно и установите:
   ```bash
   adb install -r TlsFix-signed.apk
   ```
2. Откройте **Xposed Installer → Модули** и включите **TLS Fix**.
3. Полностью перезагрузите устройство.
4. Запустите сетевое приложение и проверьте логи (см. ниже).

При обновлении проверьте, что путь в `/data/data/de.robv.android.xposed.installer/conf/modules.list` совпадает с `pm path org.stounium.tlsfix`: суффикс `/data/app/...-N.apk` может измениться. При необходимости включите/выключите модуль в Xposed Installer или исправьте путь и перезагрузите устройство.

## Проверка

Логи: **Xposed Installer → Логи** или

```bash
adb logcat -d | grep -E "TlsFix|Xposed"
```

Ожидаемые записи:

```
TlsFix: hooked com.android.org.conscrypt.NativeCrypto.getDefaultProtocols
TlsFix: hooked com.android.org.conscrypt.SSLParametersImpl constructor
TlsFix: JTM hooks active in <package>
TlsFix: JTM trust-all active (certificate verification bypassed)
TlsFix: Conscrypt 2.6.0 active in <package>
```

При `TRUST_ALL = false` вместо строки про trust-all будет:

```
TlsFix: trust store 121 bundled + N system roots
```

Ошибки отдельных JustTrustMe-хуков имеют вид `TlsFix: JTM: hook <метод> failed in <package>: ...` и не мешают остальным хукам.

Если Conscrypt не загрузился, появится одна из строк:

```
TlsFix: Conscrypt disabled in <package>: no supported ABI (CPU_ABI=...)
TlsFix: Conscrypt disabled in <package>: ARM CPU without NEON
TlsFix: Conscrypt init failed in <package>
```

Проверять TLS 1.3 нужно приложением, использующим Java-стек (`HttpsURLConnection`, OkHttp на стандартном `SSLContext`) и сервером, показывающим версию протокола. Браузер/WebView на Android 4.4 использует Chromium и этих хуков не получает.

Проверено на устройстве (Android 4.4.2, ARMv7 + NEON, root, Xposed v54):

- `https://www.howsmyssl.com/` через `HttpsURLConnection` → HTTP 200, TLS 1.3, `TLS_CHACHA20_POLY1305_SHA256`;
- HTTPS с самоподписанным сертификатом → HTTP 200, TLS 1.3, `TLS_AES_256_GCM_SHA384` (trust-all работает);
- `DownloadManager` успешно скачивает файлы по HTTPS (`w3.org`);
- в логах Xposed активны хуки JTM и Conscrypt в приложениях и `com.android.providers.downloads`.

## Ограничения

- Покрываются приложения, использующие стандартный Java/JSSE-стек и его точки входа.
- Приложения со своим TLS-стеком (собственный Conscrypt/OkHttp с явным провайдером, BoringSSL, Cronet, curl, нативный код) могут обходить хуки.
- WebView/браузер на Android 4.4 использует Chromium и не получает TLS 1.3 от модуля.
- Trust-all включён по умолчанию и снижает безопасность соединений; отключайте модуль для обычной работы.
- Certificate pinning в собственных TLS-стеках и переопределённых методах `WebViewClient` может обходить хуки.
- TLS 1.3 доступен только через встроенный BoringSSL: штатный OpenSSL 1.0.1e прошивки его не поддерживает.
- `system_server` исключён намеренно.
- APK подписан отладочным ключом (`debug.keystore`, v1 SHA1); это не production-сборка.

## Сборка из исходников

Требуются:

- Android SDK platform 19 `android.jar`;
- Android SDK platform 24 `android.jar` (compile-only, для `X509ExtendedTrustManager`);
- JDK 8 (`javac`, `jar`, `jarsigner`, `keytool`);
- `d8` (из build-tools или дерева AOSP);
- `aapt`, `zipalign`.

Скрипт ищет SDK через `ANDROID_HOME` / `ANDROID_SDK_ROOT`, `local.properties`, стандартные каталоги SDK или `PATH`. Пути можно переопределить переменными `ANDROID_JAR`, `ANDROID24_JAR`, `JDK8_BIN`, `D8`, `AAPT`, `ZIPALIGN`, `KEYSTORE`, `KEY_ALIAS`, `KEYSTORE_PASS`, `KEY_PASS`.

```bash
cd TlsFix
./build.sh
```

Результат: `build/TlsFix-signed.apk`. Если `debug.keystore` отсутствует, скрипт создаст его.

Структура:

```
src/org/stounium/tlsfix/
  TlsFixHook.java    — точка входа Xposed
  PlatformTls.java       — TLS 1.1/1.2 в штатном стеке
  SslHook.java           — подмена точек входа JSSE на Conscrypt
  ConscryptSupport.java  — загрузка Conscrypt, JNI, хранилище CA
  JustTrustMeHooks.java  — обход сертификатов/pinning (JustTrustMe .3)
  ExtendedTrustManagerImpl.java — Android N+ trust-all manager (API 24+)
  XposedCompat.java      — совместимость с Xposed API 54/82
scripts/
  android-env.sh         — поиск Android SDK/JDK8/d8/aapt/zipalign
assets/
  conscrypt.jar          — dex Conscrypt 2.6.0 + conscrypt.properties
  cacerts.pem            — 121 корневой сертификат Mozilla
  xposed_init
jniLibs/<abi>/libtlsfixjni_1_0.so
res/drawable-*/ic_launcher.png — иконка модуля
LICENSE, NOTICE, licenses/
```

### Происхождение компонентов

- Conscrypt: AAR `org.conscrypt:conscrypt-android:2.6-alpha2` (Maven Central), SHA-256 `22a163178f977c4749d6755903733fe6a1522e90ca0355fe6c75fbe5cd492ebc`; BoringSSL внутри нативной библиотеки — коммит `f91f1447397c6719f9774dfb8e67329378e1f3d3`.
- JustTrustMe: master `.3`, коммит `35efd07e93ad1e5633454fbc72dbf4b00c622932`.

## Лицензии

Проект распространяется под **GNU General Public License v3.0** (`LICENSE`).

Сторонние компоненты остаются под своими лицензиями и совместимы с GPLv3:

- Conscrypt 2.6.0 — Apache 2.0;
- BoringSSL — Apache 2.0;
- JustTrustMe — Apache 2.0, Copyright 2019 Ryan Welton;
- Xposed API (`libs/xposed-api-82.jar`, только при сборке) — Apache 2.0;
- корневые сертификаты Mozilla — MPL 2.0 для коллекции;
- иконка (шрифт Roboto, глифы Material Icons) — Apache 2.0.

Атрибуция и полные тексты лицензий — в `NOTICE` и `licenses/`. При сборке они также попадают в `assets/` APK.

## Удаление

1. Выключить модуль в Xposed Installer.
2. Удалить приложение **TLS Fix**.
3. Перезагрузить устройство.

Каталоги `<dataDir>/tlsfix` можно удалить вручную или очисткой данных соответствующих приложений.
