package org.stounium.tlsfix;

import android.os.Process;

import java.security.SecureRandom;
import javax.net.ssl.KeyManager;
import javax.net.ssl.TrustManager;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * Java-level hooks for the stock Android 4.4 platform TLS stack.
 * The native OpenSSL 1.0.1e already supports TLS 1.1/1.2; only the Java defaults
 * hide them. These hooks do not provide TLS 1.3 (impossible with OpenSSL 1.0.1e);
 * TLS 1.3 comes from the bundled Conscrypt in ConscryptSupport.
 */
final class PlatformTls {
    private static final String[] ENABLED_PROTOCOLS = {"TLSv1", "TLSv1.1", "TLSv1.2"};
    private static boolean installed;

    private PlatformTls() {
    }

    static synchronized void enable() {
        if (installed) {
            return;
        }
        installed = true;

        // 1) Default protocols of new platform SSLSockets.
        try {
            Class<?> nc = findPlatformClass("NativeCrypto");
            if (nc != null) {
                XposedHelpers.findAndHookMethod(nc, "getDefaultProtocols",
                        new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param)
                                    throws Throwable {
                                if (isSystemServer()) {
                                    // Keep stock behaviour in system_server ("android" package).
                                    return;
                                }
                                param.setResult(ENABLED_PROTOCOLS.clone());
                            }
                        });
                XposedBridge.log("TlsFix: hooked " + nc.getName() + ".getDefaultProtocols");
            } else {
                XposedBridge.log("TlsFix: platform NativeCrypto not found");
            }
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: NativeCrypto hook failed");
            XposedBridge.log(t);
        }

        // 2) Default protocols of SSLParametersImpl (used by SSLEngine).
        try {
            Class<?> spi = findPlatformClass("SSLParametersImpl");
            if (spi != null) {
                int dot = spi.getName().lastIndexOf('.');
                String pkg = spi.getName().substring(0, dot);
                Class<?> clientCtx = XposedHelpers.findClass(
                        pkg + ".ClientSessionContext", null);
                Class<?> serverCtx = XposedHelpers.findClass(
                        pkg + ".ServerSessionContext", null);
                XposedHelpers.findAndHookConstructor(spi,
                        KeyManager[].class, TrustManager[].class, SecureRandom.class,
                        clientCtx, serverCtx,
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param)
                                    throws Throwable {
                                if (isSystemServer()) {
                                    return;
                                }
                                try {
                                    XposedHelpers.setObjectField(param.thisObject,
                                            "enabledProtocols", ENABLED_PROTOCOLS.clone());
                                } catch (Throwable t) {
                                    XposedBridge.log("TlsFix: SSLParametersImpl patch failed");
                                    XposedBridge.log(t);
                                }
                            }
                        });
                XposedBridge.log("TlsFix: hooked " + spi.getName() + " constructor");
            } else {
                XposedBridge.log("TlsFix: platform SSLParametersImpl not found");
            }
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: SSLParametersImpl hook failed");
            XposedBridge.log(t);
        }
    }

    /** system_server ("android") runs as uid 1000 and is intentionally left untouched. */
    private static boolean isSystemServer() {
        try {
            return Process.myUid() == 1000;
        } catch (Throwable ignored) {
            return false;
        }
    }

    /**
     * On Android 4.4 the platform Conscrypt classes are jarjar'd into
     * com.android.org.conscrypt. Some ROMs/source builds use org.conscrypt or the
     * older Harmony package instead.
     */
    private static Class<?> findPlatformClass(String simpleName) {
        Class<?> c = XposedCompat.findClassOrNull("com.android.org.conscrypt." + simpleName);
        if (c == null) {
            c = XposedCompat.findClassOrNull("org.conscrypt." + simpleName);
        }
        if (c == null) {
            c = XposedCompat.findClassOrNull(
                    "org.apache.harmony.xnet.provider.jsse." + simpleName);
        }
        return c;
    }
}
