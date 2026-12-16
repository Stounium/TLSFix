package org.stounium.tlsfix;

import java.security.Provider;
import java.security.SecureRandom;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * Routes the standard JSSE entry points of an app process to the bundled Conscrypt.
 * Explicit app overrides (SSLContext.setDefault / HttpsURLConnection.setDefaultSSLSocketFactory)
 * are respected.
 */
final class SslHook {
    private static boolean installed;
    private static volatile boolean appCustomDefaultContext;
    private static volatile boolean appCustomHttpsFactory;

    private SslHook() {
    }

    static synchronized void install() {
        if (installed) {
            return;
        }
        installed = true;

        // SSLContext.getInstance(String protocol)
        try {
            XposedHelpers.findAndHookMethod(SSLContext.class, "getInstance", String.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (!ConscryptSupport.isReady()) {
                                return;
                            }
                            String protocol = (String) param.args[0];
                            if (ConscryptSupport.isTlsProtocol(protocol)) {
                                SSLContext ctx = ConscryptSupport.newContext(protocol);
                                if (ctx != null) {
                                    param.setResult(ctx);
                                }
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: hook SSLContext.getInstance(String) failed");
            XposedBridge.log(t);
        }

        // SSLContext.getInstance(String protocol, String provider)
        try {
            XposedHelpers.findAndHookMethod(SSLContext.class, "getInstance",
                    String.class, String.class, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (!ConscryptSupport.isReady()) {
                                return;
                            }
                            String protocol = (String) param.args[0];
                            String provider = (String) param.args[1];
                            if (ConscryptSupport.isTlsProtocol(protocol)
                                    && ConscryptSupport.isPlatformProvider(provider)) {
                                SSLContext ctx = ConscryptSupport.newContext(protocol);
                                if (ctx != null) {
                                    param.setResult(ctx);
                                }
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: hook SSLContext.getInstance(String,String) failed");
            XposedBridge.log(t);
        }

        // SSLContext.getInstance(String protocol, Provider provider)
        try {
            XposedHelpers.findAndHookMethod(SSLContext.class, "getInstance",
                    String.class, Provider.class, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (!ConscryptSupport.isReady()) {
                                return;
                            }
                            String protocol = (String) param.args[0];
                            Provider provider = (Provider) param.args[1];
                            if (ConscryptSupport.isTlsProtocol(protocol)
                                    && provider != null
                                    && ConscryptSupport.isPlatformProvider(provider.getName())) {
                                SSLContext ctx = ConscryptSupport.newContext(protocol);
                                if (ctx != null) {
                                    param.setResult(ctx);
                                }
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: hook SSLContext.getInstance(String,Provider) failed");
            XposedBridge.log(t);
        }

        // SSLContext.init(kms, tms, sr): when an app creates its own Conscrypt context via
        // SSLContext.getInstance("TLS") and passes no TrustManager, use the bundled CA store.
        try {
            XposedHelpers.findAndHookMethod(SSLContext.class, "init",
                    KeyManager[].class, TrustManager[].class, SecureRandom.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (!ConscryptSupport.isReady()
                                    || !ConscryptSupport.isOurContext(
                                            (SSLContext) param.thisObject)) {
                                return;
                            }
                            Object tms = param.args[1];
                            if (tms == null || ((TrustManager[]) tms).length == 0) {
                                TrustManager tm = ConscryptSupport.getTrustManager();
                                if (tm != null) {
                                    param.args[1] = new TrustManager[] {tm};
                                }
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: hook SSLContext.init failed");
            XposedBridge.log(t);
        }

        // SSLContext.setDefault(SSLContext)
        try {
            XposedHelpers.findAndHookMethod(SSLContext.class, "setDefault", SSLContext.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            SSLContext ctx = (SSLContext) param.args[0];
                            if (ctx != ConscryptSupport.getDefaultContext()) {
                                appCustomDefaultContext = true;
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: hook SSLContext.setDefault failed");
            XposedBridge.log(t);
        }

        // SSLSocketFactory.getDefault() -> SocketFactory
        try {
            XposedHelpers.findAndHookMethod(SSLSocketFactory.class, "getDefault",
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (!ConscryptSupport.isReady() || appCustomDefaultContext) {
                                return;
                            }
                            SSLSocketFactory f = ConscryptSupport.getSocketFactory();
                            if (f != null) {
                                param.setResult(f);
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: hook SSLSocketFactory.getDefault failed");
            XposedBridge.log(t);
        }

        // SSLServerSocketFactory.getDefault() -> ServerSocketFactory
        try {
            XposedHelpers.findAndHookMethod(SSLServerSocketFactory.class, "getDefault",
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (!ConscryptSupport.isReady() || appCustomDefaultContext) {
                                return;
                            }
                            SSLServerSocketFactory f = ConscryptSupport.getServerSocketFactory();
                            if (f != null) {
                                param.setResult(f);
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: hook SSLServerSocketFactory.getDefault failed");
            XposedBridge.log(t);
        }

        // HttpsURLConnection.getDefaultSSLSocketFactory()
        try {
            XposedHelpers.findAndHookMethod(HttpsURLConnection.class,
                    "getDefaultSSLSocketFactory", new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (!ConscryptSupport.isReady()
                                    || appCustomHttpsFactory
                                    || appCustomDefaultContext) {
                                return;
                            }
                            SSLSocketFactory f = ConscryptSupport.getSocketFactory();
                            if (f != null) {
                                param.setResult(f);
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: hook HttpsURLConnection.getDefaultSSLSocketFactory failed");
            XposedBridge.log(t);
        }

        // Track explicit overrides by the app.
        try {
            XposedHelpers.findAndHookMethod(HttpsURLConnection.class,
                    "setDefaultSSLSocketFactory", SSLSocketFactory.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            SSLSocketFactory f = (SSLSocketFactory) param.args[0];
                            if (f != ConscryptSupport.getSocketFactory()) {
                                appCustomHttpsFactory = true;
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: hook HttpsURLConnection.setDefaultSSLSocketFactory failed");
            XposedBridge.log(t);
        }

        // Android 4.4's OkHttp retries HTTPS connections in a compatibility mode that
        // requests SSLv3. BoringSSL/Conscrypt 2.6 removed SSLv3, so the retry would throw
        // IllegalArgumentException ("protocol SSLv3 is not supported") instead of retrying
        // with an older TLS version. Use TLS 1.0 for Conscrypt sockets in that fallback.
        try {
            Class<?> okPlatform = XposedCompat.findClassOrNull(
                    "com.android.okhttp.internal.Platform");
            if (okPlatform != null) {
                XposedHelpers.findAndHookMethod(okPlatform,
                        "supportTlsIntolerantServer", SSLSocket.class,
                        new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                Object socket = param.args[0];
                                if (!(socket instanceof SSLSocket)) {
                                    return;
                                }
                                String cls = socket.getClass().getName();
                                if (cls == null || !cls.startsWith("org.conscrypt.")) {
                                    return;
                                }
                                try {
                                    ((SSLSocket) socket).setEnabledProtocols(
                                            new String[] {"TLSv1"});
                                    param.setResult(null);
                                } catch (Throwable ignored) {
                                    // Fall through to the platform implementation.
                                }
                            }
                        });
            }
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: hook OkHttp supportTlsIntolerantServer failed");
            XposedBridge.log(t);
        }
    }
}
