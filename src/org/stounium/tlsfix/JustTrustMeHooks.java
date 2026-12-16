package org.stounium.tlsfix;

import android.content.Context;
import android.net.http.SslError;
import android.net.http.X509TrustManagerExtensions;
import android.os.Build;
import android.webkit.SslErrorHandler;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import java.io.IOException;
import java.net.Socket;
import java.net.UnknownHostException;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import org.apache.http.conn.ClientConnectionManager;
import org.apache.http.conn.scheme.HostNameResolver;
import org.apache.http.conn.scheme.PlainSocketFactory;
import org.apache.http.conn.scheme.Scheme;
import org.apache.http.conn.scheme.SchemeRegistry;
import org.apache.http.impl.client.DefaultHttpClient;
import org.apache.http.impl.conn.SingleClientConnManager;
import org.apache.http.impl.conn.tsccm.ThreadSafeClientConnManager;
import org.apache.http.params.HttpParams;

/**
 * Full port of the latest JustTrustMe master (Fuzion24/JustTrustMe, commit
 * 35efd07e93ad1e5633454fbc72dbf4b00c622932, version .3) with Android 4.4 / API 19
 * compatibility guards and the trust-all manager exposed for the Conscrypt hook.
 *
 * Compared to the old JustTrustMe .2 APK this includes:
 *  - X509TrustManagerExtensions.checkServerTrusted();
 *  - NetworkSecurityTrustManager.checkPins() (guarded: API 24+ only);
 *  - SSLContext.init() forced to trust-all for every context;
 *  - additional TrustManagerImpl overloads;
 *  - OkHttp 4.2 check$okhttp();
 *  - httpclientandroidlib AbstractVerifier.verify();
 *  - xutils RequestParams.setSslSocketFactory()/setHostnameVerifier().
 */
final class JustTrustMeHooks {
    static final boolean TRUST_ALL = true;

    private static final String TAG = "TlsFix: JTM";

    static final X509TrustManager TRUST_ALL_MANAGER = new ImSureItsLegitTrustManager();

    private final String currentPackageName;

    private JustTrustMeHooks(String currentPackageName) {
        this.currentPackageName = currentPackageName;
    }

    static void install(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!TRUST_ALL || lpparam == null) {
            return;
        }
        String pkg = (lpparam.packageName != null) ? lpparam.packageName : "?";
        try {
            new JustTrustMeHooks(pkg).handleLoadPackage(lpparam);
            XposedBridge.log(TAG + " hooks active in " + pkg);
        } catch (Throwable t) {
            XposedBridge.log(TAG + " hooks failed in " + pkg);
            XposedBridge.log(t);
        }
    }

    private void handleLoadPackage(final XC_LoadPackage.LoadPackageParam lpparam)
            throws Throwable {

        /* Apache Hooks */
        if (hasDefaultHTTPClient()) {
            try {
                XposedHelpers.findAndHookConstructor(DefaultHttpClient.class,
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param)
                                    throws Throwable {
                                XposedHelpers.setObjectField(param.thisObject,
                                        "defaultParams", null);
                                ClientConnectionManager ccm = getSCCM();
                                if (ccm != null) {
                                    XposedHelpers.setObjectField(param.thisObject,
                                            "connManager", ccm);
                                }
                            }
                        });
            } catch (Throwable t) {
                logHookFail("DefaultHttpClient()", t);
            }

            try {
                XposedHelpers.findAndHookConstructor(DefaultHttpClient.class,
                        HttpParams.class, new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param)
                                    throws Throwable {
                                HttpParams params = (HttpParams) param.args[0];
                                XposedHelpers.setObjectField(param.thisObject,
                                        "defaultParams", params);
                                ClientConnectionManager ccm = getSCCM();
                                if (ccm != null) {
                                    XposedHelpers.setObjectField(param.thisObject,
                                            "connManager", ccm);
                                }
                            }
                        });
            } catch (Throwable t) {
                logHookFail("DefaultHttpClient(HttpParams)", t);
            }

            try {
                XposedHelpers.findAndHookConstructor(DefaultHttpClient.class,
                        ClientConnectionManager.class, HttpParams.class,
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param)
                                    throws Throwable {
                                HttpParams params = (HttpParams) param.args[1];
                                XposedHelpers.setObjectField(param.thisObject,
                                        "defaultParams", params);
                                ClientConnectionManager ccm =
                                        getCCM(param.args[0], params);
                                if (ccm != null) {
                                    XposedHelpers.setObjectField(param.thisObject,
                                            "connManager", ccm);
                                }
                            }
                        });
            } catch (Throwable t) {
                logHookFail("DefaultHttpClient(ClientConnectionManager,HttpParams)", t);
            }
        }

        /* android.net.http.X509TrustManagerExtensions */
        try {
            XposedHelpers.findAndHookMethod(X509TrustManagerExtensions.class,
                    "checkServerTrusted", X509Certificate[].class, String.class,
                    String.class, new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(MethodHookParam param)
                                throws Throwable {
                            X509Certificate[] chain =
                                    (X509Certificate[]) param.args[0];
                            ArrayList<X509Certificate> list =
                                    new ArrayList<X509Certificate>();
                            if (chain != null) {
                                for (int i = 0; i < chain.length; i++) {
                                    list.add(chain[i]);
                                }
                            }
                            return list;
                        }
                    });
        } catch (Throwable t) {
            logHookFail("X509TrustManagerExtensions.checkServerTrusted", t);
        }

        /* android.security.net.config.NetworkSecurityTrustManager#checkPins (API 24+) */
        hookIfClassPresent(lpparam.classLoader,
                "android.security.net.config.NetworkSecurityTrustManager",
                "checkPins", List.class, new XC_MethodReplacement() {
                    @Override
                    protected Object replaceHookedMethod(MethodHookParam param)
                            throws Throwable {
                        return null;
                    }
                });

        /* Apache SSLSocketFactory constructor */
        try {
            XposedHelpers.findAndHookConstructor(
                    org.apache.http.conn.ssl.SSLSocketFactory.class,
                    String.class, KeyStore.class, String.class, KeyStore.class,
                    SecureRandom.class, HostNameResolver.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param)
                                throws Throwable {
                            String algorithm = (String) param.args[0];
                            KeyStore keystore = (KeyStore) param.args[1];
                            String keystorePassword = (String) param.args[2];
                            SecureRandom random = (SecureRandom) param.args[4];

                            KeyManager[] keymanagers = null;
                            if (keystore != null) {
                                try {
                                    Object km = XposedHelpers.callStaticMethod(
                                            org.apache.http.conn.ssl.SSLSocketFactory.class,
                                            "createKeyManagers", keystore,
                                            keystorePassword);
                                    if (km instanceof KeyManager[]) {
                                        keymanagers = (KeyManager[]) km;
                                    }
                                } catch (Throwable ignored) {
                                }
                            }

                            TrustManager[] trustmanagers =
                                    new TrustManager[] {getTrustManager()};
                            String proto = (algorithm == null
                                    || algorithm.length() == 0) ? "TLS" : algorithm;
                            SSLContext sslContext = SSLContext.getInstance(proto);
                            sslContext.init(keymanagers, trustmanagers, random);
                            XposedHelpers.setObjectField(param.thisObject,
                                    "sslcontext", sslContext);
                            XposedHelpers.setObjectField(param.thisObject,
                                    "socketfactory", sslContext.getSocketFactory());
                        }
                    });
        } catch (Throwable t) {
            logHookFail("Apache SSLSocketFactory constructor", t);
        }

        /* static Apache SSLSocketFactory#getSocketFactory() */
        try {
            XposedHelpers.findAndHookMethod(
                    "org.apache.http.conn.ssl.SSLSocketFactory",
                    lpparam.classLoader, "getSocketFactory",
                    new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(MethodHookParam param)
                                throws Throwable {
                            return XposedHelpers.newInstance(
                                    org.apache.http.conn.ssl.SSLSocketFactory.class);
                        }
                    });
        } catch (Throwable t) {
            logHookFail("Apache SSLSocketFactory.getSocketFactory", t);
        }

        /* Apache SSLSocketFactory#isSecure(Socket) */
        try {
            XposedHelpers.findAndHookMethod(
                    "org.apache.http.conn.ssl.SSLSocketFactory",
                    lpparam.classLoader, "isSecure", Socket.class,
                    new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(MethodHookParam param)
                                throws Throwable {
                            return Boolean.TRUE;
                        }
                    });
        } catch (Throwable t) {
            logHookFail("Apache SSLSocketFactory.isSecure", t);
        }

        /* JSSE Hooks */
        try {
            XposedHelpers.findAndHookMethod("javax.net.ssl.TrustManagerFactory",
                    lpparam.classLoader, "getTrustManagers",
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param)
                                throws Throwable {
                            if (hasTrustManagerImpl(lpparam.classLoader)) {
                                Class<?> cls = XposedHelpers.findClass(
                                        "com.android.org.conscrypt.TrustManagerImpl",
                                        lpparam.classLoader);
                                TrustManager[] managers =
                                        (TrustManager[]) param.getResult();
                                if (managers != null && managers.length > 0
                                        && cls.isInstance(managers[0])) {
                                    return;
                                }
                            }
                            param.setResult(new TrustManager[] {getTrustManager()});
                        }
                    });
        } catch (Throwable t) {
            logHookFail("TrustManagerFactory.getTrustManagers", t);
        }

        try {
            XposedHelpers.findAndHookMethod("javax.net.ssl.HttpsURLConnection",
                    lpparam.classLoader, "setDefaultHostnameVerifier",
                    HostnameVerifier.class, new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(MethodHookParam param)
                                throws Throwable {
                            return null;
                        }
                    });
        } catch (Throwable t) {
            logHookFail("HttpsURLConnection.setDefaultHostnameVerifier", t);
        }

        try {
            XposedHelpers.findAndHookMethod("javax.net.ssl.HttpsURLConnection",
                    lpparam.classLoader, "setSSLSocketFactory",
                    javax.net.ssl.SSLSocketFactory.class,
                    new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(MethodHookParam param)
                                throws Throwable {
                            return null;
                        }
                    });
        } catch (Throwable t) {
            logHookFail("HttpsURLConnection.setSSLSocketFactory", t);
        }

        try {
            XposedHelpers.findAndHookMethod("javax.net.ssl.HttpsURLConnection",
                    lpparam.classLoader, "setHostnameVerifier",
                    HostnameVerifier.class, new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(MethodHookParam param)
                                throws Throwable {
                            return null;
                        }
                    });
        } catch (Throwable t) {
            logHookFail("HttpsURLConnection.setHostnameVerifier", t);
        }

        /* WebViewClient */
        try {
            XposedHelpers.findAndHookMethod(WebViewClient.class,
                    "onReceivedSslError", WebView.class, SslErrorHandler.class,
                    SslError.class, new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(MethodHookParam param)
                                throws Throwable {
                            ((SslErrorHandler) param.args[1]).proceed();
                            return null;
                        }
                    });
        } catch (Throwable t) {
            logHookFail("WebViewClient.onReceivedSslError", t);
        }

        try {
            XposedHelpers.findAndHookMethod(WebViewClient.class, "onReceivedError",
                    WebView.class, int.class, String.class, String.class,
                    new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(MethodHookParam param)
                                throws Throwable {
                            return null;
                        }
                    });
        } catch (Throwable t) {
            logHookFail("WebViewClient.onReceivedError", t);
        }

        /* SSLContext.init >> (null, ImSureItsLegitTrustManager, null) */
        try {
            XposedHelpers.findAndHookMethod("javax.net.ssl.SSLContext",
                    lpparam.classLoader, "init", KeyManager[].class,
                    TrustManager[].class, SecureRandom.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param)
                                throws Throwable {
                            param.args[0] = null;
                            param.args[1] = new TrustManager[] {getTrustManager()};
                            param.args[2] = null;
                        }
                    });
        } catch (Throwable t) {
            logHookFail("SSLContext.init", t);
        }

        /* Multi-dex support: hook third-party stacks when Application.attach() runs. */
        try {
            XposedHelpers.findAndHookMethod("android.app.Application",
                    lpparam.classLoader, "attach", Context.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param)
                                throws Throwable {
                            Context context = (Context) param.args[0];
                            ClassLoader cl = (context != null)
                                    ? context.getClassLoader() : lpparam.classLoader;
                            processOkHttp(cl);
                            processHttpClientAndroidLib(cl);
                            processXutils(cl);
                        }
                    });
        } catch (Throwable t) {
            logHookFail("Application.attach", t);
        }

        /* TrustManagerImpl hooks (platform Conscrypt). Only certain overloads exist on
         * each Android release, so each one is hooked independently. */
        if (hasTrustManagerImpl(lpparam.classLoader)) {
            hookTrustManagerImpl(lpparam.classLoader,
                    "checkServerTrusted",
                    new Object[] {X509Certificate[].class, String.class},
                    new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(MethodHookParam param)
                                throws Throwable {
                            return null;
                        }
                    });

            hookTrustManagerImpl(lpparam.classLoader,
                    "checkServerTrusted",
                    new Object[] {X509Certificate[].class, String.class,
                            String.class},
                    new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(MethodHookParam param)
                                throws Throwable {
                            return new ArrayList<X509Certificate>();
                        }
                    });

            hookTrustManagerImpl(lpparam.classLoader,
                    "checkServerTrusted",
                    new Object[] {X509Certificate[].class, String.class,
                            SSLSession.class},
                    new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(MethodHookParam param)
                                throws Throwable {
                            return new ArrayList<X509Certificate>();
                        }
                    });

            hookTrustManagerImpl(lpparam.classLoader,
                    "checkTrusted",
                    new Object[] {X509Certificate[].class, String.class,
                            SSLSession.class, SSLParameters.class, boolean.class},
                    new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(MethodHookParam param)
                                throws Throwable {
                            return new ArrayList<X509Certificate>();
                        }
                    });

            hookTrustManagerImpl(lpparam.classLoader,
                    "checkTrusted",
                    new Object[] {X509Certificate[].class, byte[].class,
                            byte[].class, String.class, String.class,
                            boolean.class},
                    new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(MethodHookParam param)
                                throws Throwable {
                            return new ArrayList<X509Certificate>();
                        }
                    });
        }
    }

    private void hookTrustManagerImpl(ClassLoader cl, String methodName,
                                      Object[] paramsAndCallback,
                                      XC_MethodReplacement replacement) {
        // Put replacement last in the varargs array.
        Object[] args = new Object[paramsAndCallback.length + 1];
        System.arraycopy(paramsAndCallback, 0, args, 0, paramsAndCallback.length);
        args[paramsAndCallback.length] = replacement;
        try {
            XposedHelpers.findAndHookMethod(
                    "com.android.org.conscrypt.TrustManagerImpl", cl,
                    methodName, args);
        } catch (Throwable ignored) {
            // Overload does not exist on this Android version.
        }
    }

    private static boolean hasTrustManagerImpl(ClassLoader cl) {
        try {
            Class.forName("com.android.org.conscrypt.TrustManagerImpl", false,
                    (cl != null) ? cl : JustTrustMeHooks.class.getClassLoader());
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean hasDefaultHTTPClient() {
        try {
            Class.forName("org.apache.http.impl.client.DefaultHttpClient");
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static javax.net.ssl.SSLSocketFactory getEmptySSLFactory() {
        try {
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, new TrustManager[] {getTrustManager()}, null);
            return sslContext.getSocketFactory();
        } catch (NoSuchAlgorithmException e) {
            return null;
        } catch (KeyManagementException e) {
            return null;
        }
    }

    private static ClientConnectionManager getSCCM() {
        try {
            KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
            trustStore.load(null, null);

            TrustAllSSLSocketFactory sf = new TrustAllSSLSocketFactory(trustStore);
            sf.setHostnameVerifier(
                    org.apache.http.conn.ssl.SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);

            SchemeRegistry registry = new SchemeRegistry();
            registry.register(new Scheme("http",
                    PlainSocketFactory.getSocketFactory(), 80));
            registry.register(new Scheme("https", sf, 443));

            return new SingleClientConnManager((HttpParams) null, registry);
        } catch (Throwable t) {
            return null;
        }
    }

    private static ClientConnectionManager getTSCCM(HttpParams params) {
        try {
            KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
            trustStore.load(null, null);

            TrustAllSSLSocketFactory sf = new TrustAllSSLSocketFactory(trustStore);
            sf.setHostnameVerifier(
                    org.apache.http.conn.ssl.SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);

            SchemeRegistry registry = new SchemeRegistry();
            registry.register(new Scheme("http",
                    PlainSocketFactory.getSocketFactory(), 80));
            registry.register(new Scheme("https", sf, 443));

            return new ThreadSafeClientConnManager(params, registry);
        } catch (Throwable t) {
            return null;
        }
    }

    private static ClientConnectionManager getCCM(Object o, HttpParams params) {
        if (o == null) {
            return null;
        }
        String className = o.getClass().getSimpleName();
        if ("SingleClientConnManager".equals(className)) {
            return getSCCM();
        }
        if ("ThreadSafeClientConnManager".equals(className)) {
            return getTSCCM(params);
        }
        return null;
    }

    private void processXutils(ClassLoader classLoader) {
        if (classLoader == null) {
            return;
        }
        try {
            classLoader.loadClass("org.xutils.http.RequestParams");
            XposedHelpers.findAndHookMethod("org.xutils.http.RequestParams",
                    classLoader, "setSslSocketFactory",
                    javax.net.ssl.SSLSocketFactory.class, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param)
                                throws Throwable {
                            param.args[0] = getEmptySSLFactory();
                        }
                    });
        } catch (Throwable ignored) {
        }
        try {
            XposedHelpers.findAndHookMethod("org.xutils.http.RequestParams",
                    classLoader, "setHostnameVerifier", HostnameVerifier.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param)
                                throws Throwable {
                            param.args[0] = new ImSureItsLegitHostnameVerifier();
                        }
                    });
        } catch (Throwable ignored) {
        }
    }

    private void processOkHttp(ClassLoader classLoader) {
        if (classLoader == null) {
            return;
        }

        // OkHttp 2.x: CertificatePinner.check(String, List)
        hookIfClassPresent(classLoader,
                "com.squareup.okhttp.CertificatePinner", "check",
                String.class, List.class, new XC_MethodReplacement() {
                    @Override
                    protected Object replaceHookedMethod(MethodHookParam param)
                            throws Throwable {
                        return null;
                    }
                });

        // OkHttp 3.x/4.x: CertificatePinner.check(String, List)
        hookIfClassPresent(classLoader, "okhttp3.CertificatePinner", "check",
                String.class, List.class, new XC_MethodReplacement() {
                    @Override
                    protected Object replaceHookedMethod(MethodHookParam param)
                            throws Throwable {
                        return null;
                    }
                });

        // OkHttp 4.2+: CertificatePinner.check$okhttp(String, Function0)
        hookIfClassPresent(classLoader, "okhttp3.CertificatePinner",
                "check$okhttp", String.class, "kotlin.jvm.functions.Function0",
                new XC_MethodReplacement() {
                    @Override
                    protected Object replaceHookedMethod(MethodHookParam param)
                            throws Throwable {
                        return null;
                    }
                });

        // OkHttp 3.x: OkHostnameVerifier.verify(String, SSLSession)
        hookIfClassPresent(classLoader,
                "okhttp3.internal.tls.OkHostnameVerifier", "verify",
                String.class, SSLSession.class, new XC_MethodReplacement() {
                    @Override
                    protected Object replaceHookedMethod(MethodHookParam param)
                            throws Throwable {
                        return Boolean.TRUE;
                    }
                });

        // OkHttp 3.x: OkHostnameVerifier.verify(String, X509Certificate)
        hookIfClassPresent(classLoader,
                "okhttp3.internal.tls.OkHostnameVerifier", "verify",
                String.class, X509Certificate.class, new XC_MethodReplacement() {
                    @Override
                    protected Object replaceHookedMethod(MethodHookParam param)
                            throws Throwable {
                        return Boolean.TRUE;
                    }
                });
    }

    private void processHttpClientAndroidLib(ClassLoader classLoader) {
        // ch.boye.httpclientandroidlib AbstractVerifier.verify(...)
        hookIfClassPresent(classLoader,
                "ch.boye.httpclientandroidlib.conn.ssl.AbstractVerifier",
                "verify", String.class, String[].class, String[].class,
                boolean.class, new XC_MethodReplacement() {
                    @Override
                    protected Object replaceHookedMethod(MethodHookParam param)
                            throws Throwable {
                        return null;
                    }
                });
    }

    private void hookIfClassPresent(ClassLoader cl, String className,
                                    String methodName, Object... paramsAndCallback) {
        if (cl == null) {
            return;
        }
        try {
            Class.forName(className, false, cl);
        } catch (Throwable notPresent) {
            return;
        }
        try {
            XposedHelpers.findAndHookMethod(className, cl, methodName,
                    paramsAndCallback);
        } catch (Throwable t) {
            logHookFail(className + "." + methodName, t);
        }
    }

    private void logHookFail(String what, Throwable t) {
        XposedBridge.log(TAG + ": hook " + what + " failed in "
                + currentPackageName + ": " + t);
    }

    private static final class ImSureItsLegitTrustManager
            implements X509TrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType)
                throws CertificateException {
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType)
                throws CertificateException {
        }

        public List<X509Certificate> checkServerTrusted(X509Certificate[] chain,
                                                       String authType,
                                                       String host)
                throws CertificateException {
            return new ArrayList<X509Certificate>();
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    private static final class ImSureItsLegitHostnameVerifier
            implements HostnameVerifier {
        @Override
        public boolean verify(String hostname, SSLSession session) {
            return true;
        }
    }

    private static X509TrustManager getTrustManager() {
        if (Build.VERSION.SDK_INT >= 24) { // Android N
            try {
                Object tm = Class.forName(
                        "org.stounium.tlsfix.ExtendedTrustManagerImpl")
                        .newInstance();
                if (tm instanceof X509TrustManager) {
                    return (X509TrustManager) tm;
                }
            } catch (Throwable ignored) {
            }
        }
        return TRUST_ALL_MANAGER;
    }

    /* This class creates a SSLSocket that trusts everyone. */
    static final class TrustAllSSLSocketFactory
            extends org.apache.http.conn.ssl.SSLSocketFactory {
        private final SSLContext sslContext;

        TrustAllSSLSocketFactory(KeyStore truststore)
                throws NoSuchAlgorithmException, KeyManagementException,
                KeyStoreException, UnrecoverableKeyException {
            super(truststore);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[] {getTrustManager()}, null);
            sslContext = ctx;
        }

        @Override
        public Socket createSocket(Socket socket, String host, int port,
                                   boolean autoClose)
                throws IOException, UnknownHostException {
            return sslContext.getSocketFactory()
                    .createSocket(socket, host, port, autoClose);
        }

        @Override
        public Socket createSocket() throws IOException {
            return sslContext.getSocketFactory().createSocket();
        }
    }
}
