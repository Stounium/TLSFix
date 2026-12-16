package org.stounium.tlsfix;

import android.os.Build;
import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.IXposedHookZygoteInit;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * Xposed entry point.
 *
 * initZygote(): enables TLS 1.1/1.2 in the platform Conscrypt (Android 4.4) sockets/engines.
 * handleLoadPackage(): additionally loads the bundled standalone Conscrypt 2.6-alpha2
 * (BoringSSL) into each app process, so TLS 1.2 and TLS 1.3 work with modern cipher suites.
 */
public class TlsFixHook implements IXposedHookZygoteInit, IXposedHookLoadPackage {
    static final String OWN_PACKAGE = "org.stounium.tlsfix";

    private static volatile String modulePath;

    @Override
    public void initZygote(StartupParam startupParam) throws Throwable {
        if (startupParam != null) {
            modulePath = startupParam.modulePath;
        }
        try {
            PlatformTls.enable();
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: PlatformTls.enable failed");
            XposedBridge.log(t);
        }
    }

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (lpparam == null || lpparam.packageName == null) {
            return;
        }
        // Android 4.4 / 4.4W only.
        if (Build.VERSION.SDK_INT < 19 || Build.VERSION.SDK_INT >= 21) {
            return;
        }
        // Never touch system_server or the module itself.
        if ("android".equals(lpparam.packageName) || OWN_PACKAGE.equals(lpparam.packageName)) {
            return;
        }
        // JustTrustMe-compatible certificate/pinning bypass. Installed independently so it
        // keeps working even if the bundled Conscrypt cannot be loaded.
        try {
            JustTrustMeHooks.install(lpparam);
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: JTM hooks failed for " + lpparam.packageName);
            XposedBridge.log(t);
        }
        try {
            if (ConscryptSupport.install(lpparam)) {
                SslHook.install();
            }
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: handleLoadPackage failed for " + lpparam.packageName);
            XposedBridge.log(t);
        }
    }

    static String getModulePath() {
        String p = modulePath;
        if (p != null && p.length() > 0) {
            return p;
        }
        try {
            java.security.CodeSource cs = TlsFixHook.class.getProtectionDomain().getCodeSource();
            if (cs != null && cs.getLocation() != null) {
                String loc = cs.getLocation().getPath();
                if (loc != null) {
                    if (loc.startsWith("file:")) {
                        loc = loc.substring(5);
                    }
                    if (loc.length() > 0) {
                        modulePath = loc;
                        return loc;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        // Last resort: inspect the DexPathList of the module class loader (Dalvik 4.4).
        try {
            ClassLoader cl = TlsFixHook.class.getClassLoader();
            java.lang.reflect.Field pathListField = cl.getClass().getDeclaredField("pathList");
            pathListField.setAccessible(true);
            Object pathList = pathListField.get(cl);
            java.lang.reflect.Field elementsField = pathList.getClass().getDeclaredField("dexElements");
            elementsField.setAccessible(true);
            Object[] elements = (Object[]) elementsField.get(pathList);
            if (elements != null && elements.length > 0) {
                Object element = elements[0];
                java.lang.reflect.Field fileField = element.getClass().getDeclaredField("file");
                fileField.setAccessible(true);
                Object file = fileField.get(element);
                if (file != null) {
                    String loc = file.toString();
                    modulePath = loc;
                    return loc;
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }
}
