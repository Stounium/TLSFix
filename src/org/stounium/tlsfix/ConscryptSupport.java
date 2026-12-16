package org.stounium.tlsfix;

import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.util.Base64;
import dalvik.system.DexClassLoader;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Method;
import java.security.KeyStore;
import java.security.Provider;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Enumeration;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

/**
 * Loads the bundled standalone Conscrypt 2.6-alpha2 (BoringSSL) into the current app process.
 *
 * The classes are shipped as a separate dex jar (assets/conscrypt.jar) and loaded through a
 * private DexClassLoader whose native library directory contains libtlsfixjni_1_0.so.
 * The JNI library name is custom, so it cannot clash with an app that bundles its own
 * libconscrypt_jni.so (Android 4.4's linker deduplicates libraries by basename).
 */
final class ConscryptSupport {
    private static final Object LOCK = new Object();

    private static final String DATA_DIR = "tlsfix";
    private static final String JNI_NAME = "tlsfixjni_1_0";
    private static final String JNI_FILE = "lib" + JNI_NAME + ".so";

    private static boolean ready;
    private static boolean failed;
    private static Provider provider;
    private static ClassLoader conscryptLoader;
    private static TrustManager trustManager;
    private static SSLContext defaultContext;
    private static SSLSocketFactory socketFactory;
    private static SSLServerSocketFactory serverSocketFactory;

    private ConscryptSupport() {
    }

    static boolean isReady() {
        return ready;
    }

    static TrustManager getTrustManager() {
        return trustManager;
    }

    static SSLContext getDefaultContext() {
        return defaultContext;
    }

    static SSLSocketFactory getSocketFactory() {
        return socketFactory;
    }

    static SSLServerSocketFactory getServerSocketFactory() {
        return serverSocketFactory;
    }

    /** True for SSLContext instances backed by the Conscrypt provider loaded by this module. */
    static boolean isOurContext(SSLContext ctx) {
        if (ctx == null) {
            return false;
        }
        try {
            Provider p = ctx.getProvider();
            if (p == provider) {
                return true;
            }
            ClassLoader cl = (p != null) ? p.getClass().getClassLoader() : null;
            return cl != null && cl == conscryptLoader;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean isTlsProtocol(String protocol) {
        if (protocol == null) {
            return false;
        }
        return protocol.equalsIgnoreCase("SSL")
                || protocol.equalsIgnoreCase("TLS")
                || protocol.equalsIgnoreCase("TLSv1")
                || protocol.equalsIgnoreCase("TLSv1.1")
                || protocol.equalsIgnoreCase("TLSv1.2")
                || protocol.equalsIgnoreCase("TLSv1.3");
    }

    /** Only the stock platform providers are redirected. App-bundled providers are left alone. */
    static boolean isPlatformProvider(String name) {
        if (name == null) {
            return false;
        }
        return name.equals("AndroidOpenSSL") || name.equals("AndroidSSL");
    }

    /**
     * A fresh, uninitialized Conscrypt SSLContext for the requested protocol
     * (the caller must call init()). Falls back to the generic "TLS" context if the
     * exact protocol name is not registered by the bundled Conscrypt.
     */
    static SSLContext newContext(String protocol) {
        Provider p = provider;
        if (p == null) {
            return null;
        }
        String proto = (protocol == null || protocol.length() == 0) ? "TLS" : protocol;
        try {
            return SSLContext.getInstance(proto, p);
        } catch (Throwable exactFailed) {
            try {
                return SSLContext.getInstance("TLS", p);
            } catch (Throwable t) {
                XposedBridge.log("TlsFix: SSLContext.getInstance(" + proto + ") failed");
                XposedBridge.log(t);
                return null;
            }
        }
    }

    static boolean install(XC_LoadPackage.LoadPackageParam lpparam) {
        synchronized (LOCK) {
            if (ready) {
                return true;
            }
            if (failed) {
                return false;
            }
            try {
                String abi = selectAbi();
                if (abi == null) {
                    fail(lpparam, "no supported ABI (CPU_ABI=" + Build.CPU_ABI + ")");
                    return false;
                }
                if (abi.startsWith("armeabi") && !hasNeon()) {
                    fail(lpparam, "ARM CPU without NEON");
                    return false;
                }

                ApplicationInfo ai = lpparam.appInfo;
                String dataDir = (ai != null && ai.dataDir != null)
                        ? ai.dataDir
                        : "/data/data/" + lpparam.packageName;
                File base = new File(dataDir, DATA_DIR);
                File odex = new File(base, "odex");
                ensureDir(base);
                ensureDir(odex);

                File jar = new File(base, "conscrypt.jar");
                File lib = new File(base, JNI_FILE);
                cleanupStaleLibs(base);

                ZipFile zip = openModuleZip();
                try {
                    String stamp = moduleStamp();
                    File stampFile = new File(base, ".stamp");
                    boolean fresh = stamp != null && stamp.equals(readText(stampFile));
                    boolean changedJar = false;
                    if (!fresh || !isNonEmptyFile(jar) || !isNonEmptyFile(lib)) {
                        changedJar = extract(zip, "assets/conscrypt.jar", jar);
                        extract(zip, "lib/" + abi + "/" + JNI_FILE, lib);
                        if (stamp != null) {
                            writeText(stampFile, stamp);
                        }
                    }
                    // A stale odex cache would keep running the previous Conscrypt build.
                    if (!fresh || changedJar) {
                        clearDir(odex);
                    }
                } finally {
                    closeQuietly(zip);
                }

                makeExecutable(lib);
                checkElf(lib, abi);

                ClassLoader parent = XposedCompat.bootClassLoader();
                DexClassLoader loader = new DexClassLoader(
                        jar.getAbsolutePath(), odex.getAbsolutePath(),
                        base.getAbsolutePath(), parent);

                Class<?> conscryptClass = Class.forName("org.conscrypt.Conscrypt", true, loader);
                Object builder = conscryptClass.getMethod("newProviderBuilder").invoke(null);
                Class<?> builderClass = builder.getClass();
                Method setName = builderClass.getMethod("setName", String.class);
                Method deprecated = builderClass.getMethod("isTlsV1Deprecated", boolean.class);
                Method enabled = builderClass.getMethod("isTlsV1Enabled", boolean.class);
                builder = setName.invoke(builder, "TlsFixConscrypt");
                builder = deprecated.invoke(builder, Boolean.FALSE);
                builder = enabled.invoke(builder, Boolean.TRUE);
                Provider p = (Provider) builderClass.getMethod("build").invoke(builder);

                SSLContext ctx = SSLContext.getInstance("TLS", p);
                TrustManager tm = buildTrustManager();
                if (tm != null) {
                    ctx.init(null, new TrustManager[] {tm}, null);
                } else {
                    ctx.init(null, null, null);
                }

                SSLSocketFactory sf = ctx.getSocketFactory();
                SSLServerSocketFactory ssf = ctx.getServerSocketFactory();

                provider = p;
                conscryptLoader = loader;
                trustManager = tm;
                defaultContext = ctx;
                socketFactory = sf;
                serverSocketFactory = ssf;
                SSLContext.setDefault(ctx);
                ready = true;

                XposedBridge.log("TlsFix: Conscrypt " + safeVersion(conscryptClass)
                        + " active in " + lpparam.packageName);
                return true;
            } catch (Throwable t) {
                failed = true;
                XposedBridge.log("TlsFix: Conscrypt init failed in " + lpparam.packageName);
                XposedBridge.log(t);
                return false;
            }
        }
    }

    private static String safeVersion(Class<?> conscryptClass) {
        try {
            Object v = conscryptClass.getMethod("version").invoke(null);
            Class<?> vc = v.getClass();
            int major = ((Integer) vc.getMethod("major").invoke(v)).intValue();
            int minor = ((Integer) vc.getMethod("minor").invoke(v)).intValue();
            int patch = ((Integer) vc.getMethod("patch").invoke(v)).intValue();
            return major + "." + minor + "." + patch;
        } catch (Throwable ignored) {
            return "2.6.0";
        }
    }

    private static void fail(XC_LoadPackage.LoadPackageParam lpparam, String why) {
        XposedBridge.log("TlsFix: Conscrypt disabled in " + lpparam.packageName + ": " + why);
    }

    private static boolean isNonEmptyFile(File f) {
        return f.isFile() && f.length() > 0;
    }

    private static void ensureDir(File dir) throws IOException {
        if (dir.isDirectory()) {
            return;
        }
        if (!dir.mkdirs() && !dir.isDirectory()) {
            throw new IOException("cannot create directory " + dir);
        }
    }

    private static ZipFile openModuleZip() {
        String path = TlsFixHook.getModulePath();
        if (path == null || path.length() == 0) {
            return null;
        }
        try {
            File f = new File(path);
            if (f.isFile()) {
                return new ZipFile(f);
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static String moduleStamp() {
        String path = TlsFixHook.getModulePath();
        if (path == null) {
            return null;
        }
        try {
            File f = new File(path);
            return path + ":" + f.length() + ":" + f.lastModified();
        } catch (Throwable ignored) {
            return null;
        }
    }

    /**
     * Extracts one entry from the module APK. If the APK cannot be opened, falls back to
     * ClassLoader.getResourceAsStream(), which also reads entries from the module APK.
     * Returns true if the destination was (re)written.
     */
    private static boolean extract(ZipFile zip, String name, File dest) throws IOException {
        ZipEntry entry = (zip != null) ? zip.getEntry(name) : null;
        if (entry != null) {
            long size = entry.getSize();
            long crc = entry.getCrc();
            if (dest.isFile() && size > 0 && dest.length() == size
                    && crc >= 0 && crc == crc32(dest)) {
                return false;
            }
        } else if (dest.isFile() && dest.length() > 0) {
            return false;
        }

        InputStream in = null;
        try {
            if (entry != null) {
                in = zip.getInputStream(entry);
            } else {
                ClassLoader cl = TlsFixHook.class.getClassLoader();
                in = (cl != null) ? cl.getResourceAsStream(name) : null;
                if (in == null) {
                    throw new IOException("module resource not found: " + name);
                }
            }

            File parent = dest.getParentFile();
            if (parent != null) {
                ensureDir(parent);
            }
            File tmp = new File(parent, dest.getName() + ".tmp." + android.os.Process.myPid());
            FileOutputStream out = new FileOutputStream(tmp);
            try {
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                }
                out.flush();
                try {
                    out.getFD().sync();
                } catch (Throwable ignored) {
                }
            } finally {
                try {
                    out.close();
                } catch (Throwable ignored) {
                }
            }

            if (!tmp.renameTo(dest)) {
                tmp.delete();
                if (!dest.isFile() || dest.length() == 0) {
                    throw new IOException("cannot rename " + tmp + " to " + dest);
                }
            } else {
                makeExecutable(dest);
            }
            return true;
        } finally {
            closeQuietly(in);
        }
    }

    private static long crc32(File f) {
        InputStream in = null;
        try {
            in = new FileInputStream(f);
            CRC32 crc = new CRC32();
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) != -1) {
                crc.update(buf, 0, n);
            }
            return crc.getValue();
        } catch (Throwable ignored) {
            return -1;
        } finally {
            closeQuietly(in);
        }
    }

    private static void cleanupStaleLibs(File base) {
        File[] files = base.listFiles();
        if (files == null) {
            return;
        }
        for (int i = 0; i < files.length; i++) {
            String n = files[i].getName();
            if (files[i].isFile() && n.startsWith("lib") && n.endsWith(".so")
                    && !n.equals(JNI_FILE)) {
                files[i].delete();
            }
        }
    }

    private static void clearDir(File dir) {
        File[] files = dir.listFiles();
        if (files == null) {
            return;
        }
        for (int i = 0; i < files.length; i++) {
            if (files[i].isDirectory()) {
                clearDir(files[i]);
            }
            files[i].delete();
        }
    }

    private static void makeExecutable(File f) {
        try {
            f.setReadable(true, true);
            f.setExecutable(true, true);
        } catch (Throwable ignored) {
        }
    }

    private static String selectAbi() {
        String abi = Build.CPU_ABI;
        String abi2 = Build.CPU_ABI2;
        if (isX86(abi) || isX86(abi2)) {
            return "x86";
        }
        if (isArm(abi) || isArm(abi2)) {
            return "armeabi-v7a";
        }
        return null;
    }

    private static boolean isX86(String abi) {
        return "x86".equals(abi);
    }

    private static boolean isArm(String abi) {
        return abi != null && abi.startsWith("armeabi");
    }

    /**
     * The Conscrypt AAR's armeabi-v7a library is built with NEON as its baseline; loading it
     * on a CPU without NEON would kill the process with SIGILL before Java can fall back.
     */
    private static boolean hasNeon() {
        try {
            DataInputStream in = new DataInputStream(new FileInputStream("/proc/self/auxv"));
            try {
                while (true) {
                    int type = Integer.reverseBytes(in.readInt());
                    int value = Integer.reverseBytes(in.readInt());
                    if (type == 0) {
                        break;
                    }
                    if (type == 16) { // AT_HWCAP
                        return (value & (1 << 12)) != 0; // HWCAP_NEON
                    }
                }
            } finally {
                in.close();
            }
        } catch (Throwable ignored) {
        }
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new FileReader("/proc/cpuinfo"));
            String line;
            while ((line = reader.readLine()) != null) {
                String lower = line.toLowerCase();
                if (lower.startsWith("features") && lower.indexOf("neon") >= 0) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        } finally {
            closeQuietly(reader);
        }
        return false;
    }

    private static void checkElf(File f, String abi) throws IOException {
        byte[] header = new byte[20];
        DataInputStream in = new DataInputStream(new FileInputStream(f));
        try {
            in.readFully(header);
        } catch (EOFException e) {
            throw new IOException("truncated ELF: " + f);
        } finally {
            in.close();
        }
        if (header[0] != 0x7f || header[1] != 'E' || header[2] != 'L' || header[3] != 'F') {
            throw new IOException("not an ELF file: " + f);
        }
        if (header[4] != 1 || header[5] != 1) {
            throw new IOException("not a 32-bit little-endian ELF: " + f);
        }
        int machine = (header[18] & 0xff) | ((header[19] & 0xff) << 8);
        int wanted = "x86".equals(abi) ? 3 : 40; // EM_386 / EM_ARM
        if (machine != wanted) {
            throw new IOException("ELF machine " + machine + " != " + wanted + ": " + f);
        }
    }

    /**
     * Trust store: the bundled current Mozilla roots plus the device's AndroidCAStore.
     * The stock 2013 CA store lacks roots such as ISRG Root X1, so without this many
     * modern TLS 1.2/1.3 sites cannot be validated.
     */
    private static TrustManager buildTrustManager() {
        if (JustTrustMeHooks.TRUST_ALL) {
            XposedBridge.log("TlsFix: JTM trust-all active (certificate verification bypassed)");
            return JustTrustMeHooks.TRUST_ALL_MANAGER;
        }
        InputStream in = null;
        ZipFile zip = null;
        try {
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            CertificateFactory cf = CertificateFactory.getInstance("X.509");

            int bundleCount = 0;
            ClassLoader cl = TlsFixHook.class.getClassLoader();
            in = (cl != null) ? cl.getResourceAsStream("assets/cacerts.pem") : null;
            if (in == null) {
                String path = TlsFixHook.getModulePath();
                if (path != null) {
                    zip = new ZipFile(path);
                    ZipEntry e = zip.getEntry("assets/cacerts.pem");
                    if (e != null) {
                        in = zip.getInputStream(e);
                    }
                }
            }
            if (in != null) {
                try {
                    bundleCount = loadPemCertificates(in, cf, ks, "bundle-");
                } finally {
                    closeQuietly(in);
                    in = null;
                }
            }
            if (bundleCount == 0) {
                XposedBridge.log("TlsFix: bundled CA store is unavailable");
            }

            // Add the system/user roots too. Duplicates are harmless.
            int systemCount = 0;
            try {
                KeyStore sys = KeyStore.getInstance("AndroidCAStore");
                sys.load(null, null);
                Enumeration<String> aliases = sys.aliases();
                while (aliases.hasMoreElements()) {
                    String alias = aliases.nextElement();
                    try {
                        Certificate c = sys.getCertificate(alias);
                        if (c instanceof X509Certificate) {
                            ks.setCertificateEntry("system-" + alias, c);
                            systemCount++;
                        }
                    } catch (Throwable ignored) {
                    }
                }
            } catch (Throwable ignored) {
            }

            TrustManagerFactory tmf = TrustManagerFactory.getInstance(
                    TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ks);
            TrustManager[] managers = tmf.getTrustManagers();
            for (TrustManager tm : managers) {
                if (tm instanceof javax.net.ssl.X509TrustManager) {
                    XposedBridge.log("TlsFix: trust store " + bundleCount + " bundled + "
                            + systemCount + " system roots");
                    return tm;
                }
            }
        } catch (Throwable t) {
            XposedBridge.log("TlsFix: custom trust manager failed, using platform default");
            XposedBridge.log(t);
        } finally {
            closeQuietly(in);
            closeQuietly(zip);
        }
        return null;
    }

    /**
     * Android 4.4's CertificateFactory.generateCertificates() mishandles a long
     * concatenated PEM bundle in some builds. Parse the PEM blocks ourselves.
     */
    private static int loadPemCertificates(InputStream in, CertificateFactory cf,
                                           KeyStore ks, String prefix) throws Exception {
        BufferedReader reader = new BufferedReader(new InputStreamReader(in, "US-ASCII"));
        StringBuilder pem = null;
        int added = 0;
        int failed = 0;
        String line;
        while ((line = reader.readLine()) != null) {
            if (line.startsWith("-----BEGIN CERTIFICATE-----")) {
                pem = new StringBuilder();
            } else if (line.startsWith("-----END CERTIFICATE-----")) {
                if (pem != null) {
                    try {
                        byte[] der = Base64.decode(pem.toString(), Base64.DEFAULT);
                        Certificate c = cf.generateCertificate(new ByteArrayInputStream(der));
                        ks.setCertificateEntry(prefix + added, c);
                        added++;
                    } catch (Throwable ignored) {
                        failed++;
                    }
                    pem = null;
                }
            } else if (pem != null) {
                pem.append(line.trim());
            }
        }
        if (failed > 0) {
            XposedBridge.log("TlsFix: skipped " + failed + " invalid bundled certificates");
        }
        return added;
    }

    private static String readText(File f) {
        if (!f.isFile()) {
            return null;
        }
        FileInputStream in = null;
        try {
            in = new FileInputStream(f);
            byte[] buf = new byte[(int) Math.min(f.length(), 4096)];
            int n = in.read(buf);
            if (n <= 0) {
                return null;
            }
            return new String(buf, 0, n, "UTF-8");
        } catch (Throwable ignored) {
            return null;
        } finally {
            closeQuietly(in);
        }
    }

    private static void writeText(File f, String text) {
        FileOutputStream out = null;
        try {
            out = new FileOutputStream(f);
            out.write(text.getBytes("UTF-8"));
            out.flush();
        } catch (Throwable ignored) {
        } finally {
            closeQuietly(out);
        }
    }

    private static void closeQuietly(java.io.Closeable c) {
        if (c != null) {
            try {
                c.close();
            } catch (Throwable ignored) {
            }
        }
    }
}
