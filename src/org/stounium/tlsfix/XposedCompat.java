package org.stounium.tlsfix;

import java.lang.reflect.Field;

import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * Small compatibility layer for Xposed API differences between the old KitKat
 * framework (API 54) and newer frameworks (API 82+).
 */
final class XposedCompat {
    private XposedCompat() {
    }

    /** Same as XposedHelpers.findClassIfExists(), which is not present in API 54. */
    static Class<?> findClassOrNull(String name) {
        try {
            return XposedHelpers.findClass(name, null);
        } catch (Throwable ignored) {
            return null;
        }
    }

    /**
     * The boot class loader. XposedBridge.BOOTCLASSLOADER exists in both old and new
     * frameworks, but it is accessed reflectively so the module also compiles and runs
     * if a framework build does not expose the field.
     */
    static ClassLoader bootClassLoader() {
        try {
            Field f = XposedBridge.class.getField("BOOTCLASSLOADER");
            Object value = f.get(null);
            if (value instanceof ClassLoader) {
                return (ClassLoader) value;
            }
        } catch (Throwable ignored) {
        }
        try {
            ClassLoader system = ClassLoader.getSystemClassLoader();
            return (system != null) ? system.getParent() : null;
        } catch (Throwable ignored) {
            return null;
        }
    }
}
