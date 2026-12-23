// Java, file: terminal-emulator/src/main/java/com/termux/terminal/OsCompat.java
//
// Android 4.2.2 (API 17) port: android.system.Os/OsConstants/StructStat were added in API 21 and do
// not exist on API 17. Termux used them for stat/lstat/fstat, chmod, symlink, readlink, kill and
// sysconf. This class replaces every android.system.* usage with JNI wrappers in libtermux.so
// (terminal-emulator/src/main/jni/compat.c), which calls libc functions available since API 1 and
// is linked against API 17 bionic.

package com.termux.terminal;

import java.io.FileDescriptor;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;

public final class OsCompat {

    /** SIGKILL on Linux/ARM. */
    public static final int SIGKILL = 9;

    private static final Object LOCK = new Object();
    private static boolean sLibraryLoaded = false;
    private static String sLibraryLoadError = null;

    private OsCompat() { }

    private static void ensureLoaded() throws IOException {
        synchronized (LOCK) {
            if (sLibraryLoaded) return;
            if (sLibraryLoadError != null)
                throw new IOException("libtermux.so is not loaded: " + sLibraryLoadError);
            try {
                System.loadLibrary("termux");
                sLibraryLoaded = true;
            } catch (Throwable t) {
                sLibraryLoadError = t.toString();
                if (t instanceof Error) throw (Error) t;
                throw new IOException("Failed to load libtermux.so: " + t);
            }
        }
    }

    /** stat(2) or lstat(2). Returns a 13-element long array, see compat.c fill_stat(). */
    public static long[] stat(String path, boolean followLinks) throws IOException {
        ensureLoaded();
        return nativeStat(path, followLinks);
    }

    /** fstat(2) on a FileDescriptor. */
    public static long[] fstat(FileDescriptor fd) throws IOException {
        ensureLoaded();
        if (fd == null) throw new IOException("fstat failed: file descriptor is null");
        if (!fd.valid()) throw new IOException("fstat failed: file descriptor is not valid");
        return nativeFstat(getFd(fd));
    }

    public static void chmod(String path, int mode) throws IOException {
        ensureLoaded();
        nativeChmod(path, mode);
    }

    public static void symlink(String target, String link) throws IOException {
        ensureLoaded();
        nativeSymlink(target, link);
    }

    public static String readlink(String path) throws IOException {
        ensureLoaded();
        return nativeReadlink(path);
    }

    /**
     * Send a signal with kill(2). Returns 0 on success or the errno value on failure (never throws
     * for a failed kill, matching callers that only log failures).
     */
    public static int kill(int pid, int sig) {
        try {
            ensureLoaded();
            return nativeKill(pid, sig);
        } catch (Throwable t) {
            return -1;
        }
    }

    public static long sysconfPageSize() {
        try {
            ensureLoaded();
            return nativeSysconfPageSize();
        } catch (Throwable t) {
            return 4096;
        }
    }

    private static int getFd(FileDescriptor fd) throws IOException {
        try {
            Method m = FileDescriptor.class.getDeclaredMethod("getInt$");
            m.setAccessible(true);
            return (Integer) m.invoke(fd);
        } catch (Exception e) {
            try {
                Field f = FileDescriptor.class.getDeclaredField("descriptor");
                f.setAccessible(true);
                return f.getInt(fd);
            } catch (Exception e2) {
                throw new IOException("fstat failed: could not obtain fd: " + e2);
            }
        }
    }

    private static native long[] nativeStat(String path, boolean followLinks) throws IOException;
    private static native long[] nativeFstat(int fd) throws IOException;
    private static native void nativeChmod(String path, int mode) throws IOException;
    private static native void nativeSymlink(String target, String link) throws IOException;
    private static native String nativeReadlink(String path) throws IOException;
    private static native int nativeKill(int pid, int sig);
    private static native long nativeSysconfPageSize();

}
