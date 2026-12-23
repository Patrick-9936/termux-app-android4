// C, file: terminal-emulator/src/main/jni/compat.c, target: Android 4.2.2 (API 17)+ armeabi-v7a
//
// Android 4.2.2 (API 17) has no android.system.Os (added in API 21). Termux 0.118.3 uses
// Os.stat/lstat/fstat/chmod/symlink/readlink/kill/sysconf for bootstrap extraction, symlink
// creation, file type detection and process killing. These JNI wrappers implement the same
// operations directly on top of libc symbols present since API 1, linked against API 17 bionic
// because the module is built with APP_PLATFORM=android-17.
//
// All functions are static natives of com.termux.terminal.OsCompat (termux-shared module),
// packaged in libtermux.so.

#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define OS_COMPAT_CLASS "com/termux/terminal/OsCompat"

static void throw_io_exception(JNIEnv* env, const char* syscall_name, int err) {
    jclass ex = (*env)->FindClass(env, "java/io/IOException");
    if (ex == NULL) return;
    char msg[256];
    snprintf(msg, sizeof(msg), "%s failed: %s (errno=%d)", syscall_name, strerror(err), err);
    (*env)->ThrowNew(env, ex, msg);
    (*env)->DeleteLocalRef(env, ex);
}

static jlongArray new_stat_array(JNIEnv* env) {
    return (*env)->NewLongArray(env, 13);
}

static void fill_stat(JNIEnv* env, const struct stat* st, jlongArray out) {
    jlong values[13];
    memset(values, 0, sizeof(values));
    values[0] = (jlong) st->st_mode;
    values[1] = (jlong) st->st_ino;
    values[2] = (jlong) st->st_dev;
    values[3] = (jlong) st->st_rdev;
    values[4] = (jlong) st->st_nlink;
    values[5] = (jlong) st->st_uid;
    values[6] = (jlong) st->st_gid;
    values[7] = (jlong) st->st_size;
    values[8] = (jlong) st->st_blksize;
    values[9] = (jlong) st->st_blocks;
#if defined(__ANDROID_API__) && (__ANDROID_API__ < 21)
    values[10] = (jlong) st->st_atime;
    values[11] = (jlong) st->st_atime_nsec;
    values[12] = (jlong) st->st_mtime;
#else
    values[10] = (jlong) st->st_atim.tv_sec;
    values[11] = (jlong) st->st_atim.tv_nsec;
    values[12] = (jlong) st->st_mtim.tv_sec;
#endif
    // The array deliberately carries the fields FileAttributes actually consumes. mtime nsec and
    // ctime are not used by Termux (FileAttributes.loadFromStatArray), so 13 slots are enough:
    // [0]=mode [1]=ino [2]=dev [3]=rdev [4]=nlink [5]=uid [6]=gid [7]=size [8]=blksize
    // [9]=blocks [10]=atime_sec [11]=atime_nsec [12]=mtime_sec.
    (*env)->SetLongArrayRegion(env, out, 0, 13, values);
}

JNIEXPORT jlongArray JNICALL Java_com_termux_terminal_OsCompat_nativeStat(
        JNIEnv* env, jclass clazz, jstring path, jboolean follow_links) {
    (void) clazz;
    if (path == NULL) {
        throw_io_exception(env, "stat", EINVAL);
        return NULL;
    }
    const char* c_path = (*env)->GetStringUTFChars(env, path, NULL);
    if (c_path == NULL) {
        throw_io_exception(env, "stat", ENOMEM);
        return NULL;
    }
    struct stat st;
    int rc = follow_links ? stat(c_path, &st) : lstat(c_path, &st);
    int err = (rc == 0) ? 0 : errno;
    (*env)->ReleaseStringUTFChars(env, path, c_path);
    if (rc != 0) {
        throw_io_exception(env, follow_links ? "stat" : "lstat", err);
        return NULL;
    }
    jlongArray out = new_stat_array(env);
    if (out == NULL) return NULL;
    fill_stat(env, &st, out);
    return out;
}

JNIEXPORT jlongArray JNICALL Java_com_termux_terminal_OsCompat_nativeFstat(
        JNIEnv* env, jclass clazz, jint fd) {
    (void) clazz;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        throw_io_exception(env, "fstat", errno);
        return NULL;
    }
    jlongArray out = new_stat_array(env);
    if (out == NULL) return NULL;
    fill_stat(env, &st, out);
    return out;
}

JNIEXPORT void JNICALL Java_com_termux_terminal_OsCompat_nativeChmod(
        JNIEnv* env, jclass clazz, jstring path, jint mode) {
    (void) clazz;
    if (path == NULL) {
        throw_io_exception(env, "chmod", EINVAL);
        return;
    }
    const char* c_path = (*env)->GetStringUTFChars(env, path, NULL);
    if (c_path == NULL) {
        throw_io_exception(env, "chmod", ENOMEM);
        return;
    }
    int rc = chmod(c_path, (mode_t) mode);
    int err = (rc == 0) ? 0 : errno;
    (*env)->ReleaseStringUTFChars(env, path, c_path);
    if (rc != 0) throw_io_exception(env, "chmod", err);
}

JNIEXPORT void JNICALL Java_com_termux_terminal_OsCompat_nativeSymlink(
        JNIEnv* env, jclass clazz, jstring target, jstring link) {
    (void) clazz;
    if (target == NULL || link == NULL) {
        throw_io_exception(env, "symlink", EINVAL);
        return;
    }
    const char* c_target = (*env)->GetStringUTFChars(env, target, NULL);
    const char* c_link = (*env)->GetStringUTFChars(env, link, NULL);
    if (c_target == NULL || c_link == NULL) {
        if (c_target != NULL) (*env)->ReleaseStringUTFChars(env, target, c_target);
        if (c_link != NULL) (*env)->ReleaseStringUTFChars(env, link, c_link);
        throw_io_exception(env, "symlink", ENOMEM);
        return;
    }
    int rc = symlink(c_target, c_link);
    int err = (rc == 0) ? 0 : errno;
    (*env)->ReleaseStringUTFChars(env, target, c_target);
    (*env)->ReleaseStringUTFChars(env, link, c_link);
    if (rc != 0) throw_io_exception(env, "symlink", err);
}

JNIEXPORT jstring JNICALL Java_com_termux_terminal_OsCompat_nativeReadlink(
        JNIEnv* env, jclass clazz, jstring path) {
    (void) clazz;
    if (path == NULL) {
        throw_io_exception(env, "readlink", EINVAL);
        return NULL;
    }
    const char* c_path = (*env)->GetStringUTFChars(env, path, NULL);
    if (c_path == NULL) {
        throw_io_exception(env, "readlink", ENOMEM);
        return NULL;
    }
    char buffer[4096];
    ssize_t len = readlink(c_path, buffer, sizeof(buffer) - 1);
    int err = (len >= 0) ? 0 : errno;
    (*env)->ReleaseStringUTFChars(env, path, c_path);
    if (len < 0) {
        throw_io_exception(env, "readlink", err);
        return NULL;
    }
    buffer[len] = '\0';
    return (*env)->NewStringUTF(env, buffer);
}

JNIEXPORT jint JNICALL Java_com_termux_terminal_OsCompat_nativeKill(
        JNIEnv* env, jclass clazz, jint pid, jint sig) {
    (void) env;
    (void) clazz;
    if (kill((pid_t) pid, sig) == 0) return 0;
    return (jint) errno;
}

JNIEXPORT jlong JNICALL Java_com_termux_terminal_OsCompat_nativeSysconfPageSize(
        JNIEnv* env, jclass clazz) {
    (void) env;
    (void) clazz;
    long value = sysconf(_SC_PAGESIZE);
    return (jlong) value;
}
