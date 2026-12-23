#include <jni.h>

extern jbyte blob[];
extern int blob_size;

JNIEXPORT jbyteArray JNICALL Java_com_termux_app_TermuxInstaller_getZip(JNIEnv *env, __attribute__((__unused__)) jobject This)
{
    jbyteArray ret = (*env)->NewByteArray(env, blob_size);
    // Android 4.2.2 port: largeHeap gives headroom for the ~13 MB bootstrap byte[]; never pass a
    // null array to SetByteArrayRegion if the allocation failed.
    if (ret == NULL) return NULL;
    (*env)->SetByteArrayRegion(env, ret, 0, blob_size, blob);
    return ret;
}
