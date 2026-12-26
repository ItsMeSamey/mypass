#include <jni.h>
#include "mypass_local_v2.h"

#define JNI_METHOD(name) Java_org_mypass_core_LocalV2_##name
#define INVALID_BUFFER INT32_MIN
#define ID_BYTES 16

typedef struct {
    uint8_t *ptr;
    size_t len;
} span;

static int buffer(JNIEnv *env, jobject obj, int writable, int id, span *out) {
    if (!obj) return 0;
    jlong len = (*env)->GetDirectBufferCapacity(env, obj);
    if ((*env)->ExceptionCheck(env) || len <= 0 || len > INT32_MAX ||
        (id && len != ID_BYTES)) return 0;
    if (writable) {
        jclass cls = (*env)->GetObjectClass(env, obj);
        if (!cls) return 0;
        jmethodID method = (*env)->GetMethodID(env, cls, "isReadOnly", "()Z");
        if (!method) return 0;
        jboolean ro = (*env)->CallBooleanMethod(env, obj, method);
        if ((*env)->ExceptionCheck(env) || ro) return 0;
    }
    out->ptr = (*env)->GetDirectBufferAddress(env, obj);
    out->len = (size_t)len;
    return !(*env)->ExceptionCheck(env) && out->ptr != NULL;
}

static int overlap(span a, span b) {
    uintptr_t x = (uintptr_t)a.ptr, y = (uintptr_t)b.ptr;
    return x <= y ? y - x < a.len : x - y < b.len;
}

JNIEXPORT jint JNICALL JNI_METHOD(open)(JNIEnv *env, jclass cls, jobject path,
                                         jobject client, jobject session) {
    (void)cls;
    span p, c, s;
    if (!buffer(env, path, 0, 0, &p) || !buffer(env, client, 1, 1, &c) ||
        !buffer(env, session, 1, 1, &s) || overlap(p, c) || overlap(p, s) ||
        overlap(c, s)) return INVALID_BUFFER;
    return mypass_local_v2_open(p.ptr, p.len, c.ptr, s.ptr);
}

JNIEXPORT jint JNICALL JNI_METHOD(submit)(JNIEnv *env, jclass cls, jobject client, jobject request) {
    (void)cls;
    span c, r;
    if (!buffer(env, client, 0, 1, &c) || !buffer(env, request, 0, 0, &r) ||
        overlap(c, r)) return INVALID_BUFFER;
    return mypass_local_v2_submit(c.ptr, r.ptr, r.len);
}

JNIEXPORT jint JNICALL JNI_METHOD(cancel)(JNIEnv *env, jclass cls, jobject client,
                                          jobject expectedSession, jobject admission) {
    (void)cls;
    span c, s, a;
    if (!buffer(env, client, 0, 1, &c) || !buffer(env, expectedSession, 0, 1, &s) ||
        !buffer(env, admission, 0, 1, &a) || overlap(c, s) || overlap(c, a) ||
        overlap(s, a)) return INVALID_BUFFER;
    return mypass_local_v2_cancel(c.ptr, s.ptr, a.ptr);
}

JNIEXPORT jlong JNICALL JNI_METHOD(poll)(JNIEnv *env, jclass cls, jobject client,
                                         jobject expectedSession, jobject admission, jobject replyId) {
    (void)cls;
    span c, s, a, r;
    size_t len = 0;
    if (!buffer(env, client, 0, 1, &c) || !buffer(env, expectedSession, 0, 1, &s) ||
        !buffer(env, admission, 0, 1, &a) || !buffer(env, replyId, 1, 1, &r) ||
        overlap(c, s) || overlap(c, a) || overlap(c, r) || overlap(s, a) ||
        overlap(s, r) || overlap(a, r)) return INVALID_BUFFER;
    int32_t status = mypass_local_v2_poll(c.ptr, s.ptr, a.ptr, r.ptr, &len);
    if (status == 1) return INT64_MIN;
    if (status != 0) return status < 0 ? status : INVALID_BUFFER;
    if (len > INT32_MAX) {
        (void)mypass_local_v2_reply_free(r.ptr);
        return INVALID_BUFFER;
    }
    return (jlong)len;
}

JNIEXPORT jint JNICALL JNI_METHOD(replyCopy)(JNIEnv *env, jclass cls, jobject replyId, jobject out) {
    (void)cls;
    span r, o;
    if (!buffer(env, replyId, 0, 1, &r) || !buffer(env, out, 1, 0, &o) ||
        overlap(r, o)) return INVALID_BUFFER;
    return mypass_local_v2_reply_copy(r.ptr, o.ptr, o.len);
}

JNIEXPORT jint JNICALL JNI_METHOD(replyFree)(JNIEnv *env, jclass cls, jobject replyId) {
    (void)cls;
    span r;
    if (!buffer(env, replyId, 0, 1, &r)) return INVALID_BUFFER;
    return mypass_local_v2_reply_free(r.ptr);
}

JNIEXPORT jint JNICALL JNI_METHOD(lockExact)(JNIEnv *env, jclass cls, jobject client,
                                             jobject session, jobject outLocked) {
    (void)cls;
    span c, s, o;
    if (!buffer(env, client, 0, 1, &c) || !buffer(env, session, 0, 1, &s) ||
        !buffer(env, outLocked, 1, 1, &o) || overlap(c, s) || overlap(c, o) ||
        overlap(s, o)) return INVALID_BUFFER;
    return mypass_local_v2_lock_exact(c.ptr, s.ptr, o.ptr);
}

JNIEXPORT jint JNICALL JNI_METHOD(closeJoin)(JNIEnv *env, jclass cls, jobject client) {
    (void)cls;
    span c;
    if (!buffer(env, client, 0, 1, &c)) return INVALID_BUFFER;
    return mypass_local_v2_close_join(c.ptr);
}

JNIEXPORT jlong JNICALL JNI_METHOD(nowMs)(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return (jlong)mypass_local_v2_now_ms();
}
