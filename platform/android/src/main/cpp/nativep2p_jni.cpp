#include <jni.h>

#include "nativep2p/nativep2p.h"
#include <cstdint>
#include <cstring>
#include <string>

namespace {

struct ListenerCtx {
    JavaVM *vm = nullptr;
    jobject listener = nullptr; // global ref
    // Cached method IDs (initialized on the first callback; session callbacks
    // are serialized on the engine worker thread).
    jmethodID on_state = nullptr;
    jmethodID on_datagram = nullptr;
    jmethodID on_stream_data = nullptr;
    jmethodID on_stream_eof = nullptr;
    jmethodID on_path = nullptr;
    jmethodID on_error = nullptr;
    jmethodID on_error_code = nullptr; // optional (fallback: on_error)
    jmethodID confirm_pairing = nullptr;
    bool initialized = false;
};

struct Holder {
    np2p_engine_t *engine = nullptr;
    ListenerCtx *ctx = nullptr;
};

// Thread-local JVM attachment so native worker threads attach once and detach
// on thread exit instead of attaching/detaching on every callback.
struct ThreadJvmAttachment {
    JavaVM *vm = nullptr;
    JNIEnv *env = nullptr;
    bool attached_by_us = false;
    JNIEnv *get(JavaVM *java_vm) {
        if (!java_vm)
            return nullptr;
        if (env && vm == java_vm)
            return env;
        JNIEnv *cur = nullptr;
        if (java_vm->GetEnv(reinterpret_cast<void **>(&cur), JNI_VERSION_1_6) == JNI_OK)
            return cur;
#if defined(__ANDROID__)
        if (java_vm->AttachCurrentThread(&cur, nullptr) == JNI_OK) {
#else
        void *void_env = nullptr;
        if (java_vm->AttachCurrentThread(&void_env, nullptr) == JNI_OK) {
            cur = reinterpret_cast<JNIEnv *>(void_env);
#endif
            vm = java_vm;
            env = cur;
            attached_by_us = true;
            return cur;
        }
        return nullptr;
    }
    ~ThreadJvmAttachment() {
        if (attached_by_us && vm)
            vm->DetachCurrentThread();
    }
};

struct EnvGuard {
    JNIEnv *env = nullptr;
    explicit EnvGuard(JavaVM *java_vm) {
        thread_local ThreadJvmAttachment attachment;
        env = attachment.get(java_vm);
    }
};

bool ensure_methods(JNIEnv *env, ListenerCtx *ctx) {
    if (!ctx->initialized) {
        jclass cls = env->GetObjectClass(ctx->listener);
        if (!cls)
            return false;
        ctx->on_state = env->GetMethodID(cls, "onState", "(Ljava/lang/String;)V");
        ctx->on_datagram = env->GetMethodID(cls, "onDatagram", "([B)V");
        ctx->on_stream_data = env->GetMethodID(cls, "onStreamData", "(I[B)V");
        ctx->on_stream_eof = env->GetMethodID(cls, "onStreamEof", "(I)V");
        ctx->on_path = env->GetMethodID(cls, "onPath", "(Ljava/lang/String;)V");
        ctx->on_error = env->GetMethodID(cls, "onError", "(Ljava/lang/String;)V");
        ctx->on_error_code = env->GetMethodID(cls, "onErrorCode", "(ILjava/lang/String;)V");
        if (env->ExceptionCheck())
            env->ExceptionClear(); // optional: older listeners fall back to onError
        ctx->confirm_pairing = env->GetMethodID(cls, "confirmPairing", "(Ljava/lang/String;)Z");
        ctx->initialized = ctx->on_state && ctx->on_datagram && ctx->on_stream_data && ctx->on_stream_eof &&
                           ctx->on_path && ctx->on_error && ctx->confirm_pairing;
        env->DeleteLocalRef(cls);
        if (!ctx->initialized && env->ExceptionCheck())
            env->ExceptionClear();
    }
    return ctx->initialized;
}

jbyteArray to_byte_array(JNIEnv *env, const std::uint8_t *data, std::size_t len) {
    jbyteArray out = env->NewByteArray(static_cast<jsize>(len));
    if (out && len > 0)
        env->SetByteArrayRegion(out, 0, static_cast<jsize>(len), reinterpret_cast<const jbyte *>(data));
    return out;
}

void jni_on_state(void *user, const char *state) {
    auto *ctx = static_cast<ListenerCtx *>(user);
    EnvGuard guard(ctx->vm);
    if (!guard.env || !ensure_methods(guard.env, ctx))
        return;
    jstring text = guard.env->NewStringUTF(state);
    guard.env->CallVoidMethod(ctx->listener, ctx->on_state, text);
    guard.env->DeleteLocalRef(text);
    if (guard.env->ExceptionCheck())
        guard.env->ExceptionClear();
}

void jni_on_datagram(void *user, const std::uint8_t *data, std::size_t len) {
    auto *ctx = static_cast<ListenerCtx *>(user);
    EnvGuard guard(ctx->vm);
    if (!guard.env || !ensure_methods(guard.env, ctx))
        return;
    jbyteArray bytes = to_byte_array(guard.env, data, len);
    guard.env->CallVoidMethod(ctx->listener, ctx->on_datagram, bytes);
    guard.env->DeleteLocalRef(bytes);
    if (guard.env->ExceptionCheck())
        guard.env->ExceptionClear();
}

void jni_on_stream_data(void *user, std::uint32_t stream_id, const std::uint8_t *data, std::size_t len) {
    auto *ctx = static_cast<ListenerCtx *>(user);
    EnvGuard guard(ctx->vm);
    if (!guard.env || !ensure_methods(guard.env, ctx))
        return;
    jbyteArray bytes = to_byte_array(guard.env, data, len);
    guard.env->CallVoidMethod(ctx->listener, ctx->on_stream_data, static_cast<jint>(stream_id), bytes);
    guard.env->DeleteLocalRef(bytes);
    if (guard.env->ExceptionCheck())
        guard.env->ExceptionClear();
}

void jni_on_stream_eof(void *user, std::uint32_t stream_id) {
    auto *ctx = static_cast<ListenerCtx *>(user);
    EnvGuard guard(ctx->vm);
    if (!guard.env || !ensure_methods(guard.env, ctx))
        return;
    guard.env->CallVoidMethod(ctx->listener, ctx->on_stream_eof, static_cast<jint>(stream_id));
    if (guard.env->ExceptionCheck())
        guard.env->ExceptionClear();
}

void jni_on_path(void *user, const char *path) {
    auto *ctx = static_cast<ListenerCtx *>(user);
    EnvGuard guard(ctx->vm);
    if (!guard.env || !ensure_methods(guard.env, ctx))
        return;
    jstring text = guard.env->NewStringUTF(path);
    guard.env->CallVoidMethod(ctx->listener, ctx->on_path, text);
    guard.env->DeleteLocalRef(text);
    if (guard.env->ExceptionCheck())
        guard.env->ExceptionClear();
}

void jni_on_error_code(void *user, int code, const char *error) {
    auto *ctx = static_cast<ListenerCtx *>(user);
    EnvGuard guard(ctx->vm);
    if (!guard.env || !ensure_methods(guard.env, ctx))
        return;
    jstring text = guard.env->NewStringUTF(error);
    if (ctx->on_error_code) {
        guard.env->CallVoidMethod(ctx->listener, ctx->on_error_code, static_cast<jint>(code), text);
    } else if (ctx->on_error) {
        guard.env->CallVoidMethod(ctx->listener, ctx->on_error, text);
    }
    guard.env->DeleteLocalRef(text);
    if (guard.env->ExceptionCheck())
        guard.env->ExceptionClear();
}

int jni_confirm_pairing(void *user, const char *sas) {
    auto *ctx = static_cast<ListenerCtx *>(user);
    EnvGuard guard(ctx->vm);
    if (!guard.env || !ensure_methods(guard.env, ctx))
        return 0; // fail closed if the listener is unavailable
    jstring text = guard.env->NewStringUTF(sas);
    const jboolean accepted = guard.env->CallBooleanMethod(ctx->listener, ctx->confirm_pairing, text);
    guard.env->DeleteLocalRef(text);
    if (guard.env->ExceptionCheck()) {
        guard.env->ExceptionClear();
        return 0;
    }
    return accepted ? 1 : 0;
}

struct UtfString {
    JNIEnv *env;
    jstring value;
    const char *text = nullptr;
    UtfString(JNIEnv *e, jstring v) : env(e), value(v) {
        if (value)
            text = env->GetStringUTFChars(value, nullptr);
    }
    ~UtfString() {
        if (text)
            env->ReleaseStringUTFChars(value, text);
    }
    UtfString(const UtfString &) = delete;
    UtfString &operator=(const UtfString &) = delete;
};

Holder *as_holder(jlong handle) { return reinterpret_cast<Holder *>(handle); }

} // namespace

extern "C" {

JNIEXPORT jlong JNICALL Java_com_nativep2p_NativeP2P_nativeCreate(
    JNIEnv *env, jclass, jstring preset, jstring signal_host, jint signal_port, jboolean plain,
    jstring room, jboolean offer, jstring psk_hex, jstring identity_seed_hex,
    jstring peer_identity_hex, jstring signal_token, jstring turn_host, jint turn_port,
    jstring turn_username, jstring turn_password, jstring lan_target, jint timeout_seconds,
    jstring signal_ca_file, jstring signal_server_name, jstring https_proxy, jobject listener) {
    UtfString preset_s(env, preset), host_s(env, signal_host), room_s(env, room);
    UtfString psk_s(env, psk_hex), seed_s(env, identity_seed_hex), peer_s(env, peer_identity_hex);
    UtfString token_s(env, signal_token), turn_s(env, turn_host), tuser_s(env, turn_username);
    UtfString tpass_s(env, turn_password), lan_s(env, lan_target);
    UtfString ca_s(env, signal_ca_file), server_name_s(env, signal_server_name), proxy_s(env, https_proxy);
    auto *ctx = new ListenerCtx();
    JavaVM *vm = nullptr;
    env->GetJavaVM(&vm);
    ctx->vm = vm;
    ctx->listener = listener ? env->NewGlobalRef(listener) : nullptr;
    if (!ctx->listener) {
        delete ctx;
        return 0;
    }
    np2p_config_t cfg{};
    cfg.preset = preset_s.text;
    cfg.signal_host = host_s.text;
    cfg.signal_port = static_cast<std::uint16_t>(signal_port);
    cfg.signal_plain = plain ? 1 : 0;
    cfg.room = room_s.text;
    cfg.offer = offer ? 1 : 0;
    cfg.psk_hex = psk_s.text;
    cfg.identity_seed_hex = seed_s.text;
    cfg.peer_identity_public_hex = peer_s.text;
    cfg.signal_token = token_s.text;
    cfg.turn_host = turn_s.text;
    cfg.turn_port = static_cast<std::uint16_t>(turn_port);
    cfg.turn_username = tuser_s.text;
    cfg.turn_password = tpass_s.text;
    cfg.lan_discovery_target = lan_s.text;
    cfg.connect_timeout_seconds = timeout_seconds;
    cfg.signal_ca_file = ca_s.text;
    cfg.signal_server_name = server_name_s.text;
    cfg.https_proxy = proxy_s.text;
    cfg.on_state = &jni_on_state;
    cfg.on_datagram = &jni_on_datagram;
    cfg.on_stream_data = &jni_on_stream_data;
    cfg.on_stream_eof = &jni_on_stream_eof;
    cfg.on_path = &jni_on_path;
    cfg.on_error = nullptr; // structured callback only (falls back to onError in Java)
    cfg.on_error_code = &jni_on_error_code;
    cfg.confirm_pairing = &jni_confirm_pairing;
    cfg.user = ctx;
    auto *holder = new Holder();
    holder->ctx = ctx;
    holder->engine = np2p_engine_create(&cfg);
    if (!holder->engine) {
        env->DeleteGlobalRef(ctx->listener);
        delete ctx;
        delete holder;
        return 0;
    }
    return reinterpret_cast<jlong>(holder);
}

JNIEXPORT jint JNICALL Java_com_nativep2p_NativeP2P_nativeStart(JNIEnv *, jclass, jlong handle) {
    Holder *holder = as_holder(handle);
    return holder && holder->engine ? np2p_engine_start(holder->engine) : -1;
}

JNIEXPORT jint JNICALL Java_com_nativep2p_NativeP2P_nativeRestart(JNIEnv *, jclass, jlong handle) {
    Holder *holder = as_holder(handle);
    return holder && holder->engine ? np2p_engine_restart(holder->engine) : -1;
}

JNIEXPORT jstring JNICALL Java_com_nativep2p_NativeP2P_nativeDiagnosticsJson(JNIEnv *env, jclass,
                                                                             jlong handle) {
    Holder *holder = as_holder(handle);
    if (!holder || !holder->engine)
        return env->NewStringUTF("{}");
    for (int attempt = 0; attempt < 3; ++attempt) {
        const int needed = np2p_diagnostics_json(holder->engine, nullptr, 0);
        if (needed < 0)
            return env->NewStringUTF("{}");
        std::string buffer(static_cast<std::size_t>(needed) + 1, '\0');
        const int written = np2p_diagnostics_json(holder->engine, buffer.data(), buffer.size());
        if (written < 0)
            return env->NewStringUTF("{}");
        if (static_cast<std::size_t>(written) < buffer.size()) {
            buffer.resize(static_cast<std::size_t>(written));
            return env->NewStringUTF(buffer.c_str());
        }
    }
    return env->NewStringUTF("{}");
}

JNIEXPORT void JNICALL Java_com_nativep2p_NativeP2P_nativeDestroy(JNIEnv *env, jclass, jlong handle) {
    Holder *holder = as_holder(handle);
    if (!holder)
        return;
    if (holder->engine)
        np2p_engine_destroy(holder->engine);
    if (holder->ctx) {
        if (holder->ctx->listener)
            env->DeleteGlobalRef(holder->ctx->listener);
        delete holder->ctx;
    }
    delete holder;
}

JNIEXPORT jint JNICALL Java_com_nativep2p_NativeP2P_nativeSendDatagram(JNIEnv *env, jclass, jlong handle,
                                                                       jbyteArray data) {
    Holder *holder = as_holder(handle);
    if (!holder || !holder->engine || !data)
        return -1;
    const jsize len = env->GetArrayLength(data);
    // Engine callbacks must not race with a released buffer: copy via region read on a temp copy.
    std::string copy(static_cast<std::size_t>(len), '\0');
    if (len > 0)
        env->GetByteArrayRegion(data, 0, len, reinterpret_cast<jbyte *>(copy.data()));
    return np2p_send_datagram(holder->engine, reinterpret_cast<const std::uint8_t *>(copy.data()),
                              copy.size());
}

JNIEXPORT jint JNICALL Java_com_nativep2p_NativeP2P_nativeStreamWrite(JNIEnv *env, jclass, jlong handle,
                                                                      jint stream_id, jbyteArray data) {
    Holder *holder = as_holder(handle);
    if (!holder || !holder->engine || !data)
        return -1;
    const jsize len = env->GetArrayLength(data);
    std::string copy(static_cast<std::size_t>(len), '\0');
    if (len > 0)
        env->GetByteArrayRegion(data, 0, len, reinterpret_cast<jbyte *>(copy.data()));
    return np2p_stream_write(holder->engine, static_cast<std::uint32_t>(stream_id),
                             reinterpret_cast<const std::uint8_t *>(copy.data()), copy.size());
}

JNIEXPORT jint JNICALL Java_com_nativep2p_NativeP2P_nativeStreamClose(JNIEnv *, jclass, jlong handle,
                                                                      jint stream_id) {
    Holder *holder = as_holder(handle);
    return holder && holder->engine
               ? np2p_stream_close(holder->engine, static_cast<std::uint32_t>(stream_id))
               : -1;
}

JNIEXPORT jboolean JNICALL Java_com_nativep2p_NativeP2P_nativeIsConnected(JNIEnv *, jclass, jlong handle) {
    Holder *holder = as_holder(handle);
    return holder && holder->engine && np2p_connected(holder->engine) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL Java_com_nativep2p_NativeP2P_nativeIdentityPublicKey(JNIEnv *env, jclass,
                                                                                  jlong handle) {
    Holder *holder = as_holder(handle);
    std::uint8_t out[32]{};
    if (!holder || !holder->engine || np2p_identity_public_key(holder->engine, out) != 1)
        return nullptr;
    return to_byte_array(env, out, sizeof(out));
}

JNIEXPORT jstring JNICALL Java_com_nativep2p_NativeP2P_nativeLastError(JNIEnv *env, jclass) {
    return env->NewStringUTF(np2p_last_error());
}

} // extern "C"
