#include <jni.h>
#include <android/log.h>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#ifdef HAVE_STRONGSWAN
#include "strongswan_bridge.h"
#endif

#define LOG_TAG "FortiIpsecJNI"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

namespace {
JavaVM* g_vm = nullptr;
std::mutex g_cb_mutex;
jobject g_callback_ref = nullptr;

jobject getCallbackLocalRef(JNIEnv* env) {
    std::lock_guard<std::mutex> lock(g_cb_mutex);
    if (!g_callback_ref || !env) return nullptr;
    return env->NewLocalRef(g_callback_ref);
}

void secureZero(std::string& s) {
    volatile char* p = const_cast<volatile char*>(s.data());
    for (size_t i = 0; i < s.size(); ++i) {
        p[i] = '\0';
    }
    s.clear();
}

bool isValidGateway(const std::string& gw) {
    if (gw.empty() || gw.size() > 253) return false;
    for (unsigned char c : gw) {
        if (c <= 0x20 || c >= 0x7F) return false;
    }
    return true;
}

std::string jstringToStd(JNIEnv* env, jstring value) {
    if (!value) return "";
    const char* chars = env->GetStringUTFChars(value, nullptr);
    std::string result(chars ? chars : "");
    if (chars) env->ReleaseStringUTFChars(value, chars);
    return result;
}

JNIEnv* getEnv(bool* attached) {
    *attached = false;
    if (!g_vm) return nullptr;
    JNIEnv* env = nullptr;
    jint res = g_vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
    if (res == JNI_EDETACHED) {
        if (g_vm->AttachCurrentThread(&env, nullptr) == JNI_OK) {
            *attached = true;
        }
    }
    return env;
}

void releaseEnv(bool attached) {
    if (attached && g_vm) {
        g_vm->DetachCurrentThread();
    }
}

#ifdef HAVE_STRONGSWAN
bool cb_protect_socket(int fd) {
    bool attached = false;
    JNIEnv* env = getEnv(&attached);
    jobject cb = getCallbackLocalRef(env);
    if (!cb) {
        releaseEnv(attached);
        return true;
    }
    jclass cls = env->GetObjectClass(cb);
    jmethodID mid = env->GetMethodID(cls, "onProtectSocket", "(I)Z");
    jboolean ok = env->CallBooleanMethod(cb, mid, fd);
    env->DeleteLocalRef(cls);
    env->DeleteLocalRef(cb);
    releaseEnv(attached);
    return ok == JNI_TRUE;
}

int cb_configure_tun(const char* virtual_ip, int prefix_len, const char** dns_servers, int dns_count) {
    bool attached = false;
    JNIEnv* env = getEnv(&attached);
    jobject cb = getCallbackLocalRef(env);
    if (!cb) {
        releaseEnv(attached);
        return -1;
    }
    jclass cls = env->GetObjectClass(cb);
    jmethodID mid = env->GetMethodID(cls, "onConfigureTun", "(Ljava/lang/String;I[Ljava/lang/String;)I");
    jstring vip = env->NewStringUTF(virtual_ip ? virtual_ip : "");
    jclass strCls = env->FindClass("java/lang/String");
    jobjectArray dnsArr = env->NewObjectArray(dns_count, strCls, nullptr);
    for (int i = 0; i < dns_count; ++i) {
        jstring d = env->NewStringUTF(dns_servers[i]);
        env->SetObjectArrayElement(dnsArr, i, d);
        env->DeleteLocalRef(d);
    }
    jint fd = env->CallIntMethod(cb, mid, vip, prefix_len, dnsArr);
    env->DeleteLocalRef(dnsArr);
    env->DeleteLocalRef(strCls);
    env->DeleteLocalRef(vip);
    env->DeleteLocalRef(cls);
    env->DeleteLocalRef(cb);
    releaseEnv(attached);
    return fd;
}

void cb_on_log(const char* message) {
    if (!message) return;
    bool attached = false;
    JNIEnv* env = getEnv(&attached);
    jobject cb = getCallbackLocalRef(env);
    if (!cb) {
        releaseEnv(attached);
        return;
    }
    std::string safe;
    safe.reserve(strlen(message));
    for (const unsigned char* p = reinterpret_cast<const unsigned char*>(message); *p; ++p) {
        if (*p >= 0x20 && *p <= 0x7E) {
            safe.push_back(static_cast<char>(*p));
        } else if (*p == '\n' || *p == '\t') {
            safe.push_back(' ');
        } else {
            safe.push_back('?');
        }
    }
    jclass cls = env->GetObjectClass(cb);
    jmethodID mid = env->GetMethodID(cls, "onLog", "(Ljava/lang/String;)V");
    jstring msg = env->NewStringUTF(safe.c_str());
    env->CallVoidMethod(cb, mid, msg);
    env->DeleteLocalRef(msg);
    env->DeleteLocalRef(cls);
    env->DeleteLocalRef(cb);
    releaseEnv(attached);
}

void cb_on_state_changed(int state_code, const char* detail) {
    bool attached = false;
    JNIEnv* env = getEnv(&attached);
    jobject cb = getCallbackLocalRef(env);
    if (!cb) {
        releaseEnv(attached);
        return;
    }
    jclass cls = env->GetObjectClass(cb);
    jmethodID mid = env->GetMethodID(cls, "onStateChanged", "(ILjava/lang/String;)V");
    jstring det = detail ? env->NewStringUTF(detail) : nullptr;
    env->CallVoidMethod(cb, mid, state_code, det);
    if (det) env->DeleteLocalRef(det);
    env->DeleteLocalRef(cls);
    env->DeleteLocalRef(cb);
    releaseEnv(attached);
}
#endif
}  // namespace

extern "C" {

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* /*reserved*/) {
    g_vm = vm;
    return JNI_VERSION_1_6;
}

JNIEXPORT jboolean JNICALL
Java_com_hasdev_fortiipsec_vpn_NativeVpnEngine_nativeIsStrongSwanLinked(
        JNIEnv* /*env*/,
        jobject /*thiz*/) {
#ifdef HAVE_STRONGSWAN
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT void JNICALL
Java_com_hasdev_fortiipsec_vpn_NativeVpnEngine_nativeStartTunnel(
        JNIEnv* env,
        jobject /*thiz*/,
        jstring gateway,
        jstring psk,
        jstring username,
        jstring password,
        jstring ikeVersion,
        jstring ikeMode,
        jstring phase1Proposals,
        jstring phase2Proposals,
        jint phase1Lifetime,
        jint phase2Lifetime,
        jboolean dpdEnabled,
        jboolean natTraversal,
        jobject callback) {
    std::string gw = jstringToStd(env, gateway);
    std::string pskStr = jstringToStd(env, psk);
    std::string userStr = jstringToStd(env, username);
    std::string passStr = jstringToStd(env, password);
    std::string ver = jstringToStd(env, ikeVersion);
    std::string mode = jstringToStd(env, ikeMode);
    std::string p1 = jstringToStd(env, phase1Proposals);
    std::string p2 = jstringToStd(env, phase2Proposals);

    LOGI("nativeStartTunnel gw=%s ver=%s mode=%s", gw.c_str(), ver.c_str(), mode.c_str());

    {
        std::lock_guard<std::mutex> lock(g_cb_mutex);
        if (g_callback_ref) {
            env->DeleteGlobalRef(g_callback_ref);
        }
        g_callback_ref = env->NewGlobalRef(callback);
    }

#ifdef HAVE_STRONGSWAN
    if (!isValidGateway(gw)) {
        secureZero(pskStr);
        secureZero(passStr);
        cb_on_state_changed(4, "Invalid gateway format");
        return;
    }

    forti_vpn_config_t cfg = {
        .gateway = gw.c_str(),
        .psk = pskStr.c_str(),
        .username = userStr.c_str(),
        .password = passStr.c_str(),
        .ike_version = ver.c_str(),
        .ike_mode = mode.c_str(),
        .phase1_proposals = p1.c_str(),
        .phase2_proposals = p2.c_str(),
        .phase1_lifetime = phase1Lifetime,
        .phase2_lifetime = phase2Lifetime,
        .dpd_enabled = (dpdEnabled == JNI_TRUE),
        .nat_traversal = (natTraversal == JNI_TRUE),
    };
    forti_bridge_callbacks_t cbs = {
        .protect_socket = cb_protect_socket,
        .configure_tun = cb_configure_tun,
        .on_log = cb_on_log,
        .on_state_changed = cb_on_state_changed,
    };
    forti_strongswan_start(&cfg, &cbs);
    secureZero(pskStr);
    secureZero(passStr);
#else
    secureZero(pskStr);
    secureZero(passStr);
    jclass cbClass = env->GetObjectClass(callback);
    jmethodID onLog = env->GetMethodID(cbClass, "onLog", "(Ljava/lang/String;)V");
    jmethodID onState = env->GetMethodID(cbClass, "onStateChanged", "(ILjava/lang/String;)V");
    jstring msg = env->NewStringUTF(
        "Native bridge ready, strongSwan libs not linked yet. Run scripts/build-strongswan-android.sh"
    );
    env->CallVoidMethod(callback, onLog, msg);
    env->DeleteLocalRef(msg);
    jstring err = env->NewStringUTF("strongSwan native library not linked");
    env->CallVoidMethod(callback, onState, 4, err);
    env->DeleteLocalRef(err);
#endif
}

JNIEXPORT void JNICALL
Java_com_hasdev_fortiipsec_vpn_NativeVpnEngine_nativeStopTunnel(
        JNIEnv* env,
        jobject /*thiz*/) {
    LOGI("nativeStopTunnel called");
#ifdef HAVE_STRONGSWAN
    forti_strongswan_stop();
#endif
    {
        std::lock_guard<std::mutex> lock(g_cb_mutex);
        if (g_callback_ref) {
            env->DeleteGlobalRef(g_callback_ref);
            g_callback_ref = nullptr;
        }
    }
}

}  // extern "C"
