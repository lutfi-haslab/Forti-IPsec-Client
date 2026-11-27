#include "strongswan_bridge.h"

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <library.h>
#include <daemon.h>
#include <ipsec.h>
#include <kernel_libipsec_ipsec.h>
#include <kernel_libipsec_router.h>
#include <bus/listeners/listener.h>
#include <bus/listeners/logger.h>
#include <config/ike_cfg.h>
#include <config/peer_cfg.h>
#include <config/child_cfg.h>
#include <credentials/sets/mem_cred.h>
#include <attributes/attribute_handler.h>

#define STATE_DISCONNECTED 0
#define STATE_CONNECTING 1
#define STATE_AUTHENTICATING 2
#define STATE_CONNECTED 3
#define STATE_ERROR 4

static forti_bridge_callbacks_t g_cb = {0};
static mem_cred_t* g_creds = NULL;
static int g_tun_fd = -1;
static volatile bool g_running = false;
static pthread_t g_tun_thread;
static bool g_tun_thread_started = false;
static bool g_initialized = false;

static void emit_log(const char* msg) {
    if (g_cb.on_log && msg) {
        g_cb.on_log(msg);
    }
}

static void emit_state(int code, const char* detail) {
    if (g_cb.on_state_changed) {
        g_cb.on_state_changed(code, detail);
    }
}

/* Custom logger forwarding charon logs to Android UI */
typedef struct {
    logger_t public_iface;
} android_logger_t;

static void android_log_fn(logger_t* logger, debug_t group, level_t level,
                           int thread, ike_sa_t* ike_sa, const char* message) {
    (void)logger;
    (void)thread;
    (void)ike_sa;
    if (group == DBG_ENC && level > LEVEL_CTRL) return;
    if (group == DBG_JOB || group == DBG_LIB) {
        if (level > LEVEL_CTRL) return;
    }
    if (level <= LEVEL_DIAG) {
        char buf[512];
        const char* grp = enum_to_name(debug_names, group);
        snprintf(buf, sizeof(buf), "[%s] %s", grp ? grp : "IKE", message);
        emit_log(buf);
    }
}

static level_t android_get_level(logger_t* logger, debug_t group) {
    (void)logger;
    (void)group;
    return LEVEL_DIAG;
}

static android_logger_t g_logger = {
    .public_iface = {
        .log = android_log_fn,
        .get_level = android_get_level,
    }
};

/* Inbound plaintext IP packet from libipsec -> write to Android VpnService TUN fd */
static void on_inbound_plain(void* data, ip_packet_t* packet) {
    (void)data;
    if (g_tun_fd >= 0 && packet) {
        chunk_t raw = packet->get_encoding(packet);
        if (raw.ptr && raw.len > 0) {
            ssize_t written = write(g_tun_fd, raw.ptr, raw.len);
            (void)written;
        }
    }
    if (packet) {
        packet->destroy(packet);
    }
}

/* Thread reading outbound plaintext IP packets from Android TUN fd -> libipsec */
static void* tun_read_loop(void* arg) {
    (void)arg;
    uint8_t buf[2048];
    while (g_running && g_tun_fd >= 0) {
        ssize_t n = read(g_tun_fd, buf, sizeof(buf));
        if (n > 0) {
            /* Drop non-IPv4 packets (e.g., IPv6 captured to prevent leaks) */
            if ((buf[0] >> 4) != 4) {
                continue;
            }
            chunk_t raw = chunk_clone(chunk_create(buf, (size_t)n));
            ip_packet_t* pkt = ip_packet_create(raw);
            if (pkt) {
                ipsec->processor->queue_outbound(ipsec->processor, pkt);
            } else {
                chunk_free(&raw);
            }
        } else if (n < 0 && errno != EINTR && errno != EAGAIN) {
            break;
        }
    }
    return NULL;
}

/* Protect charon UDP sockets via Android VpnService.protect(fd) */
static bool android_bypass_socket(kernel_interface_t* k, int fd, int family) {
    (void)k;
    (void)family;
    if (g_cb.protect_socket) {
        return g_cb.protect_socket(fd);
    }
    return TRUE;
}

static host_t* g_virtual_ip = NULL;

/* Minimal kernel_net_t for non-root Android (VpnService handles IP/routes) */
static kernel_feature_t android_net_get_features(kernel_net_t* this) {
    (void)this;
    return KERNEL_NO_POLICY_UPDATES;
}

static host_t* android_net_get_source_addr(kernel_net_t* this, host_t* dest, host_t* src) {
    (void)this;
    (void)src;
    if (g_virtual_ip && dest && dest->get_family(dest) == g_virtual_ip->get_family(g_virtual_ip)) {
        return g_virtual_ip->clone(g_virtual_ip);
    }
    if (dest && dest->get_family(dest) == AF_INET6) {
        return host_create_from_string("::", 0);
    }
    return host_create_from_string("0.0.0.0", 0);
}

static host_t* android_net_get_nexthop(kernel_net_t* this, host_t* dest, int prefix,
                                       host_t* src, char** iface) {
    (void)this;
    (void)dest;
    (void)prefix;
    (void)src;
    if (iface) *iface = strdup("tun0");
    return NULL;
}

static bool android_net_get_interface(kernel_net_t* this, host_t* host, char** name) {
    (void)this;
    (void)host;
    if (name) *name = strdup("tun0");
    return TRUE;
}

typedef struct {
    enumerator_t public_iface;
    bool yielded;
} single_host_enum_t;

static bool single_host_enumerate(enumerator_t* e, va_list args) {
    single_host_enum_t* self = (single_host_enum_t*)e;
    host_t** out = va_arg(args, host_t**);
    if (self->yielded || !g_virtual_ip) {
        return FALSE;
    }
    self->yielded = TRUE;
    if (out) *out = g_virtual_ip;
    return TRUE;
}

static void single_host_destroy(enumerator_t* e) {
    free(e);
}

static enumerator_t* android_net_create_addr_enum(kernel_net_t* this, kernel_address_type_t which) {
    (void)this;
    if ((which & ADDR_TYPE_VIRTUAL) && g_virtual_ip) {
        single_host_enum_t* e = calloc(1, sizeof(single_host_enum_t));
        e->public_iface.enumerate = enumerator_enumerate_default;
        e->public_iface.venumerate = single_host_enumerate;
        e->public_iface.destroy = single_host_destroy;
        return &e->public_iface;
    }
    return enumerator_create_empty();
}

static enumerator_t* android_net_create_subnet_enum(kernel_net_t* this) {
    (void)this;
    return enumerator_create_empty();
}

static status_t android_net_add_ip(kernel_net_t* this, host_t* vip, int prefix, char* iface) {
    (void)this; (void)prefix; (void)iface;
    if (g_virtual_ip) {
        g_virtual_ip->destroy(g_virtual_ip);
        g_virtual_ip = NULL;
    }
    if (vip) {
        g_virtual_ip = vip->clone(vip);
    }
    return SUCCESS;
}

static status_t android_net_del_ip(kernel_net_t* this, host_t* vip, int prefix, bool wait) {
    (void)this; (void)vip; (void)prefix; (void)wait;
    if (g_virtual_ip) {
        g_virtual_ip->destroy(g_virtual_ip);
        g_virtual_ip = NULL;
    }
    return SUCCESS;
}

static status_t android_net_add_route(kernel_net_t* this, chunk_t dst, uint8_t prefixlen,
                                      host_t* gw, host_t* src, char* if_name, bool pass) {
    (void)this; (void)dst; (void)prefixlen; (void)gw; (void)src; (void)if_name; (void)pass;
    return SUCCESS;
}

static status_t android_net_del_route(kernel_net_t* this, chunk_t dst, uint8_t prefixlen,
                                      host_t* gw, host_t* src, char* if_name, bool pass) {
    (void)this; (void)dst; (void)prefixlen; (void)gw; (void)src; (void)if_name; (void)pass;
    return SUCCESS;
}

static void android_net_destroy(kernel_net_t* this) {
    free(this);
}

static kernel_net_t* android_kernel_net_create(void) {
    kernel_net_t* net = calloc(1, sizeof(kernel_net_t));
    net->get_features = android_net_get_features;
    net->get_source_addr = android_net_get_source_addr;
    net->get_nexthop = android_net_get_nexthop;
    net->get_interface = android_net_get_interface;
    net->create_address_enumerator = android_net_create_addr_enum;
    net->create_local_subnet_enumerator = android_net_create_subnet_enum;
    net->add_ip = android_net_add_ip;
    net->del_ip = android_net_del_ip;
    net->add_route = android_net_add_route;
    net->del_route = android_net_del_route;
    net->destroy = android_net_destroy;
    return net;
}

/* Provide minimal kernel_libipsec_router_t so kernel_libipsec_ipsec's get_tun_name never dereferences NULL */
static char* android_router_get_tun_name(kernel_libipsec_router_t* r, host_t* vip) {
    (void)r;
    (void)vip;
    return strdup("tun0");
}

static void android_router_destroy(kernel_libipsec_router_t* r) {
    (void)r;
}

static kernel_libipsec_router_t g_android_router = {
    .get_tun_name = android_router_get_tun_name,
    .destroy = android_router_destroy,
};

/* Outbound ESP packet from libipsec -> send over charon UDP NAT-T socket */
static void send_esp_via_charon(void* data, esp_packet_t* packet, bool encap) {
    (void)data;
    (void)encap;
    if (charon && charon->sender && packet) {
        charon->sender->send_no_marker(charon->sender, (packet_t*)packet);
    } else if (packet) {
        packet->destroy(packet);
    }
}

/* Inbound UDP-encapsulated ESP packet from charon receiver -> libipsec */
static void recv_esp_from_charon(void* data, packet_t* packet) {
    (void)data;
    if (ipsec && ipsec->processor && packet) {
        ipsec->processor->queue_inbound(ipsec->processor,
                                        esp_packet_create_from_packet(packet));
    } else if (packet) {
        packet->destroy(packet);
    }
}

/* Bus listener for IKE/CHILD state and Mode Config VIP/DNS */
typedef struct {
    listener_t public_iface;
} android_listener_t;

static bool on_ike_state_change(listener_t* l, ike_sa_t* ike_sa, ike_sa_state_t state) {
    (void)l;
    (void)ike_sa;
    switch (state) {
        case IKE_CONNECTING:
            emit_state(STATE_CONNECTING, NULL);
            break;
        case IKE_ESTABLISHED:
            emit_log("IKE_SA established");
            break;
        case IKE_DELETING:
            emit_log("IKE_SA deleting...");
            break;
        default:
            break;
    }
    return TRUE;
}

/* Attribute handler so Mode Config requests INTERNAL_IP4_DNS (CPRQ(ADDR DNS)) */
static char g_dns_addrs[4][64];
static int g_dns_count = 0;

typedef struct {
    enumerator_t public_iface;
    bool yielded;
} dns_req_enum_t;

static bool dns_req_enumerate(enumerator_t* e, va_list args) {
    dns_req_enum_t* self = (dns_req_enum_t*)e;
    configuration_attribute_type_t* type = va_arg(args, configuration_attribute_type_t*);
    chunk_t* data = va_arg(args, chunk_t*);
    if (self->yielded) return FALSE;
    self->yielded = TRUE;
    if (type) *type = INTERNAL_IP4_DNS;
    if (data) *data = chunk_empty;
    return TRUE;
}

static enumerator_t* attr_create_enum(attribute_handler_t* h, ike_sa_t* ike_sa, linked_list_t* vips) {
    (void)h; (void)ike_sa; (void)vips;
    dns_req_enum_t* e = calloc(1, sizeof(dns_req_enum_t));
    e->public_iface.enumerate = enumerator_enumerate_default;
    e->public_iface.venumerate = dns_req_enumerate;
    e->public_iface.destroy = single_host_destroy;
    return &e->public_iface;
}

static bool attr_handle(attribute_handler_t* h, ike_sa_t* ike_sa,
                        configuration_attribute_type_t type, chunk_t data) {
    (void)h; (void)ike_sa;
    if (type == INTERNAL_IP4_DNS && data.len == 4 && g_dns_count < 4) {
        struct in_addr addr;
        memcpy(&addr.s_addr, data.ptr, 4);
        inet_ntop(AF_INET, &addr, g_dns_addrs[g_dns_count], sizeof(g_dns_addrs[g_dns_count]));
        g_dns_count++;
        return TRUE;
    }
    return FALSE;
}

static void attr_release(attribute_handler_t* h, ike_sa_t* ike_sa,
                         configuration_attribute_type_t type, chunk_t data) {
    (void)h; (void)ike_sa; (void)type; (void)data;
}

static attribute_handler_t g_attr_handler = {
    .handle = attr_handle,
    .release = attr_release,
    .create_attribute_enumerator = attr_create_enum,
};

static void setup_android_tun(ike_sa_t* ike_sa) {
    if (g_tun_fd >= 0 || !ike_sa) return;

    char vip_str[64] = {0};
    enumerator_t* vip_enum = ike_sa->create_virtual_ip_enumerator(ike_sa, TRUE);
    host_t* vip = NULL;
    if (vip_enum->enumerate(vip_enum, &vip) && vip) {
        chunk_t addr_chunk = vip->get_address(vip);
        if (addr_chunk.len == 4) {
            inet_ntop(AF_INET, addr_chunk.ptr, vip_str, sizeof(vip_str));
        }
    }
    vip_enum->destroy(vip_enum);

    if (vip_str[0] == '\0' && g_virtual_ip) {
        chunk_t addr_chunk = g_virtual_ip->get_address(g_virtual_ip);
        if (addr_chunk.len == 4) {
            inet_ntop(AF_INET, addr_chunk.ptr, vip_str, sizeof(vip_str));
        }
    }

    if (vip_str[0] == '\0') {
        emit_log("No virtual IP available for TUN");
        return;
    }

    const char* dns_ptrs[4] = {NULL};
    char dns_bufs[4][64];
    int dns_count = 0;

    for (int i = 0; i < g_dns_count && dns_count < 4; ++i) {
        dns_ptrs[dns_count++] = g_dns_addrs[i];
    }

    enumerator_t* attr_enum = ike_sa->create_attribute_enumerator(ike_sa);
    configuration_attribute_type_t attr_type;
    chunk_t attr_val;
    bool handled = FALSE;
    while (dns_count < 4 && attr_enum->enumerate(attr_enum, &attr_type, &attr_val, &handled)) {
        if (attr_type == INTERNAL_IP4_DNS && attr_val.len == 4) {
            struct in_addr addr;
            memcpy(&addr.s_addr, attr_val.ptr, 4);
            char tmp[64];
            inet_ntop(AF_INET, &addr, tmp, sizeof(tmp));
            bool dup = false;
            for (int i = 0; i < dns_count; ++i) {
                if (strcmp(dns_ptrs[i], tmp) == 0) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                snprintf(dns_bufs[dns_count], sizeof(dns_bufs[dns_count]), "%s", tmp);
                dns_ptrs[dns_count] = dns_bufs[dns_count];
                dns_count++;
            }
        }
    }
    attr_enum->destroy(attr_enum);

    if (g_cb.configure_tun) {
        emit_log("Configuring Android TUN interface...");
        int fd = g_cb.configure_tun(vip_str, 32, dns_ptrs, dns_count);
        if (fd >= 0) {
            emit_log("Android TUN established, starting packet loop");
            g_tun_fd = fd;
            g_running = true;
            if (!g_tun_thread_started &&
                pthread_create(&g_tun_thread, NULL, tun_read_loop, NULL) == 0) {
                g_tun_thread_started = true;
            }
            emit_state(STATE_CONNECTED, NULL);
        } else {
            emit_state(STATE_ERROR, "Failed to establish Android TUN interface");
        }
    }
}

static bool on_assign_vips(listener_t* l, ike_sa_t* ike_sa, bool assign) {
    (void)l;
    if (assign) {
        setup_android_tun(ike_sa);
    }
    return TRUE;
}

static bool on_child_state_change(listener_t* l, ike_sa_t* ike_sa,
                                  child_sa_t* child_sa, child_sa_state_t state) {
    (void)l;
    (void)child_sa;
    if (state == CHILD_INSTALLED) {
        setup_android_tun(ike_sa);
    }
    return TRUE;
}

static android_listener_t g_listener = {
    .public_iface = {
        .ike_state_change = on_ike_state_change,
        .child_state_change = on_child_state_change,
        .assign_vips = on_assign_vips,
    }
};

static bool initiate_cb(void* param, debug_t group, level_t level,
                        ike_sa_t* ike_sa, const char* message) {
    (void)param;
    (void)group;
    (void)level;
    (void)ike_sa;
    (void)message;
    return TRUE;
}

static int add_ike_proposals_csv(ike_cfg_t* ike_cfg, const char* csv) {
    if (!csv || !csv[0]) return 0;
    char* copy = strdup(csv);
    if (!copy) return 0;
    int count = 0;
    char* saveptr = NULL;
    for (char* tok = strtok_r(copy, ",", &saveptr); tok != NULL; tok = strtok_r(NULL, ",", &saveptr)) {
        while (*tok == ' ') tok++;
        if (!*tok) continue;
        proposal_t* p = proposal_create_from_string(PROTO_IKE, tok);
        if (p) {
            ike_cfg->add_proposal(ike_cfg, p);
            count++;
        } else {
            char buf[160];
            snprintf(buf, sizeof(buf), "Skipped unsupported Phase 1 proposal: %s", tok);
            emit_log(buf);
        }
    }
    free(copy);
    return count;
}

static int add_child_proposals_csv(child_cfg_t* child_cfg, const char* csv) {
    if (!csv || !csv[0]) return 0;
    char* copy = strdup(csv);
    if (!copy) return 0;
    int count = 0;
    char* saveptr = NULL;
    for (char* tok = strtok_r(copy, ",", &saveptr); tok != NULL; tok = strtok_r(NULL, ",", &saveptr)) {
        while (*tok == ' ') tok++;
        if (!*tok) continue;
        proposal_t* p = proposal_create_from_string(PROTO_ESP, tok);
        if (p) {
            child_cfg->add_proposal(child_cfg, p);
            count++;
        } else {
            char buf[160];
            snprintf(buf, sizeof(buf), "Skipped unsupported Phase 2 proposal: %s", tok);
            emit_log(buf);
        }
    }
    free(copy);
    return count;
}

int forti_strongswan_start(const forti_vpn_config_t* config,
                           const forti_bridge_callbacks_t* callbacks) {
    if (!config || !callbacks) return -1;
    if (g_initialized) {
        forti_strongswan_stop();
    }
    g_cb = *callbacks;

    if (!library_init("", "fortiipsec")) {
        emit_state(STATE_ERROR, "library_init failed");
        return -1;
    }
    g_initialized = true;
    libipsec_init();
    libcharon_init();

    /* Essential settings for non-root Android + IKEv1 Aggressive PSK (namespace = "fortiipsec") */
    lib->settings->set_bool(lib->settings,
        "fortiipsec.i_dont_care_about_security_and_use_aggressive_mode_psk", TRUE);
    lib->settings->set_bool(lib->settings,
        "fortiipsec.plugins.kernel-libipsec.allow_peer_ts", TRUE);
    lib->settings->set_int(lib->settings, "fortiipsec.port", 0);
    lib->settings->set_int(lib->settings, "fortiipsec.port_nat_t", 0);

    router = &g_android_router;
    charon->kernel->bypass_socket = android_bypass_socket;

    /* Register Android userspace kernel-ipsec (via libipsec) & kernel-net before charon->initialize */
    plugin_feature_t android_features[] = {
        PLUGIN_CALLBACK(kernel_ipsec_register, kernel_libipsec_ipsec_create),
            PLUGIN_PROVIDE(CUSTOM, "kernel-ipsec"),
        PLUGIN_CALLBACK(kernel_net_register, android_kernel_net_create),
            PLUGIN_PROVIDE(CUSTOM, "kernel-net"),
    };
    lib->plugins->add_static_features(lib->plugins, "android-kernel", android_features,
                                      countof(android_features), TRUE, NULL, NULL);

    if (!charon->initialize(charon,
            "random nonce des aes sha1 sha2 openssl pem pkcs1 pubkey hmac xauth-generic socket-default")) {
        emit_state(STATE_ERROR, "charon->initialize failed");
        forti_strongswan_stop();
        return -1;
    }

    charon->bus->add_logger(charon->bus, &g_logger.public_iface);
    charon->bus->add_listener(charon->bus, &g_listener.public_iface);
    g_dns_count = 0;
    charon->attributes->add_handler(charon->attributes, &g_attr_handler);
    ipsec->processor->register_inbound(ipsec->processor, on_inbound_plain, NULL);
    ipsec->processor->register_outbound(ipsec->processor, send_esp_via_charon, NULL);
    charon->receiver->add_esp_cb(charon->receiver, recv_esp_from_charon, NULL);

    g_creds = mem_cred_create();
    identification_t* any_id = identification_create_from_string("%any");
    shared_key_t* psk_key = shared_key_create(
        SHARED_IKE, chunk_clone(chunk_from_str((char*)config->psk)));
    g_creds->add_shared(g_creds, psk_key, any_id, NULL);

    if (config->username && config->username[0] != '\0') {
        identification_t* user_id = identification_create_from_string((char*)config->username);
        shared_key_t* xauth_key = shared_key_create(
            SHARED_EAP, chunk_clone(chunk_from_str((char*)config->password)));
        g_creds->add_shared(g_creds, xauth_key, user_id, NULL);
    }
    lib->credmgr->add_set(lib->credmgr, &g_creds->set);

    charon->start(charon);

    ike_version_t ver = (strcmp(config->ike_version, "IKEV2") == 0) ? IKEV2 : IKEV1;
    bool aggressive = (strcmp(config->ike_mode, "AGGRESSIVE") == 0);

    ike_cfg_create_t ike_data = {
        .version = ver,
        .local = "%any",
        .local_port = 0,
        .remote = (char*)config->gateway,
        .remote_port = 500,
        .no_certreq = TRUE,
        .force_encap = config->nat_traversal,
        .fragmentation = FRAGMENTATION_YES,
    };
    ike_cfg_t* ike_cfg = ike_cfg_create(&ike_data);
    if (add_ike_proposals_csv(ike_cfg, config->phase1_proposals) == 0) {
        emit_state(STATE_ERROR, "No valid Phase 1 proposals");
        ike_cfg->destroy(ike_cfg);
        return -1;
    }

    peer_cfg_create_t peer_data = {
        .cert_policy = CERT_NEVER_SEND,
        .unique = UNIQUE_REPLACE,
        .keyingtries = 1,
        .rekey_time = (uint32_t)config->phase1_lifetime,
        .aggressive = aggressive,
        .push_mode = FALSE,
        .dpd = config->dpd_enabled ? 30 : 0,
    };
    peer_cfg_t* peer_cfg = peer_cfg_create("forti-ipsec", ike_cfg, &peer_data);

    /* Local auth: PSK + XAuth */
    auth_cfg_t* local_psk = auth_cfg_create();
    local_psk->add(local_psk, AUTH_RULE_AUTH_CLASS, AUTH_CLASS_PSK);
    local_psk->add(local_psk, AUTH_RULE_IDENTITY,
        identification_create_from_string(
            (config->username && config->username[0]) ? (char*)config->username : "%any"));
    peer_cfg->add_auth_cfg(peer_cfg, local_psk, TRUE);

    if (config->username && config->username[0] != '\0') {
        auth_cfg_t* local_xauth = auth_cfg_create();
        local_xauth->add(local_xauth, AUTH_RULE_AUTH_CLASS, AUTH_CLASS_XAUTH);
        local_xauth->add(local_xauth, AUTH_RULE_XAUTH_IDENTITY,
            identification_create_from_string((char*)config->username));
        peer_cfg->add_auth_cfg(peer_cfg, local_xauth, TRUE);
    }

    auth_cfg_t* remote_psk = auth_cfg_create();
    remote_psk->add(remote_psk, AUTH_RULE_AUTH_CLASS, AUTH_CLASS_PSK);
    peer_cfg->add_auth_cfg(peer_cfg, remote_psk, FALSE);

    /* Request virtual IP via Mode Config */
    peer_cfg->add_virtual_ip(peer_cfg, host_create_from_string("0.0.0.0", 0));

    child_cfg_create_t child_data = {
        .mode = MODE_TUNNEL,
        .lifetime = {
            .time = { .life = (uint64_t)config->phase2_lifetime, .rekey = (uint64_t)(config->phase2_lifetime * 0.9) }
        },
        .start_action = ACTION_NONE,
        .dpd_action = ACTION_NONE,
        .close_action = ACTION_NONE,
    };
    child_cfg_t* child_cfg = child_cfg_create("forti-child", &child_data);
    if (add_child_proposals_csv(child_cfg, config->phase2_proposals) == 0) {
        emit_state(STATE_ERROR, "No valid Phase 2 proposals");
        child_cfg->destroy(child_cfg);
        peer_cfg->destroy(peer_cfg);
        return -1;
    }
    child_cfg->add_traffic_selector(child_cfg, TRUE,
        traffic_selector_create_dynamic(0, 0, 65535));
    child_cfg->add_traffic_selector(child_cfg, FALSE,
        traffic_selector_create_from_cidr("0.0.0.0/0", 0, 0, 65535));

    peer_cfg->add_child_cfg(peer_cfg, child_cfg->get_ref(child_cfg));

    status_t st = charon->controller->initiate(
        charon->controller, peer_cfg, child_cfg,
        initiate_cb, NULL, LEVEL_DIAG, 0, FALSE);

    if (st != SUCCESS) {
        emit_state(STATE_ERROR, "IKE negotiation failed");
        forti_strongswan_stop();
        return -1;
    }
    return 0;
}

void forti_strongswan_stop(void) {
    if (!g_initialized) return;
    g_running = false;
    if (g_tun_fd >= 0) {
        g_tun_fd = -1;
    }
    if (g_tun_thread_started) {
        pthread_join(g_tun_thread, NULL);
        g_tun_thread_started = false;
    }
    if (ipsec && ipsec->processor) {
        ipsec->processor->unregister_inbound(ipsec->processor, on_inbound_plain);
        ipsec->processor->unregister_outbound(ipsec->processor, send_esp_via_charon);
    }
    if (charon) {
        if (charon->receiver) {
            charon->receiver->del_esp_cb(charon->receiver, recv_esp_from_charon);
        }
        if (charon->attributes) {
            charon->attributes->remove_handler(charon->attributes, &g_attr_handler);
        }
        charon->bus->remove_listener(charon->bus, &g_listener.public_iface);
        charon->bus->remove_logger(charon->bus, &g_logger.public_iface);
        libcharon_deinit();
    }
    libipsec_deinit();
    if (g_creds) {
        lib->credmgr->remove_set(lib->credmgr, &g_creds->set);
        g_creds->destroy(g_creds);
        g_creds = NULL;
    }
    library_deinit();
    router = NULL;
    g_initialized = false;
}
