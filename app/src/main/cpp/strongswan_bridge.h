#ifndef STRONGSWAN_BRIDGE_H
#define STRONGSWAN_BRIDGE_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool (*protect_socket)(int fd);
    int (*configure_tun)(const char* virtual_ip, int prefix_len, const char** dns_servers, int dns_count);
    void (*on_log)(const char* message);
    void (*on_state_changed)(int state_code, const char* detail);
} forti_bridge_callbacks_t;

typedef struct {
    const char* gateway;
    const char* psk;
    const char* username;
    const char* password;
    const char* ike_version;
    const char* ike_mode;
    const char* phase1_proposals;
    const char* phase2_proposals;
    int phase1_lifetime;
    int phase2_lifetime;
    bool dpd_enabled;
    bool nat_traversal;
} forti_vpn_config_t;

int forti_strongswan_start(const forti_vpn_config_t* config, const forti_bridge_callbacks_t* callbacks);
void forti_strongswan_stop(void);

#ifdef __cplusplus
}
#endif

#endif // STRONGSWAN_BRIDGE_H
