#ifndef M3UA_DISCOVERY_H
#define M3UA_DISCOVERY_H

#include "osmocom/core/application.h"
#include "osmocom/core/select.h"
#include "osmocom/core/timer.h"
#include "osmocom/sigtran/protocol/m3ua.h"
#include "osmocom/sigtran/osmo_ss7.h"  // ADD THIS LINE - contains enum osmo_ss7_asp_state
#include "osmocom/sccp/sccp_types.h"
#include "osmocom/ss7/asp.h"  // or whatever header defines osmo_ss7_asp_state
#include "netinet/sctp.h"

#define MAX_DISCOVERED_NODES 100
#define SCAN_TIMEOUT_SEC 5

// Forward declaration to avoid circular dependencies
struct osmo_ss7_asp;

struct discovered_node {
    char ip_addr[INET_ADDRSTRLEN];
    uint16_t port;
    enum osmo_ss7_asp_state asp_state;
    char vendor_info[64];
    double response_time_ms;
    uint32_t supported_services;
    bool m3ua_supported;
    bool asp_up_ack_received;
};

struct m3ua_scanner_ctx {
    struct osmo_ss7_asp *asp;
    struct discovered_node *nodes;
    size_t node_count;
    void *tall_ctx;
};

// Callback types for interactive control
typedef int (*asp_state_change_cb_t)(struct osmo_ss7_asp *asp, 
                                    enum osmo_ss7_asp_state old_state,
                                    enum osmo_ss7_asp_state new_state,
                                    void *data);

typedef int (*user_decision_cb_t)(const char *ip, uint16_t port, 
                                 enum osmo_ss7_asp_state state,
                                 void *user_data);

// Core discovery functions
int m3ua_scanner_init(struct m3ua_scanner_ctx **ctx);
int m3ua_scan_single_target(struct m3ua_scanner_ctx *ctx, 
                           const char *ip_addr, uint16_t port,
                           user_decision_cb_t decision_cb, void *user_data);
int m3ua_scan_range(struct m3ua_scanner_ctx *ctx, 
                   const char *network_range, uint16_t port_start, 
                   uint16_t port_end, user_decision_cb_t decision_cb,
                   void *user_data);
void m3ua_scanner_cleanup(struct m3ua_scanner_ctx *ctx);

// Interactive control functions
int m3ua_connect_to_node(struct m3ua_scanner_ctx *ctx, 
                        const char *ip_addr, uint16_t port,
                        asp_state_change_cb_t state_cb, void *user_data);
int m3ua_disconnect_from_node(struct m3ua_scanner_ctx *ctx);

#endif // M3UA_DISCOVERY_H

