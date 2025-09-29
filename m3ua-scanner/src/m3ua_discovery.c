#include "m3ua_discovery.h"
#include <osmocom/core/utils.h>
#include <osmocom/core/socket.h>
#include <errno.h>
#include <arpa/inet.h>
#include <osmocom/sccp/sccp_types.h>
#include <osmocom/ss7/asp.h>  // or whatever header defines osmo_ss7_asp_state

static void asp_state_changed_cb(struct osmo_ss7_asp *asp, 
                                enum osmo_ss7_asp_state old_state,
                                enum osmo_ss7_asp_state new_state,
                                void *data)
{
    struct m3ua_scanner_ctx *ctx = (struct m3ua_scanner_ctx *)data;
    
    printf("ASP state changed: %s -> %s\n",
           osmo_ss7_asp_state_name(old_state),
           osmo_ss7_asp_state_name(new_state));
    
    if (new_state == OSMO_SS7_ASP_STATE_ACTIVE) {
        printf("Successfully connected to M3UA node: %s:%d\n",
               asp->cfg.remote_addr, asp->cfg.remote_port);
    }
}

static int default_user_decision_cb(const char *ip, uint16_t port,
                                   enum osmo_ss7_asp_state state,
                                   void *user_data)
{
    printf("Discovered M3UA node: %s:%d (State: %s)\n",
           ip, port, osmo_ss7_asp_state_name(state));
    printf("Would you like to connect? [y/N]: ");
    
    char response[10];
    if (fgets(response, sizeof(response), stdin)) {
        if (response[0] == 'y' || response[0] == 'Y') {
            return 1; // Connect
        }
    }
    return 0; // Skip
}

int m3ua_scanner_init(struct m3ua_scanner_ctx **ctx)
{
    struct m3ua_scanner_ctx *new_ctx;
    
    new_ctx = talloc_zero(NULL, struct m3ua_scanner_ctx);
    if (!new_ctx) {
        fprintf(stderr, "Failed to allocate scanner context\n");
        return -ENOMEM;
    }
    
    new_ctx->tall_ctx = new_ctx;
    new_ctx->nodes = talloc_zero_array(new_ctx, struct discovered_node, MAX_DISCOVERED_NODES);
    if (!new_ctx->nodes) {
        fprintf(stderr, "Failed to allocate nodes array\n");
        talloc_free(new_ctx);
        return -ENOMEM;
    }
    
    new_ctx->node_count = 0;
    
    // Initialize Osmocom core
    osmo_init_logging2(new_ctx, &log_info);
    
    *ctx = new_ctx;
    return 0;
}

int m3ua_scan_single_target(struct m3ua_scanner_ctx *ctx,
                           const char *ip_addr, uint16_t port,
                           user_decision_cb_t decision_cb, void *user_data)
{
    struct osmo_ss7_asp_cfg asp_cfg = {0};
    struct osmo_ss7_asp *asp;
    int rc;
    
    if (!decision_cb) {
        decision_cb = default_user_decision_cb;
    }
    
    printf("Scanning %s:%d...\n", ip_addr, port);
    
    // Configure ASP
    asp_cfg.local_addr = "0.0.0.0";
    asp_cfg.local_port = 0; // Ephemeral port
    asp_cfg.remote_addr = ip_addr;
    asp_cfg.remote_port = port;
    asp_cfg.assoc_id = 1;
    
    // Create ASP instance
    asp = osmo_ss7_asp_create(&asp_cfg, "m3ua-scanner");
    if (!asp) {
        fprintf(stderr, "Failed to create ASP for %s:%d\n", ip_addr, port);
        return -EINVAL;
    }
    
    // Set state change callback
    osmo_ss7_asp_set_state_changed_cb(asp, asp_state_changed_cb, ctx);
    
    // Start association (sends ASP_UP)
    rc = osmo_ss7_asp_start(asp);
    if (rc < 0) {
        fprintf(stderr, "Failed to start ASP for %s:%d: %d\n", ip_addr, port, rc);
        osmo_ss7_asp_destroy(asp);
        return rc;
    }
    
    // Wait for state changes with timeout
    struct timespec start, current;
    clock_gettime(CLOCK_MONOTONIC, &start);
    enum osmo_ss7_asp_state final_state = OSMO_SS7_ASP_STATE_DOWN;
    
    while (1) {
        rc = osmo_select_main(100); // 100ms timeout
        if (rc < 0) {
            fprintf(stderr, "osmo_select_main failed: %d\n", rc);
            break;
        }
        
        clock_gettime(CLOCK_MONOTONIC, &current);
        if (current.tv_sec - start.tv_sec >= SCAN_TIMEOUT_SEC) {
            printf("Timeout scanning %s:%d\n", ip_addr, port);
            break;
        }
        
        if (asp->state != OSMO_SS7_ASP_STATE_DOWN &&
            asp->state != OSMO_SS7_ASP_STATE_CONNECTING) {
            final_state = asp->state;
            
            // Check if we should connect based on user decision
            if (decision_cb(ip_addr, port, final_state, user_data)) {
                ctx->asp = asp;
                
                // Store discovered node information
                if (ctx->node_count < MAX_DISCOVERED_NODES) {
                    struct discovered_node *node = &ctx->nodes[ctx->node_count];
                    strncpy(node->ip_addr, ip_addr, INET_ADDRSTRLEN-1);
                    node->port = port;
                    node->asp_state = final_state;
                    node->m3ua_supported = true;
                    node->asp_up_ack_received = 
                        (final_state >= OSMO_SS7_ASP_STATE_INACTIVE);
                    ctx->node_count++;
                }
                
                return 1; // Connection initiated
            } else {
                break; // User skipped this node
            }
        }
        
        usleep(10000); // 10ms
    }
    
    // Cleanup if not keeping the connection
    if (ctx->asp != asp) {
        osmo_ss7_asp_stop(asp);
        osmo_ss7_asp_destroy(asp);
    }
    
    return 0;
}

void m3ua_scanner_cleanup(struct m3ua_scanner_ctx *ctx)
{
    if (!ctx) return;
    
    if (ctx->asp) {
        osmo_ss7_asp_stop(ctx->asp);
        osmo_ss7_asp_destroy(ctx->asp);
        ctx->asp = NULL;
    }
    
    talloc_free(ctx);
}

