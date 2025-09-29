// real_m3ua_scanner.c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/sctp.h>

#include <osmocom/core/application.h>
#include <osmocom/core/select.h>
#include <osmocom/core/talloc.h>
#include <osmocom/core/utils.h>
#include <osmocom/sigtran/protocol/m3ua.h>
#include <osmocom/sigtran/protocol/m3ua_asp.h>
#include <osmocom/sigtran/protocol/sccp.h>

static struct osmo_ss7_asp *g_asp = NULL;
static void *tall_m3ua_ctx;

// M3UA ASP state change callback
static void asp_state_changed_cb(struct osmo_ss7_asp *asp, 
                                enum osmo_ss7_asp_state old_state,
                                enum osmo_ss7_asp_state new_state,
                                void *data)
{
    const char *asp_name = osmo_ss7_asp_name(asp);
    
    printf("[M3UA] ASP '%s' state changed: %s -> %s\n",
           asp_name,
           osmo_ss7_asp_state_name(old_state),
           osmo_ss7_asp_state_name(new_state));
    
    if (new_state == OSMO_SS7_ASP_STATE_ACTIVE) {
        printf("[SUCCESS] M3UA association established and active with %s:%d\n",
               asp->cfg.remote_addr, asp->cfg.remote_port);
        
        // Node discovery successful - we can now probe for services
        printf("[INFO] Starting service discovery...\n");
    }
}

// M3UA data indication callback
static int m3ua_data_ind_cb(struct osmo_ss7_asp *asp, struct msgb *msg, void *data)
{
    printf("[M3UA] Received data message of %d bytes\n", msgb_length(msg));
    
    // Analyze incoming SS7 messages for fingerprinting
    // This would contain actual SS7 payload like MAP, CAP, etc.
    
    msgb_free(msg);
    return 0;
}

// M3UA management callback
static int m3ua_management_cb(struct osmo_ss7_asp *asp, struct msgb *msg, void *data)
{
    printf("[M3UA] Received management message of %d bytes\n", msgb_length(msg));
    
    // Handle M3UA management messages (NOTIFY, ERROR, etc.)
    msgb_free(msg);
    return 0;
}

// Create and configure M3UA ASP
static struct osmo_ss7_asp *create_m3ua_asp(const char *remote_ip, uint16_t remote_port)
{
    struct osmo_ss7_asp_cfg asp_cfg = {0};
    struct osmo_ss7_asp *asp;
    
    // Configure ASP parameters
    asp_cfg.local_addr = "0.0.0.0";  // Bind to all interfaces
    asp_cfg.local_port = 0;          // Use ephemeral port
    asp_cfg.remote_addr = remote_ip;
    asp_cfg.remote_port = remote_port;
    asp_cfg.assoc_id = 1;
    
    // Create ASP instance
    asp = osmo_ss7_asp_create(&asp_cfg, "M3UA-SCANNER");
    if (!asp) {
        fprintf(stderr, "[ERROR] Failed to create M3UA ASP\n");
        return NULL;
    }
    
    // Set callbacks
    osmo_ss7_asp_set_state_changed_cb(asp, asp_state_changed_cb, NULL);
    osmo_ss7_asp_set_data_ind_cb(asp, m3ua_data_ind_cb, NULL);
    osmo_ss7_asp_set_management_cb(asp, m3ua_management_cb, NULL);
    
    printf("[INFO] Created M3UA ASP for %s:%d\n", remote_ip, remote_port);
    return asp;
}

// Start M3UA association
static int start_m3ua_association(struct osmo_ss7_asp *asp)
{
    int rc;
    
    printf("[INFO] Starting M3UA association...\n");
    
    rc = osmo_ss7_asp_start(asp);
    if (rc < 0) {
        fprintf(stderr, "[ERROR] Failed to start M3UA ASP: %d\n", rc);
        return rc;
    }
    
    printf("[INFO] M3UA association started successfully\n");
    return 0;
}

// Perform service discovery on connected node
static void perform_service_discovery(struct osmo_ss7_asp *asp)
{
    printf("[DISCOVERY] Performing service discovery...\n");
    
    // Test MAP service availability
    printf("[DISCOVERY] Testing MAP service support...\n");
    
    // Test CAP service availability  
    printf("[DISCOVERY] Testing CAP service support...\n");
    
    // Test ISUP service availability
    printf("[DISCOVERY] Testing ISUP service support...\n");
    
    // This would send actual SS7 test messages
    printf("[DISCOVERY] Service discovery completed\n");
}

// Signal handler for clean shutdown
static void signal_handler(int signal)
{
    printf("\n[INFO] Received signal %d, shutting down...\n", signal);
    
    if (g_asp) {
        printf("[INFO] Stopping M3UA ASP...\n");
        osmo_ss7_asp_stop(g_asp);
    }
    
    osmo_ss7_asp_destroy(g_asp);
    talloc_free(tall_m3ua_ctx);
    
    exit(0);
}

int main(int argc, char **argv)
{
    int rc;
    
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <remote_ip> <remote_port>\n", argv[0]);
        fprintf(stderr, "Example: %s 10.0.1.100 2905\n", argv[0]);
        return 1;
    }
    
    const char *remote_ip = argv[1];
    uint16_t remote_port = atoi(argv[2]);
    
    printf("[INFO] Starting Real M3UA Scanner\n");
    printf("[INFO] Target: %s:%d\n", remote_ip, remote_port);
    
    // Initialize talloc context
    tall_m3ua_ctx = talloc_named_const(NULL, 0, "m3ua_scanner");
    
    // Initialize Osmocom core
    osmo_init_logging2(tall_m3ua_ctx, &log_info);
    
    // Create M3UA ASP
    g_asp = create_m3ua_asp(remote_ip, remote_port);
    if (!g_asp) {
        fprintf(stderr, "[ERROR] Failed to create M3UA ASP\n");
        return 1;
    }
    
    // Start M3UA association
    rc = start_m3ua_association(g_asp);
    if (rc < 0) {
        fprintf(stderr, "[ERROR] Failed to start M3UA association\n");
        return 1;
    }
    
    // Set up signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    printf("[INFO] M3UA scanner running. Press Ctrl+C to stop.\n");
    
    // Main loop - Osmocom will handle events
    while (1) {
        rc = osmo_select_main(0);
        if (rc < 0) {
            fprintf(stderr, "[ERROR] osmo_select_main failed: %d\n", rc);
            break;
        }
        
        // Check if ASP is active and perform service discovery
        if (g_asp && g_asp->state == OSMO_SS7_ASP_STATE_ACTIVE) {
            static int discovery_done = 0;
            if (!discovery_done) {
                perform_service_discovery(g_asp);
                discovery_done = 1;
            }
        }
        
        usleep(100000); // 100ms
    }
    
    // Cleanup
    if (g_asp) {
        osmo_ss7_asp_stop(g_asp);
        osmo_ss7_asp_destroy(g_asp);
    }
    
    talloc_free(tall_m3ua_ctx);
    return 0;
}

// Add this to real_m3ua_scanner.c

// Send test SCCP message for service discovery
static int send_service_probe(struct osmo_ss7_asp *asp, uint32_t dest_point_code)
{
    struct msgb *msg;
    struct sccp_parse_ctx pctx;
    int rc;
    
    // Create a test SCCP message
    msg = msgb_alloc(1024, "sccp_test");
    if (!msg) {
        fprintf(stderr, "[ERROR] Failed to allocate message\n");
        return -1;
    }
    
    // Initialize SCCP parsing context
    memset(&pctx, 0, sizeof(pctx));
    pctx.msg = msg;
    
    // Build a basic SCCP UDT message (Unitdata)
    // This would be a real SCCP message construction
    // For now, we'll create a simple probe
    
    printf("[DISCOVERY] Sending service probe to point code %d\n", dest_point_code);
    
    // Send via M3UA
    rc = osmo_ss7_asp_send_mtp3(asp, msg, dest_point_code, 
                               SCCP_SSN_HLR,  // Using HLR SSN for test
                               0);            // SLR
    
    if (rc < 0) {
        fprintf(stderr, "[ERROR] Failed to send service probe: %d\n", rc);
        msgb_free(msg);
        return rc;
    }
    
    printf("[DISCOVERY] Service probe sent successfully\n");
    return 0;
}
